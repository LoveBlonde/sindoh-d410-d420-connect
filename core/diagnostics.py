"""Bounded, non-printing installation checks. Local checks do not prove MFP ingress."""
from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import platform
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, Optional


@dataclass
class DiagnosticResult:
    name: str
    status: str  # pass, warning, manual
    detail: str

    def display(self) -> str:
        label = {"pass": "정상", "warning": "확인 필요", "manual": "수동 확인"}[self.status]
        return f"[{label}] {self.name}: {self.detail}"


def check_tcp(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def check_webdav(host: str, port: int, wait_seconds: float = 0) -> bool:
    """Require both DAV support and our receiver identity; bypass HTTP proxies."""
    deadline = time.monotonic() + wait_seconds
    while True:
        conn = http.client.HTTPConnection(host, port, timeout=1)
        try:
            conn.request("OPTIONS", "/")
            response = conn.getresponse()
            dav_ok = response.status == 200 and bool(response.getheader("DAV"))
            response.read(4096)
            conn.close()
            if dav_ok:
                conn.request("GET", "/")
                response = conn.getresponse()
                if response.status == 200 and response.read(256) == b"Sindoh D410/D420 WebDAV Scan Receiver Active.":
                    return True
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.2)


def check_ftp(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2) as conn:
            conn.settimeout(2)
            return conn.recv(512).startswith(b"220")
    except OSError:
        return False


def _windows_printer_check(printer_name: str, mfp_ip: str) -> DiagnosticResult:
    name_literal = printer_name.replace("'", "''")
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$p=Get-Printer | Where-Object Name -eq '{name_literal}' | Select-Object -First 1; "
        "if (-not $p) { exit 1 }; "
        "$p | Select-Object DriverName,PortName,@{n='Status';e={[string]$_.PrinterStatus}} | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", script],
            capture_output=True, text=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if proc.returncode:
            raise ValueError("Printer query failed")
        data = json.loads(proc.stdout)
        normal = data.get("Status") == "Normal" and data.get("PortName") == f"IP_{mfp_ip}"
        return DiagnosticResult("설치된 프린터", "pass" if normal else "warning",
            f"{data.get('DriverName')} / {data.get('PortName')} / {data.get('Status')} (실제 출력은 미검증)")
    except (OSError, ValueError, subprocess.SubprocessError):
        return DiagnosticResult("설치된 프린터", "warning", "프린터 큐와 드라이버 상태를 조회하지 못했습니다.")


def _windows_scan_checks(port: int) -> list[DiagnosticResult]:
    # Check configured rules only. An allow rule cannot prove effective network access.
    script = r'''
$ErrorActionPreference = 'Stop'
$rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName 'Sindoh D410/D420 Scan Receiver*' -ErrorAction SilentlyContinue |
    Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' })
$ports = @($rules | Get-NetFirewallPortFilter | Where-Object { $_.Protocol -eq 'TCP' -or $_.Protocol -eq '6' } |
    ForEach-Object { $_.LocalPort })
$startup = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue
$run = if ($startup) { $startup.SindohD410ScanReceiver } else { '' }
[pscustomobject]@{ Firewall = ($ports -contains '__PORT__'); Run = [string]$run } | ConvertTo-Json -Compress
'''.replace('__PORT__', str(port))
    results = []
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script], capture_output=True,
            text=True, timeout=12, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode:
            raise ValueError("PowerShell query failed")
        data = json.loads(proc.stdout)
        allowed = data.get("Firewall") is True
        results.append(DiagnosticResult("스캔 수신 방화벽", "pass" if allowed else "warning",
            f"TCP {port} 활성 허용 규칙 확인 (외부 접속은 미검증)" if allowed else f"TCP {port} 허용 규칙을 확인하지 못했습니다."))
        command = data.get("Run") or ""
        # Verify the registered startup executable (SindohScanAgent.exe or pythonw.exe) still exists.
        import re
        launcher = re.search(r'"([^"]+\.(?:exe|vbs))"', command, re.IGNORECASE)
        valid = bool(launcher and Path(launcher.group(1)).is_file())
        results.append(DiagnosticResult("로그인 시 자동 실행", "pass" if valid else "warning",
            "등록 및 실행 파일 존재 확인 (재로그인 동작은 미검증)" if valid else "자동 실행 등록 또는 실행 파일을 확인하지 못했습니다."))
    except (OSError, ValueError, subprocess.SubprocessError):
        results.append(DiagnosticResult("방화벽·자동 실행", "warning", "조회 실패: 관리자 권한과 Windows 설정을 확인해 주세요."))
    return results


def run_installation_checks(
    mfp_ip: str, *, check_printer: bool, check_scan: bool,
    scan_protocol: str = "", scan_port: int = 0, scan_folder: str = "",
    printer_name: str = "",
    client_ip: str = "", address_book_registered: Optional[bool] = None,
    dry_run: bool = False, log_cb: Optional[Callable[[str], None]] = None,
) -> list[DiagnosticResult]:
    results: list[DiagnosticResult] = []

    def add(name: str, status: str, detail: str) -> None:
        item = DiagnosticResult(name, status, detail)
        results.append(item)
        if log_cb:
            log_cb(item.display())

    if dry_run:
        add("자동 점검", "manual", "테스트 모드이므로 실제 통신과 수신 점검은 실행하지 않았습니다.")
        return results

    windows = platform.system().lower() == "windows"
    try:
        args = ["ping", "-n", "1", "-w", "1500", mfp_ip] if windows else ["ping", "-c", "1", mfp_ip]
        ping = subprocess.run(args, capture_output=True, timeout=3,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        add("복합기 Ping", "pass" if ping.returncode == 0 else "warning",
            "응답 확인" if ping.returncode == 0 else "응답 없음: ICMP 차단일 수 있으므로 포트 점검도 확인해 주세요.")
    except (OSError, subprocess.SubprocessError):
        add("복합기 Ping", "warning", "Ping을 실행하지 못했습니다. 포트 점검을 확인해 주세요.")

    web_port = 80 if check_tcp(mfp_ip, 80) else (443 if check_tcp(mfp_ip, 443) else None)
    add("복합기 웹 포트", "pass" if web_port else "warning",
        f"{mfp_ip}:{web_port} 연결 성공" if web_port else "80·443 포트 연결 실패")
    if check_printer:
        if windows and printer_name:
            item = _windows_printer_check(printer_name, mfp_ip)
            add(item.name, item.status, item.detail)
        port = 9100 if windows else 631
        connected = check_tcp(mfp_ip, port)
        add("복합기 인쇄 포트", "pass" if connected else "warning",
            f"{mfp_ip}:{port} " + ("연결 성공" if connected else "연결 실패"))
        add("실제 인쇄", "manual", "복합기에서 종이가 출력되는지 확인해 주세요.")

    if check_scan:
        add("복합기 스캔 주소록 등록", "pass" if address_book_registered is True else "warning",
            "등록 요청 성공 (실제 전송은 미검증)" if address_book_registered is True else "등록 성공을 확인하지 못했습니다. 복합기 주소록을 확인해 주세요.")
        try:
            if not scan_folder:
                raise OSError("No scan folder")
            # Use a unique file; never modify an existing scan.
            with tempfile.NamedTemporaryFile(prefix=".sindoh_check_", dir=scan_folder) as probe:
                probe.write(b"Sindoh scan folder write check\n")
                probe.flush()
            add("스캔 저장 폴더", "pass", "임시 파일 쓰기·삭제 확인")
        except OSError:
            add("스캔 저장 폴더", "warning", "폴더 쓰기·삭제 실패: 경로와 권한을 확인해 주세요.")

        proto = scan_protocol.upper()
        if scan_port and proto in ("WEBDAV", "FTP"):
            local_ok = check_webdav("127.0.0.1", scan_port, wait_seconds=3) if proto == "WEBDAV" else check_ftp("127.0.0.1", scan_port)
            add(f"{proto} 스캔 수신 서버", "pass" if local_ok else "warning",
                f"로컬 {scan_port} 응답 " + ("정상" if local_ok else "실패"))
            reachable = bool(client_ip and client_ip != "127.0.0.1" and check_tcp(client_ip, scan_port))
            add("PC 네트워크 주소 수신", "pass" if reachable else "warning",
                f"{client_ip}:{scan_port} PC 자체 접속 " + ("성공 (외부 접속은 미검증)" if reachable else "실패"))
            if windows:
                for item in _windows_scan_checks(scan_port):
                    add(item.name, item.status, item.detail)
            else:
                add("방화벽·자동 실행", "manual", "OS 방화벽과 재로그인 후 수신 서버 실행을 확인해 주세요.")
        else:
            add("스캔 수신 서버", "manual", "SMB 공유와 계정 권한 또는 스캔 설정을 확인해 주세요.")
        add("복합기 → PC 스캔", "manual", "복합기에서 실제 스캔을 보내 파일 수신을 확인해 주세요.")
    return results
