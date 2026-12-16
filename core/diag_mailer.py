"""
One-Click Diagnostic Report Collector & Webhook Mailer (Google Apps Script -> Gmail).
Collects OS/network info, SNMP responses, MFP Web Connection XMLs (`/wcd/...`),
installed Windows/macOS printer drivers, and installation logs, then saves a local `.txt`
file on Desktop and sends it to the configured Apps Script webhook (no credentials stored in app).
"""

from __future__ import annotations

import datetime
import http.cookiejar
import json
import platform
import socket
import ssl
import subprocess
import urllib.request
from pathlib import Path
from typing import List, Optional

from core.ftp_scan_server import _get_appdata_dir, _get_desktop_dir
from core.snmp_discovery import (
    DiscoveredDevice,
    OID_HR_DEVICE_DESCR,
    OID_PRT_GENERAL_PRINTER_NAME,
    OID_PRT_GENERAL_SERIAL,
    OID_SYS_DESCR,
    OID_SYS_NAME,
    build_snmp_get_packet,
    get_local_ipv4_addresses,
    parse_snmp_response,
)

# One-way Google Apps Script webhook URL (delivers diagnostic text to developer's Gmail without embedding any password)
DIAG_WEBHOOK_URL = (
    "https://script.google.com/macros/s/"
    "AKfycbwuXvjbqj_fsaV0Y5wcTk8Wb_Q3YQHmaacd8EwZiPHZgcyTwwPIrG8bZviEDS3xZmfvyg/exec"
)


def _probe_snmp_raw(ip: str, timeout: float = 1.2) -> dict[str, str]:
    oids = [
        OID_SYS_DESCR,
        OID_SYS_NAME,
        OID_HR_DEVICE_DESCR,
        OID_PRT_GENERAL_PRINTER_NAME,
        OID_PRT_GENERAL_SERIAL,
    ]
    merged: dict[str, str] = {}
    for ver in (1, 0):  # SNMPv2c (1), SNMPv1 (0)
        try:
            pkt = build_snmp_get_packet(oids, version=ver)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(pkt, (ip, 161))
                resp, _ = s.recvfrom(4096)
                parsed = parse_snmp_response(resp)
                for k, v in parsed.items():
                    merged.setdefault(k, v)
        except Exception:
            pass
    # Also try single-OID SNMPv1 sysDescr for older firmware that rejects multi-OID packets
    if not merged:
        for single_oid in (OID_SYS_DESCR, OID_HR_DEVICE_DESCR):
            try:
                pkt = build_snmp_get_packet([single_oid], version=0)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(timeout)
                    s.sendto(pkt, (ip, 161))
                    resp, _ = s.recvfrom(4096)
                    parsed = parse_snmp_response(resp)
                    merged.update(parsed)
            except Exception:
                pass
    return merged


def _probe_wcd_pages(ip: str, timeout: float = 2.5) -> dict[str, str]:
    results: dict[str, str] = {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=ctx),
    )
    opener.addheaders = [("User-Agent", "Mozilla/5.0"), ("Accept-Language", "ko,en-US;q=0.7")]

    base_url = f"http://{ip}"
    for scheme in ("http", "https"):
        try:
            with opener.open(f"{scheme}://{ip}/wcd/index.html", timeout=timeout) as r:
                r.read(2048)
                base_url = f"{scheme}://{ip}"
                results["base_url"] = base_url
                break
        except Exception:
            continue

    for path in (
        "/wcd/system_device.xml",
        "/wcd/common.xml",
        "/wcd/top.xml",
        "/wcd/abbr.xml",
        "/cgi-bin/home.cgi",
    ):
        try:
            with opener.open(f"{base_url}{path}", timeout=timeout) as resp:
                body = resp.read(6000).decode("utf-8", errors="ignore").replace("\ufeff", "")
                results[path] = f"[HTTP {resp.status}] ({len(body)} chars)\n{body[:2500]}"
        except Exception as e:
            results[path] = f"[ERROR] {e}"
    return results


def _get_installed_printers_summary() -> str:
    sys_name = platform.system().lower()
    try:
        if sys_name == "windows":
            ps = (
                "Write-Output '--- Printers ---'; "
                "Get-Printer -ErrorAction SilentlyContinue | Select-Object Name,DriverName,PortName | Format-Table -AutoSize | Out-String; "
                "Write-Output '--- Drivers ---'; "
                "Get-PrinterDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'SINDOH|KONICA|MINOLTA|bizhub|Class' } | Select-Object Name | Format-Table -AutoSize | Out-String"
            )
            p = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return (p.stdout or "").strip()[:3000]
        else:
            p = subprocess.run(["lpstat", "-v"], capture_output=True, text=True, timeout=5)
            return (p.stdout or "").strip()[:2000]
    except Exception as e:
        return f"(조회 실패: {e})"


def _get_scan_agent_status() -> str:
    parts: List[str] = []
    if platform.system().lower() == "windows":
        try:
            ps = (
                "Write-Output '[Processes]'; "
                "Get-Process -Name 'SindohScanAgent','D410-D420-Connect' -ErrorAction SilentlyContinue | Select-Object Name,Id,Path | Format-Table -AutoSize | Out-String; "
                "Write-Output '[Ports 50080/2121]'; "
                "Get-NetTCPConnection -LocalPort 50080,2121 -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize | Out-String; "
                "Write-Output '[HKCU Run]'; "
                "(Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -ErrorAction SilentlyContinue).SindohD410ScanReceiver; "
                "Write-Output '[Firewall]'; "
                "Get-NetFirewallRule -DisplayName 'Sindoh D410/D420 Scan Receiver*' -ErrorAction SilentlyContinue | Select-Object DisplayName,Enabled,Action,Profile | Format-Table -AutoSize | Out-String"
            )
            p = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            parts.append((p.stdout or "").strip()[:2500])
        except Exception as e:
            parts.append(f"(에이전트 상태 조회 실패: {e})")

    try:
        app_dir = _get_appdata_dir()
        prof = app_dir / "scan_profile.json"
        if prof.exists():
            data = json.loads(prof.read_text(encoding="utf-8"))
            if "admin_password" in data and data["admin_password"]:
                data["admin_password"] = "***"
            parts.append("[scan_profile.json]\n" + json.dumps(data, ensure_ascii=False, indent=2))
        alog = app_dir / "agent.log"
        if alog.exists():
            parts.append("[agent.log tail]\n" + alog.read_text(encoding="utf-8", errors="ignore")[-2000:])
    except Exception:
        pass
    return "\n".join(parts) if parts else "(정보 없음)"


def collect_diagnostic_report(
    selected_device: Optional[DiscoveredDevice] = None,
    discovered_devices: Optional[List[DiscoveredDevice]] = None,
    install_logs: Optional[List[str]] = None,
    manual_ip: str = "",
) -> tuple[str, str, str]:
    """
    Collect full diagnostic text report.
    Returns `(model_label, target_ip, report_text)`.
    """
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    target_ip = (selected_device.ip if selected_device else manual_ip.strip()) or ""
    model_label = (selected_device.model if selected_device else "") or "NoDeviceSelected"

    lines: List[str] = [
        "================================================================",
        f"D410/D420 Connect Diagnostic Report ({now})",
        "================================================================",
        f"OS: {platform.system()} {platform.release()} ({platform.machine()})",
        f"Local IPs: {', '.join(get_local_ipv4_addresses())}",
        f"Target IP: {target_ip or '(없음)'}",
        f"Target Model: {model_label}",
        "",
        "--- 1. Discovered Devices ---",
    ]
    if discovered_devices:
        for d in discovered_devices:
            lines.append(f"  - {d.model} | IP={d.ip} | S/N={d.serial} | sysDescr={d.sys_descr}")
    else:
        lines.append("  (없음)")

    lines.append("")
    lines.append("--- 2. Install Logs ---")
    if install_logs:
        for lg in install_logs[-80:]:
            lines.append(f"  {lg}")
    else:
        lines.append("  (설치 로그 없음)")

    if target_ip:
        lines.append("")
        lines.append(f"--- 3. Direct SNMP Probe ({target_ip}) ---")
        snmp_res = _probe_snmp_raw(target_ip)
        if snmp_res:
            for k, v in snmp_res.items():
                lines.append(f"  {k} = {v}")
        else:
            lines.append("  (SNMP 응답 없음)")

        lines.append("")
        lines.append(f"--- 4. Direct HTTP/WCD Probe ({target_ip}) ---")
        wcd_res = _probe_wcd_pages(target_ip)
        for path, txt in wcd_res.items():
            lines.append(f"  >> {path}")
            lines.append(txt)

    lines.append("")
    lines.append("--- 5. Installed Printers & Drivers ---")
    lines.append(_get_installed_printers_summary())

    lines.append("")
    lines.append("--- 6. Scan Agent, Ports, Firewall & Startup ---")
    lines.append(_get_scan_agent_status())

    report_text = "\n".join(lines)
    return model_label, target_ip, report_text


def save_and_send_diagnostic_report(
    selected_device: Optional[DiscoveredDevice] = None,
    discovered_devices: Optional[List[DiscoveredDevice]] = None,
    install_logs: Optional[List[str]] = None,
    manual_ip: str = "",
) -> tuple[bool, str, Path]:
    """
    Collect diagnostic report, save to Desktop as `.txt`, and POST to Google Apps Script webhook -> Gmail.
    Returns `(mail_sent_ok, status_message, saved_file_path)`.
    """
    model_label, target_ip, report_text = collect_diagnostic_report(
        selected_device=selected_device,
        discovered_devices=discovered_devices,
        install_logs=install_logs,
        manual_ip=manual_ip,
    )

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ip = (target_ip or "noip").replace(".", "-")
    out_path = _get_desktop_dir() / f"sindoh_diag_{safe_ip}_{ts}.txt"
    try:
        out_path.write_text(report_text, encoding="utf-8")
    except Exception:
        out_path = Path.home() / f"sindoh_diag_{safe_ip}_{ts}.txt"
        out_path.write_text(report_text, encoding="utf-8")

    # Send via Google Apps Script one-way webhook (handles 302 redirect automatically via urllib)
    payload = json.dumps(
        {
            "model": model_label,
            "ip": target_ip or "NoIP",
            "os": f"{platform.system()} {platform.release()}",
            "report": report_text[:45000],  # Stay well within Gmail / Apps Script body limits
        },
        ensure_ascii=False,
    ).encode("utf-8")

    try:
        req = urllib.request.Request(
            DIAG_WEBHOOK_URL,
            data=payload,
            headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": "D410Connect/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            resp_body = resp.read().decode("utf-8", errors="ignore")
            try:
                parsed = json.loads(resp_body)
                if resp.status == 200 and parsed.get("ok") is True:
                    return True, f"진단 로그가 개발자 Gmail로 전송되었습니다!\n(바탕화면 저장: {out_path.name})", out_path
                err_msg = parsed.get("error") or resp_body[:160]
                return False, f"메일 전송 실패: {err_msg}\n바탕화면({out_path.name})에 파일로 저장되었습니다.", out_path
            except Exception:
                return False, f"서버 응답 확인 필요({resp.status}): 바탕화면({out_path.name})에 저장됨", out_path
    except Exception as e:
        return False, f"메일 전송 실패({e})\n바탕화면({out_path.name})에 파일로 저장되었습니다.", out_path
