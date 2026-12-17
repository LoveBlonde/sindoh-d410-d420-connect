"""
Cross-platform Printer Driver & TCP/IP Port Installer for Windows and macOS.
Supports:
  1. Bundled or user-provided .inf / .zip driver folders (Windows) and .pkg / .dmg / .gz PPDs (macOS)
  2. Automatic Sindoh KM Universal Driver download or local SindohConnect cache reuse
  3. Built-in OS Class Driver fallback (Microsoft PCL6/PS Class Driver on Windows, Generic PCL/PS on macOS)
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional


SINDOH_DEFAULT_DRV_API_WIN = "https://sindohconnect.sindoh.com/api/public/files/download/1OkhnJ7zwhcqAKZp3TUJL5PnkUZA1sKB"
SINDOH_DEFAULT_DRV_API_MAC = "https://sindohconnect.sindoh.com/api/public/files/download/4g1wp37A6GtEWOAEbjFpY6LiVvTqQVpu"
KM_UPD_PCL6_WIN_URL = (
    "https://public.integration.yamayuri.kiku8101.com/publicdownload/download"
    "?fileId=052EC7D2-4F05-46EA-A0CE-FB3E7B843C39"
)


def _is_konica_bizhub_model(model_text: str) -> bool:
    upper = (model_text or "").upper()
    if "SINDOH" in upper:
        return False
    return any(k in upper for k in ("BIZHUB", "KONICA", "MINOLTA"))


def _is_monochrome_model(model_text: str) -> bool:
    upper = (model_text or "").upper()
    if re.search(r"\bN[456789][0-9]{2}\b", upper) or "MF SERIES" in upper or "MONO" in upper:
        return True
    if _is_konica_bizhub_model(upper) and re.search(r"\bBIZHUB\s+[1234567][0-9]{2}", upper):
        return True
    return False

# 11,664-byte DEVMODE template (GZIP + Base64) for "SINDOH D470/D740/CM Series PCL":
#   - Color=Auto/Color (dmColor=2), Duplex=OneSided (dmDuplex=1)
#   - Other tab DEVMODE values (Excel additionally requires HKCU ExcelJobCtrl):
#       * Excel DEVMODE field [7770] = 0 (does not control the preference UI alone)
#       * MS-PowerPoint용으로 오버레이 최적화 [7772] = 0
#       * 가는 선 지원 [7776] = 0
_SINDOH_KM_CLEAN_DEVMODE_GZ_B64 = (
    "H4sIAAAAAAAEAO2a24rTQBjH/zNp6daCIggeQCiIIFh1d+0LlCoqdpfiVjZ3JZqgkR6WdFfdCw+PIHi3TyDC7pU3guBLeOkDuL5EnZkcbE3SA+3GlH6/9kuamf/MfJlMpjPJPEUXLWEOijBRxjpWxa9dWOiJ7XhYBuwnvpTOfAdnyOOgUF4xwZCDzrnY61wTqorIef4wYVzuWbzmUwnYqtd0X/Lj49vSh5Ib/rh+p3nv7magrVdrem1smXmUVw4K1+F+1IEIrxWBwxuAxVSA2vhhTNRsbqSXw0UwKRX2oNNwjP21EcKQeD1WzMPi27FiLSyOv4CZsLhWbcSIf2kh8YbR2TNakTljQDwRKREHiTBlghMjLX6kHaonYnKotcwTRhVKEEuPHDXJ4ZY7ehJ2eky3EDEsG5VCxmlicOkmywRl/s3LxBs5rmXKlCv9d8CxHBarDfVUiwbDffRjYpi3HzS3DQ4cMWhJ+ToNzGvF3lmw4fMJnYgfPByudNkgxyBnzKeZV+DAhoHIOd5E9KMv3YzIC8pVZZjexi2JDdXBqckzDPdDjEPnOq9rF+STEi9P9c0EeqYm59SfnDheo//fbhAEkR5UL9zkYBXHjn4O6VHt7jm25RQ3rVeR8Q27bfVkbPFRt210QvFb++0n3REFbNudZ6aw3nT+E8RCkC2cP3cpOmrCWy82nm49ghiBnN0diz+6K2LeYYuDl2Li8zmJGS3DQ4bseN1SQHMPIllS1eLUqoj3M/c6Fl5jx1u1Ygm7qUKsIH6KJzYEMTN+e+MJlOWvP/LXFsnnldJ+5+QqpMvI4RauovOPK/kEPCOI+WDCfyu3aNB9JtneaK6txi9bRPkof5ScN+koOS3sHn77Okv6ce9RW3iB57MUsKRcNM5ek/s/95nOkZAtAAA="
)


def _build_clean_km_devmode_b64(printer_name: str) -> str:
    """Decompress the clean KM PCL DEVMODE template and patch dmDeviceName (bytes 0..64) with `printer_name`."""
    raw = bytearray(gzip.decompress(base64.b64decode(_SINDOH_KM_CLEAN_DEVMODE_GZ_B64)))
    # CCHDEVICENAME = 32 UTF-16LE code units (64 bytes, null-terminated)
    name_bytes = printer_name[:31].encode("utf-16le")
    raw[0:64] = name_bytes.ljust(64, b"\x00")
    return base64.b64encode(bytes(raw)).decode("ascii")


def _build_km_excel_preference_script() -> str:
    r"""Set the separate per-user Excel preference used by the bundled KM driver.

    Confirmed on the SINDOH driver: REG_DWORD ExcelJobCtrl is read from
    HKCU\Software\SINDOH\<driver name>\<printer name>, independently of
    the DEVMODE field. Set both views for 32-bit and 64-bit applications.
    Use RegistryKey directly: the PowerShell registry provider converts the
    '/' characters in the driver name into key separators.
    Keep this limited to the driver whose storage layout has been verified.
    """
    return r'''
if ($chosenDriver -eq 'SINDOH D470/D740/CM Series PCL') {
    try {
        $excelPath = 'Software\SINDOH\' + $chosenDriver + '\' + $printerName
        foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
            $userHive = $null
            $excelKey = $null
            try {
                $userHive = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, $view)
                $excelKey = $userHive.CreateSubKey($excelPath)
                $excelKey.SetValue('ExcelJobCtrl', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
                if ($excelKey.GetValueKind('ExcelJobCtrl') -ne [Microsoft.Win32.RegistryValueKind]::DWord -or
                    $excelKey.GetValue('ExcelJobCtrl') -ne 0) {
                    throw "ExcelJobCtrl verification failed ($view)"
                }
            } finally {
                if ($null -ne $excelKey) { $excelKey.Dispose() }
                if ($null -ne $userHive) { $userHive.Dispose() }
            }
        }
        Write-Output 'SUCCESS_EXCEL_JOB_CTRL=0'
    } catch {
        Write-Output ("WARNING_EXCEL_JOB_CTRL=" + $_.Exception.Message)
    }
}
'''


@dataclass
class InstallStepResult:
    success: bool
    title: str
    detail: str
    driver_used: str = ""


def get_project_drivers_dir() -> Path:
    """
    Return the persistent `drivers/` directory.
    - When frozen (PyInstaller --onefile / --onedir): use `%LOCALAPPDATA%/SindohD410Connect/drivers`
      on Windows (or `~/Library/Application Support/SindohD410Connect/drivers` on macOS) so downloaded
      drivers are never written into ephemeral `_MEI` temp folders.
    - When running from source: use `<project>/drivers`.
    """
    if getattr(sys, "frozen", False):
        sys_name = platform.system().lower()
        if sys_name == "windows":
            base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")) / "SindohD410Connect" / "drivers"
        elif sys_name == "darwin":
            base = Path.home() / "Library" / "Application Support" / "SindohD410Connect" / "drivers"
        else:
            base = Path.home() / ".local" / "share" / "SindohD410Connect" / "drivers"
    else:
        base = Path(__file__).resolve().parent.parent / "drivers"
    base.mkdir(parents=True, exist_ok=True)
    (base / "windows").mkdir(exist_ok=True)
    (base / "macos").mkdir(exist_ok=True)
    return base


def _get_candidate_driver_roots() -> List[Path]:
    """Return all driver search roots: next to the executable (if frozen) first, then persistent AppData/project drivers."""
    roots: List[Path] = []
    if getattr(sys, "frozen", False):
        exe_drivers = Path(sys.executable).resolve().parent / "drivers"
        if exe_drivers.is_dir():
            roots.append(exe_drivers)
    persistent = get_project_drivers_dir()
    if persistent not in roots:
        roots.append(persistent)
    return roots


def parse_inf_driver_names(inf_path: Path) -> List[str]:
    """Parse a Windows printer .inf file to extract candidate DriverName strings."""
    try:
        raw = inf_path.read_bytes()
        if b"\x00" in raw[:32]:
            text = raw.decode("utf-16le", errors="ignore")
        else:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("cp949", errors="ignore")
    except Exception:
        return []

    names: List[str] = []
    # Match lines like: "SINDOH D410/D420 Series PCL" = KOAW...
    for m in re.finditer(r'^\s*"([^"]+)"\s*=\s*[A-Za-z0-9_.\-]+', text, re.MULTILINE):
        candidate = m.group(1).strip()
        if any(
            k in candidate.upper()
            for k in ("SINDOH", "D4", "N6", "CM", "PCL", "PS", "SERIES", "GENERIC", "KONICA", "MINOLTA")
        ):
            if candidate not in names:
                names.append(candidate)
    return names


def _filter_real_files(paths: List[Path]) -> List[Path]:
    """Filter out macOS resource fork files (`._*`) and `__MACOSX` metadata directories."""
    result: List[Path] = []
    for p in paths:
        if p.name.startswith("._") or "__MACOSX" in p.parts:
            continue
        if p.suffix.lower() == ".zip":
            if not zipfile.is_zipfile(p):
                if p.name == "KM_Default_Driver.zip":
                    try:
                        p.unlink()
                    except Exception:
                        pass
                continue
        result.append(p)
    return result


def find_local_driver_source(custom_path: Optional[str] = None) -> Optional[Path]:
    """
    Locate driver archive/folder:
    1. User-specified custom path (if provided)
    2. Project `drivers/windows` or `drivers/macos` directory
    3. Existing SindohConnect cache (`%LOCALAPPDATA%/SindohConnect/drivers-cache/KM.zip`)
    """
    if custom_path:
        p = Path(custom_path)
        if p.exists():
            if p.is_file() and p.suffix.lower() == ".zip" and not zipfile.is_zipfile(p):
                return None
            return p

    sys_name = platform.system().lower()

    if sys_name == "windows":
        for drv_root in _get_candidate_driver_roots():
            win_dir = drv_root / "windows"
            if not win_dir.is_dir():
                continue
            infs = _filter_real_files(list(win_dir.rglob("*.inf")))
            if infs:
                return infs[0].parent
            zips = _filter_real_files(list(win_dir.rglob("*.zip")))
            if zips:
                return zips[0]
        # Check SindohConnect local cache on Windows
        local_appdata = os.environ.get("LOCALAPPDATA", "")
        if local_appdata:
            km_cache = Path(local_appdata) / "SindohConnect" / "drivers-cache" / "KM.zip"
            if km_cache.exists() and zipfile.is_zipfile(km_cache):
                return km_cache
    elif sys_name == "darwin":
        for drv_root in _get_candidate_driver_roots():
            mac_dir = drv_root / "macos"
            if not mac_dir.is_dir():
                continue
            for ext in ("*.pkg", "*.gz", "*.ppd", "*.zip", "*.dmg"):
                found = _filter_real_files(list(mac_dir.rglob(ext)))
                if found:
                    return found[0]
        km_mac_cache = Path.home() / "Library" / "Application Support" / "SindohConnect" / "drivers-cache" / "KM.zip"
        if km_mac_cache.exists() and zipfile.is_zipfile(km_mac_cache):
            return km_mac_cache

    return None


def ensure_driver_package(
    custom_path: Optional[str] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    prefer_default: bool = False,
    driver_family: str = "sindoh",
) -> Optional[Path]:
    """Find or download the Sindoh KM PCL or Konica Minolta Universal PCL6 driver package."""
    drv_root = get_project_drivers_dir()
    sys_name = platform.system().lower()

    if driver_family == "km_upd" and sys_name == "windows" and not custom_path:
        target_zip = drv_root / "windows" / "KM_UPD_PCL6.zip"
        if target_zip.is_file() and zipfile.is_zipfile(target_zip):
            if log_cb:
                log_cb(f"로컬 코니카미놀타 통합 드라이버 확인됨: {target_zip.name}")
            return target_zip
        try:
            if log_cb:
                log_cb("코니카미놀타 공식 Universal PCL6 통합 드라이버(약 98MB)를 다운로드하는 중...")
            req = urllib.request.Request(KM_UPD_PCL6_WIN_URL, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=120.0) as resp:
                target_zip.write_bytes(resp.read())
            if target_zip.exists() and zipfile.is_zipfile(target_zip):
                if log_cb:
                    log_cb(f"코니카미놀타 통합 드라이버 다운로드 완료 ({target_zip.stat().st_size // (1024*1024)}MB)")
                return target_zip
            target_zip.unlink(missing_ok=True)
        except Exception as e:
            target_zip.unlink(missing_ok=True)
            if log_cb:
                log_cb(f"코니카미놀타 통합 드라이버 다운로드 실패: {e}")
        return None

    if prefer_default:
        cached = drv_root / "windows" / "KM_Default_Driver.zip"
        existing = cached if cached.is_file() and zipfile.is_zipfile(cached) else None
    else:
        existing = find_local_driver_source(custom_path)
    if existing:
        if log_cb:
            log_cb(f"로컬 드라이버 패키지 확인됨: {existing.name}")
        return existing

    api_url = SINDOH_DEFAULT_DRV_API_WIN if sys_name == "windows" else SINDOH_DEFAULT_DRV_API_MAC
    target_sub = "windows" if sys_name == "windows" else "macos"
    target_zip = drv_root / target_sub / "KM_Default_Driver.zip"

    try:
        if log_cb:
            log_cb("신도리코 통합 드라이버 서버에서 KM 호환 드라이버를 다운로드하는 중...")
        with urllib.request.urlopen(api_url, timeout=30.0) as resp:
            raw_bytes = resp.read()

        # The Sindoh API endpoint returns a JSON metadata payload containing `content.downloadUrl`
        download_url = api_url
        try:
            meta = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(meta, dict) and "content" in meta and "downloadUrl" in meta["content"]:
                download_url = meta["content"]["downloadUrl"]
        except Exception:
            pass

        if download_url != api_url:
            if download_url.startswith("/"):
                download_url = "https://sindohconnect.sindoh.com" + download_url
            with urllib.request.urlopen(download_url, timeout=60.0) as dresp:
                target_zip.write_bytes(dresp.read())
        else:
            target_zip.write_bytes(raw_bytes)

        if target_zip.exists() and zipfile.is_zipfile(target_zip):
            if log_cb:
                log_cb(f"드라이버 다운로드 완료 ({target_zip.stat().st_size // (1024*1024)}MB)")
            return target_zip
        elif target_zip.exists():
            target_zip.unlink(missing_ok=True)
    except Exception as e:
        if target_zip.exists():
            target_zip.unlink(missing_ok=True)
        if log_cb:
            log_cb(f"온라인 드라이버 다운로드 생략 (OS 내장 호환 드라이버 사용 예정): {e}")

    return None


def _is_windows_admin() -> bool:
    if platform.system().lower() != "windows":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _find_installed_windows_driver() -> Optional[str]:
    """
    Check if a COLOR-capable Sindoh / Konica Minolta D-series or Universal PCL driver is already installed in Windows.
    Strictly excludes monochrome-only series (N4xx/N5xx/N6xx/N7xx/N9xx, M4xx, MF Series) so a color D410/D420
    printer is never accidentally bound to an existing monochrome Sindoh driver!
    """
    if platform.system().lower() != "windows":
        return None
    try:
        ps_check = (
            "Get-PrinterDriver -ErrorAction SilentlyContinue | "
            "Where-Object { "
            "  ($_.Name -match 'SINDOH|KONICA MINOLTA|bizhub') -and "
            "  ($_.Name -match 'D3[0-9]{2}|D4[0-9]{2}|D7[0-9]{2}|CM Series|Universal|C224|C225|C230|C284|C364|C258|C308|C368|bizhub C') -and "
            "  ($_.Name -notmatch 'N[456789][0-9]{2}|MF Series|M[456][0-9]{2}|Mono') "
            "} | Select-Object -First 1 -ExpandProperty Name"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_check],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        name = (proc.stdout or "").strip()
        return name if name else None
    except Exception:
        return None


def install_printer_windows(
    ip: str,
    printer_name: str,
    set_default: bool = False,
    custom_driver_path: Optional[str] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    dry_run: bool = False,
    device_model: str = "",
) -> InstallStepResult:
    """
    Install printer on Windows using pnputil + PowerShell PrintManagement cmdlets.
    - For Sindoh models: installs `SINDOH D470/D740/CM Series PCL` with verified clean DEVMODE & ExcelJobCtrl=0.
    - For native Konica Minolta `bizhub` models: installs official `KONICA MINOLTA Universal PCL` (UPD v3.9.13).
    """
    def log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    port_name = f"IP_{ip}"
    model_hint = device_model or printer_name
    use_km_upd = (not custom_driver_path) and _is_konica_bizhub_model(model_hint)
    is_mono = _is_monochrome_model(model_hint)
    log(f"[Windows] 프린터 설치 준비: {printer_name} ({port_name})")

    require_km = not custom_driver_path
    if use_km_upd:
        log("코니카미놀타 bizhub 기종 감지됨 → 공식 KONICA MINOLTA Universal PCL6 통합 드라이버를 설치합니다.")
        src = ensure_driver_package(custom_driver_path, log_cb=log_cb, prefer_default=True, driver_family="km_upd")
        if not src:
            return InstallStepResult(
                False,
                "코니카미놀타 드라이버 다운로드 실패",
                "KONICA MINOLTA Universal PCL6 패키지를 다운로드할 수 없습니다. 인터넷 연결을 확인해 주세요.",
            )
    else:
        if require_km:
            log("기존 설치 드라이버 대신 기본 KM 패키지를 설치합니다.")
        src = ensure_driver_package(custom_driver_path, log_cb=log_cb, prefer_default=require_km)
        if require_km and not src:
            return InstallStepResult(False, "KM 드라이버 패키지 준비 실패", "기본 KM 패키지를 다운로드할 수 없습니다. 인터넷 연결을 확인해 주세요.")
    extracted_dir: Optional[Path] = None
    inf_files: List[Path] = []
    candidate_driver_names: List[str] = []

    try:
        if src:
            if src.is_file() and src.suffix.lower() == ".zip" and zipfile.is_zipfile(src):
                extracted_dir = Path(tempfile.mkdtemp(prefix="sindoh_d410_drv_"))
                log(f"드라이버 압축 해제 중: {src.name}")
                with zipfile.ZipFile(src, "r") as zf:
                    zf.extractall(extracted_dir)
                inf_files = _filter_real_files(list(extracted_dir.rglob("*.inf")))
            elif src.is_file() and src.suffix.lower() == ".inf":
                inf_files = [src]
            elif src.is_dir():
                inf_files = _filter_real_files(list(src.rglob("*.inf")))

        # Prefer x64 INF when both win_x64 and win_x86 are present (e.g. Konica Minolta UPD ZIP)
        if len(inf_files) > 1:
            is_64 = "64" in platform.machine() or os.environ.get("PROCESSOR_ARCHITECTURE", "").endswith("64")
            preferred = [p for p in inf_files if ("x64" in str(p).lower() if is_64 else "x86" in str(p).lower())]
            if preferred:
                inf_files = preferred

        for inf in inf_files:
            parsed = parse_inf_driver_names(inf)
            for n in parsed:
                if n not in candidate_driver_names:
                    candidate_driver_names.append(n)

        if use_km_upd:
            km_upd_candidates = [
                n for n in candidate_driver_names if "KONICA MINOLTA UNIVERSAL PCL" in n.upper()
            ]
            # Prefer versioned name (e.g. KONICA MINOLTA Universal PCL v3.9.13) first, then unversioned
            km_upd_candidates.sort(key=lambda s: ("v3." not in s.lower(), len(s)))
            if not km_upd_candidates:
                return InstallStepResult(
                    False,
                    "코니카미놀타 드라이버 확인 실패",
                    "패키지에 KONICA MINOLTA Universal PCL 드라이버가 없습니다.",
                )
            candidate_driver_names = km_upd_candidates
        elif require_km:
            km_driver = "SINDOH D470/D740/CM Series PCL"
            if km_driver not in candidate_driver_names:
                return InstallStepResult(False, "KM 드라이버 패키지 확인 실패", "패키지에 SINDOH D470/D740/CM Series PCL 드라이버가 없습니다.")
            candidate_driver_names = [km_driver]

        # Custom driver selection retains the existing fallback behavior.
        for fallback_name in (() if require_km else (
            "SINDOH D410/D420 Series PCL",
            "SINDOH D410/D420 PCL",
            "SINDOH D400 Series PCL",
            "SINDOH D470/D740/CM Series PCL",
            "KONICA MINOLTA Universal PCL",
            "Microsoft PS Class Driver",
            "Microsoft IPP Class Driver",
            "Microsoft PCL6 Class Driver",
        )):
            if fallback_name not in candidate_driver_names:
                candidate_driver_names.append(fallback_name)

        if dry_run:
            chosen = candidate_driver_names[0] if candidate_driver_names else "Microsoft PCL6 Class Driver"
            log(f"[테스트 모드] 포트 {port_name} 및 드라이버 '{chosen}' 매핑 시뮬레이션 완료")
            return InstallStepResult(
                success=True,
                title="프린터 드라이버 설치 완료 (테스트 모드)",
                detail=f"{printer_name} ({ip}) - 드라이버: {chosen}",
                driver_used=chosen,
            )

        # Step 1: Stage INF files via pnputil
        for inf in inf_files:
            log(f"윈도우 드라이버 저장소에 INF 등록 중: {inf.name}")
            subprocess.run(
                ["pnputil.exe", "/add-driver", str(inf), "/install"],
                capture_output=True,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

        # Step 2: Run PowerShell script to register driver, TCP/IP port, and printer queue
        clean_dm_b64 = _build_clean_km_devmode_b64(printer_name)
        candidates_ps = ",".join(f"'{c.replace(chr(39), '')}'" for c in candidate_driver_names)
        ps_script = f"""
$ErrorActionPreference = 'Continue'
$ip = '{ip}'
$portName = '{port_name}'
$printerName = '{printer_name}'
$candidates = @({candidates_ps})
$chosenDriver = $null

foreach ($n in $candidates) {{
    $d = Get-PrinterDriver -Name $n -ErrorAction SilentlyContinue
    if (-not $d) {{
        Add-PrinterDriver -Name $n -ErrorAction SilentlyContinue | Out-Null
        $d = Get-PrinterDriver -Name $n -ErrorAction SilentlyContinue
    }}
    if ($d) {{
        $chosenDriver = $d.Name
        break
    }}
}}

if (-not $chosenDriver -and ${'true' if require_km else 'false'}) {{
    throw 'KM driver registration failed: SINDOH D470/D740/CM Series PCL'
}}
Write-Output "SELECTED_DRIVER=$chosenDriver"

if (-not $chosenDriver) {{
    $existing = Get-PrinterDriver | Where-Object {{
        (($_.Name -match 'SINDOH|KONICA') -and ($_.Name -match 'D3[0-9]{{2}}|D4[0-9]{{2}}|D7[0-9]{{2}}|CM Series|Universal') -and ($_.Name -notmatch 'N[456789][0-9]{{2}}|MF Series|Mono')) -or
        ($_.Name -match 'PS Class|IPP Class')
    }} | Select-Object -First 1
    if ($existing) {{
        $chosenDriver = $existing.Name
    }}
}}

if (-not $chosenDriver) {{
    & rundll32.exe printui.dll,PrintUIEntry /ia /m "Microsoft PS Class Driver" /h x64 /f "$env:windir\\inf\\ntprint.inf" | Out-Null
    Add-PrinterDriver -Name "Microsoft PS Class Driver" -ErrorAction SilentlyContinue | Out-Null
    $dPs = Get-PrinterDriver -Name "Microsoft PS Class Driver" -ErrorAction SilentlyContinue
    if ($dPs) {{
        $chosenDriver = $dPs.Name
    }} else {{
        & rundll32.exe printui.dll,PrintUIEntry /ia /m "Microsoft PCL6 Class Driver" /h x64 /f "$env:windir\\inf\\ntprint.inf" | Out-Null
        Add-PrinterDriver -Name "Microsoft PCL6 Class Driver" -ErrorAction SilentlyContinue | Out-Null
        $chosenDriver = "Microsoft PCL6 Class Driver"
    }}
}}

if (-not (Get-PrinterPort -Name $portName -ErrorAction SilentlyContinue)) {{
    Add-PrinterPort -Name $portName -PrinterHostAddress $ip -ErrorAction Stop
}}

if (Get-Printer -Name $printerName -ErrorAction SilentlyContinue) {{
    Remove-Printer -Name $printerName -ErrorAction SilentlyContinue
}}

Add-Printer -Name $printerName -DriverName $chosenDriver -PortName $portName -ErrorAction Stop
try {{
    Set-PrintConfiguration -PrinterName $printerName -Color ${'false' if is_mono else 'true'} -DuplexingMode OneSided -PaperSize A4 -ErrorAction SilentlyContinue
}} catch {{}}
try {{
    Set-PrintConfiguration -PrinterName $printerName -Color ${'false' if is_mono else 'true'} -DuplexingMode OneSided -ErrorAction SilentlyContinue
}} catch {{}}
try {{
    Set-PrintConfiguration -PrinterName $printerName -Color ${'false' if is_mono else 'true'} -ErrorAction SilentlyContinue
}} catch {{}}

# Apply KM/Sindoh PCL DEVMODE; Excel's separate UI preference is set below.
if ($chosenDriver -eq 'SINDOH D470/D740/CM Series PCL') {{
    try {{
        $cleanB64 = '{clean_dm_b64}'
        $cleanBytes = [Convert]::FromBase64String($cleanB64)
        $cfg = Get-PrintConfiguration -PrinterName $printerName -ErrorAction SilentlyContinue
        if ($cfg -and $cfg.PrintTicketXML -match '(<psf:ParameterInit name="[^"]*:PageDevmodeSnapshot"><psf:Value[^>]*>)([^<]+)(</psf:Value>)') {{
            $newXml = $cfg.PrintTicketXML.Replace($Matches[2], $cleanB64)
            Set-PrintConfiguration -PrinterName $printerName -PrintTicketXML $newXml -ErrorAction SilentlyContinue
        }}
        $regPrinter = "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Print\\Printers\\$printerName"
        if (Test-Path -LiteralPath $regPrinter) {{
            Set-ItemProperty -LiteralPath $regPrinter -Name 'Default DevMode' -Value $cleanBytes -ErrorAction SilentlyContinue
        }}
        $regPerUser = 'HKCU:\\Printers\\DevModePerUser'
        if (-not (Test-Path -LiteralPath $regPerUser)) {{
            New-Item -Path $regPerUser -Force -ErrorAction SilentlyContinue | Out-Null
        }}
        Set-ItemProperty -LiteralPath $regPerUser -Name $printerName -Value $cleanBytes -ErrorAction SilentlyContinue
    }} catch {{}}
}}

{_build_km_excel_preference_script()}

if (${'true' if set_default else 'false'}) {{
    try {{
        Set-ItemProperty -Path 'HKCU:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows' -Name 'LegacyDefaultPrinterMode' -Value 1 -Type DWord -ErrorAction SilentlyContinue
    }} catch {{}}
    try {{
        & rundll32.exe printui.dll,PrintUIEntry /y /n "$printerName" | Out-Null
    }} catch {{}}
    try {{
        (New-Object -ComObject WScript.Network).SetDefaultPrinter($printerName)
    }} catch {{}}
}}

Write-Output "SUCCESS_DRIVER=$chosenDriver"
"""
        log("TCP/IP 포트 생성 및 프린터 큐 등록 실행 중...")
        ps_file = Path(tempfile.gettempdir()) / f"sindoh_install_{os.getpid()}.ps1"
        try:
            ps_file.write_text(ps_script, encoding="utf-8-sig")
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps_file)],
                capture_output=True,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        finally:
            try:
                ps_file.unlink(missing_ok=True)
            except Exception:
                pass

        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        selected = re.search(r"SELECTED_DRIVER=(.+)", out)
        if selected:
            log(f"설치에 선택된 드라이버: {selected.group(1).strip()}")
        if "SUCCESS_EXCEL_JOB_CTRL=0" in out:
            log("MS-Excel에 의한 작업 분할 억제: 해제 설정 저장 확인 (32/64비트)")
        excel_warning = re.search(r"WARNING_EXCEL_JOB_CTRL=(.+)", out)
        if excel_warning:
            log(f"경고: Excel 작업 분할 억제 해제 설정 실패: {excel_warning.group(1).strip()}")
        m = re.search(r"SUCCESS_DRIVER=(.+)", out)
        if proc.returncode == 0 and m:
            drv_used = m.group(1).strip()
            log(f"프린터 등록 완료: {printer_name} (드라이버: {drv_used})")
            return InstallStepResult(
                success=True,
                title="프린터 설치 성공",
                detail=f"이름: {printer_name} / 포트: {port_name} / 드라이버: {drv_used}",
                driver_used=drv_used,
            )
        else:
            err_summary = out.strip().splitlines()[-1] if out.strip() else "알 수 없는 오류"
            log(f"프린터 등록 오류: {err_summary}")
            return InstallStepResult(
                success=False,
                title="프린터 설치 실패 (관리자 권한 확인 필요)",
                detail=err_summary[:200],
            )
    finally:
        if extracted_dir and extracted_dir.exists():
            shutil.rmtree(extracted_dir, ignore_errors=True)


def _find_installed_macos_ppd(printer_name: str = "") -> Optional[Path]:
    """Check if a Sindoh / Konica Minolta PPD is already installed in `/Library/Printers/PPDs/Contents/Resources`."""
    ppd_root = Path("/Library/Printers/PPDs/Contents/Resources")
    if ppd_root.exists():
        # 1. Match specific model code in printer_name first (e.g. D450 -> *D450*, D410 -> *D410*)
        m = re.search(r"(D3[0-9]{2}|D4[0-9]{2}|D7[0-9]{2}|CM[0-9]{4})", printer_name.upper())
        if m:
            code = m.group(1)
            specific = sorted(ppd_root.glob(f"*{code}*"))
            if specific:
                return specific[0]

        for pat in ("*D410*", "*D420*", "*D450*", "*D470*", "*SINDOH*", "*224e*", "*284e*", "*KONICA*"):
            matches = sorted(ppd_root.glob(pat))
            if matches:
                return matches[0]
    return None


def install_printer_macos(
    ip: str,
    printer_name: str,
    set_default: bool = False,
    custom_driver_path: Optional[str] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    dry_run: bool = False,
) -> InstallStepResult:
    """
    Install printer on macOS with zero password prompts by default:
      1. First try native IPP Everywhere / AirPrint (`ipp://<ip>/ipp/print -m everywhere`), which queries
         the Sindoh D410/D420 directly to build an exact model-specific PPD (A3/A4/B4, Color, Duplex, Toner levels)
         in <0.5s without any `.pkg` download or administrator password popup!
      2. Or use an already-installed Sindoh PPD in `/Library/Printers/PPDs/Contents/Resources/` with `socket://<ip>:9100`.
      3. Only if the user explicitly provided a custom `.pkg` path (`custom_driver_path`), install that `.pkg`.
    """
    def log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    queue_name = re.sub(r"[^A-Za-z0-9_]", "_", printer_name).strip("_") or "SINDOH_D410_D420"
    log(f"[macOS] CUPS 프린터 설치 준비: {printer_name} (Queue: {queue_name}, IP: {ip})")

    extracted_dir: Optional[Path] = None

    try:
        if dry_run:
            log(f"[테스트 모드] macOS lpadmin -p {queue_name} -v ipp://{ip}/ipp/print -m everywhere 시뮬레이션 완료")
            return InstallStepResult(
                success=True,
                title="macOS 프린터 설치 완료 (테스트 모드)",
                detail=f"CUPS 큐: {queue_name} (ipp://{ip}/ipp/print)",
                driver_used="SINDOH Native IPP Everywhere",
            )

        pkg_file: Optional[Path] = None
        ppd_file: Optional[Path] = None

        # Only use/install a custom driver package if the user explicitly specified `custom_driver_path`
        if custom_driver_path:
            src = find_local_driver_source(custom_driver_path)
            if src:
                if src.is_file() and src.suffix.lower() == ".zip" and zipfile.is_zipfile(src):
                    extracted_dir = Path(tempfile.mkdtemp(prefix="sindoh_mac_drv_"))
                    with zipfile.ZipFile(src, "r") as zf:
                        zf.extractall(extracted_dir)
                    pkgs = _filter_real_files(list(extracted_dir.rglob("*.pkg")))
                    ppds = _filter_real_files(list(extracted_dir.rglob("*.gz")) + list(extracted_dir.rglob("*.ppd")))
                    if pkgs:
                        pkg_file = pkgs[0]
                    if ppds:
                        ppd_file = ppds[0]
                elif src.is_file() and src.suffix.lower() == ".pkg":
                    pkg_file = src
                elif src.is_file() and src.suffix.lower() in (".gz", ".ppd"):
                    ppd_file = src

            if pkg_file and not ppd_file:
                log(f"지정된 macOS 드라이버 패키지 설치 중: {pkg_file.name}")
                osa_cmd = (
                    f'do shell script "installer -pkg \\"{pkg_file}\\" -target /" '
                    f'with prompt "신도리코 프린터 드라이버({pkg_file.name})를 설치하려면 맥 암호를 입력해 주세요." '
                    f'with administrator privileges'
                )
                subprocess.run(["osascript", "-e", osa_cmd], capture_output=True, text=True)
                ppd_file = _find_installed_macos_ppd(printer_name)

        # Remove any existing queue with the same name
        subprocess.run(["lpadmin", "-x", queue_name], capture_output=True)

        # Priority 1: If no custom PPD was forced, register via native IPP Everywhere (`ipp://<ip>/ipp/print -m everywhere`)
        # This queries the Sindoh MFP directly for its exact capabilities (A3/A4, Color, Duplex, Supplies) with ZERO password prompt!
        if not ppd_file:
            log("복합기에서 직접 기기 규격(A3/A4·컬러·양면·토너 정보)을 읽어 무설치(무암호) 등록 중...")
            cmd_ipp = [
                "lpadmin",
                "-p",
                queue_name,
                "-D",
                printer_name,
                "-L",
                ip,
                "-E",
                "-v",
                f"ipp://{ip}/ipp/print",
                "-m",
                "everywhere",
                "-o",
                "printer-is-shared=false",
            ]
            proc = subprocess.run(cmd_ipp, capture_output=True, text=True)
            if proc.returncode == 0:
                if set_default:
                    subprocess.run(["lpadmin", "-d", queue_name], capture_output=True)
                drv_label = "SINDOH Native IPP Everywhere (무암호 직결)"
                log(f"macOS 프린터 등록 완료: {printer_name} ({drv_label})")
                return InstallStepResult(
                    success=True,
                    title="macOS 프린터 설치 완료",
                    detail=f"{printer_name} ({ip}) - {drv_label}",
                    driver_used=drv_label,
                )

        # Priority 2: Socket 9100 with installed PPD or Generic PostScript/PCL fallback
        cmd = [
            "lpadmin",
            "-p",
            queue_name,
            "-D",
            printer_name,
            "-L",
            ip,
            "-E",
            "-v",
            f"socket://{ip}:9100",
        ]
        if ppd_file and ppd_file.exists():
            cmd.extend(["-P", str(ppd_file)])
            drv_label = ppd_file.name
        else:
            cmd.extend(["-m", "drv:///sample.drv/generic.ppd"])
            drv_label = "macOS Generic PostScript/PCL Driver"

        cmd.extend(["-o", "printer-is-shared=false"])
        log(f"CUPS lpadmin 포트 등록 실행 중 ({drv_label})...")
        proc = subprocess.run(cmd, capture_output=True, text=True)

        if proc.returncode == 0:
            if set_default:
                subprocess.run(["lpadmin", "-d", queue_name], capture_output=True)
            log(f"macOS 프린터 등록 완료: {printer_name}")
            return InstallStepResult(
                success=True,
                title="macOS 프린터 설치 완료",
                detail=f"{printer_name} ({ip}) - {drv_label}",
                driver_used=drv_label,
            )
        else:
            err = (proc.stderr or proc.stdout or "lpadmin 실행 오류").strip()
            return InstallStepResult(success=False, title="macOS 프린터 등록 실패", detail=err)

    finally:
        if extracted_dir and extracted_dir.exists():
            shutil.rmtree(extracted_dir, ignore_errors=True)


def install_printer_cross_platform(
    ip: str,
    printer_name: str,
    set_default: bool = False,
    custom_driver_path: Optional[str] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    dry_run: bool = False,
    device_model: str = "",
) -> InstallStepResult:
    """Dispatch printer installation according to current OS (Windows vs macOS)."""
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return install_printer_windows(
            ip=ip,
            printer_name=printer_name,
            set_default=set_default,
            custom_driver_path=custom_driver_path,
            log_cb=log_cb,
            dry_run=dry_run,
            device_model=device_model,
        )
    elif sys_name == "darwin":
        return install_printer_macos(
            ip=ip,
            printer_name=printer_name,
            set_default=set_default,
            custom_driver_path=custom_driver_path,
            log_cb=log_cb,
            dry_run=dry_run,
        )
    else:
        # Linux / CUPS fallback uses same lpadmin flow as macOS
        return install_printer_macos(
            ip=ip,
            printer_name=printer_name,
            set_default=set_default,
            custom_driver_path=custom_driver_path,
            log_cb=log_cb,
            dry_run=dry_run,
        )
