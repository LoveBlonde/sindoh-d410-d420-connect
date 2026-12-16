"""
Automatic Chrome & Edge XSLT Policy Setup for Konica Minolta / Sindoh MFP Web Connection (/wcd/).
Configures:
  - XSLTEnabled = 1 (DWORD)
  - ExtensionInstallForcelist += hlahhpnhgficldhfioiafojgdhcppklm;https://clients2.google.com/service/update2/crx
    (Official Chrome XSLT Polyfill extension)
Preserves all existing browser policy entries and avoids duplicates.
"""

from __future__ import annotations

import platform
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

XSLT_EXTENSION_ID = "hlahhpnhgficldhfioiafojgdhcppklm"
XSLT_UPDATE_URL = "https://clients2.google.com/service/update2/crx"
XSLT_FORCELIST_ENTRY = f"{XSLT_EXTENSION_ID};{XSLT_UPDATE_URL}"

BROWSER_POLICY_PATHS: Tuple[Tuple[str, str], ...] = (
    ("Chrome", r"SOFTWARE\Policies\Google\Chrome"),
    ("Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
)


@dataclass
class BrowserXsltResult:
    success: bool
    title: str
    detail: str
    configured_browsers: List[str]


def _next_unused_index(existing_names: List[str]) -> str:
    used = {str(n).strip() for n in existing_names}
    idx = 1
    while str(idx) in used:
        idx += 1
    return str(idx)


def _apply_policy_to_browser(browser_name: str, policy_subkey: str) -> Tuple[bool, str]:
    """Configure XSLTEnabled=1 and append XSLT Polyfill to ExtensionInstallForcelist for one browser."""
    import winreg

    access = winreg.KEY_READ | winreg.KEY_WRITE | getattr(winreg, "KEY_WOW64_64KEY", 0)
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, policy_subkey, 0, access) as base_key:
        winreg.SetValueEx(base_key, "XSLTEnabled", 0, winreg.REG_DWORD, 1)

    forcelist_subkey = f"{policy_subkey}\\ExtensionInstallForcelist"
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, forcelist_subkey, 0, access) as fl_key:
        existing_names: List[str] = []
        already_registered = False
        idx = 0
        while True:
            try:
                val_name, val_data, _ = winreg.EnumValue(fl_key, idx)
                existing_names.append(val_name)
                if isinstance(val_data, str) and val_data.strip().lower().startswith(XSLT_EXTENSION_ID):
                    already_registered = True
                idx += 1
            except OSError:
                break

        if not already_registered:
            next_name = _next_unused_index(existing_names)
            winreg.SetValueEx(fl_key, next_name, 0, winreg.REG_SZ, XSLT_FORCELIST_ENTRY)
            return True, f"{browser_name} XSLT 정책 및 확장 프로그램 자동 설치 등록 완료"
        return True, f"{browser_name} XSLT 정책 확인됨 (이미 등록됨)"


def configure_browser_xslt_windows(
    log_cb: Optional[Callable[[str], None]] = None,
    dry_run: bool = False,
) -> BrowserXsltResult:
    """Apply Chrome & Edge XSLT Polyfill policy on Windows so MFP admin pages open directly."""
    if dry_run:
        if log_cb:
            log_cb("[Dry-Run] Chrome / Edge XSLT Polyfill 자동 설치 정책 적용 시뮬레이션 완료")
        return BrowserXsltResult(
            success=True,
            title="브라우저 XSLT 설정 완료 (시뮬레이션)",
            detail="Chrome / Edge 복합기 관리자 페이지(XSLT) 자동 지원 시뮬레이션 완료",
            configured_browsers=["Chrome", "Edge"],
        )

    if platform.system().lower() != "windows":
        return BrowserXsltResult(
            success=True,
            title="브라우저 XSLT 설정 생략",
            detail="Windows 전용 정책 설정입니다.",
            configured_browsers=[],
        )

    configured: List[str] = []
    errors: List[str] = []

    for browser_name, subkey in BROWSER_POLICY_PATHS:
        try:
            ok, msg = _apply_policy_to_browser(browser_name, subkey)
            if ok:
                configured.append(browser_name)
                if log_cb:
                    log_cb(msg)
        except PermissionError:
            err = f"{browser_name}: 관리자 권한 필요"
            errors.append(err)
            if log_cb:
                log_cb(f"브라우저 XSLT 설정 경고 ({err})")
        except Exception as e:
            err = f"{browser_name}: {e}"
            errors.append(err)
            if log_cb:
                log_cb(f"브라우저 XSLT 설정 경고 ({err})")

    if configured and not errors:
        return BrowserXsltResult(
            success=True,
            title="크롬·엣지 XSLT 자동 지원 완료",
            detail=f"{', '.join(configured)}에 XSLT Polyfill 자동 설치 정책 적용됨 (브라우저 재시작 후 복합기 IP 접속 가능)",
            configured_browsers=configured,
        )
    if configured:
        return BrowserXsltResult(
            success=True,
            title="브라우저 XSLT 부분 적용",
            detail=f"{', '.join(configured)} 적용 완료 (일부 오류: {'; '.join(errors)})",
            configured_browsers=configured,
        )
    return BrowserXsltResult(
        success=False,
        title="브라우저 XSLT 설정 실패",
        detail="; ".join(errors) if errors else "정책 레지스트리를 기록하지 못했습니다.",
        configured_browsers=[],
    )
