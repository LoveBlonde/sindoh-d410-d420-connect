#!/usr/bin/env python3
"""
Sindoh / Konica Minolta MFP Admin Page Viewer (Built-in XSLT Reverse Proxy).
Launches without UAC prompt, pre-fills the last installed MFP IP, and opens the
MFP Web Connection (/wcd/) in a new window of the system's default browser with
full XSLT rendering — zero browser policies or extensions required.
"""

from __future__ import annotations

import os
import platform
import sys
import tkinter as tk
from tkinter import messagebox
import webbrowser

os.environ.setdefault("TK_SILENCE_DEPRECATION", "1")

import customtkinter as ctk

from core.wcd_xslt_proxy import (
    WcdXsltProxyServer,
    load_last_mfp_info,
    save_last_mfp_info,
)

COLOR_BG = "#FFFFFF"
COLOR_CARD = "#F7F8FA"
COLOR_BORDER = "#E5E8EB"
COLOR_PRIMARY = "#1E6BFF"
COLOR_PRIMARY_HOVER = "#1557D6"
COLOR_TEXT_DARK = "#191F28"
COLOR_TEXT_SUB = "#6B7684"
COLOR_SUCCESS = "#12B76A"


def _get_font() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "Malgun Gothic"
    if sys_name == "darwin":
        return "Apple SD Gothic Neo"
    return "Sans"


class AdminViewerApp(ctk.CTk):
    def __init__(self, initial_ip: str = "", initial_model: str = "", initial_scheme: str = "http") -> None:
        super().__init__()
        ctk.set_appearance_mode("light")
        self.font_family = _get_font()

        self.title("복합기 관리자 페이지 (XSLT 지원)")
        self.geometry("460x270")
        self.resizable(False, False)
        self.configure(fg_color=COLOR_BG)

        saved_ip, saved_model, saved_scheme = load_last_mfp_info()
        self.ip_var = tk.StringVar(value=initial_ip or saved_ip)
        self.model_label = initial_model or saved_model
        self.web_scheme = initial_scheme or saved_scheme or "http"

        self.proxy = WcdXsltProxyServer()
        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        try:
            self.lift()
            self.focus_force()
        except Exception:
            pass

    def _build_ui(self) -> None:
        container = ctk.CTkFrame(self, fg_color=COLOR_BG)
        container.pack(fill="both", expand=True, padx=26, pady=22)

        ctk.CTkLabel(
            container,
            text="복합기 관리자 페이지 입장",
            font=ctk.CTkFont(family=self.font_family, size=20, weight="bold"),
            text_color=COLOR_TEXT_DARK,
            anchor="w",
        ).pack(fill="x")

        sub_txt = (
            f"마지막 설치 복합기: {self.model_label}"
            if self.model_label
            else "최신 크롬·엣지에서도 XSLT 관리자 화면을 바로 열 수 있습니다."
        )
        ctk.CTkLabel(
            container,
            text=sub_txt,
            font=ctk.CTkFont(family=self.font_family, size=12),
            text_color=COLOR_TEXT_SUB,
            anchor="w",
        ).pack(fill="x", pady=(4, 14))

        ip_card = ctk.CTkFrame(
            container,
            fg_color=COLOR_CARD,
            corner_radius=8,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        ip_card.pack(fill="x", pady=(0, 14))

        ip_row = ctk.CTkFrame(ip_card, fg_color="transparent")
        ip_row.pack(fill="x", padx=14, pady=12)

        ctk.CTkLabel(
            ip_row,
            text="복합기 IP 주소",
            font=ctk.CTkFont(family=self.font_family, size=13, weight="bold"),
            text_color=COLOR_TEXT_DARK,
            width=96,
            anchor="w",
        ).pack(side="left")

        self.ip_entry = ctk.CTkEntry(
            ip_row,
            textvariable=self.ip_var,
            placeholder_text="예: 192.168.0.200",
            font=ctk.CTkFont(family=self.font_family, size=14),
            height=34,
        )
        self.ip_entry.pack(side="left", fill="x", expand=True, padx=(8, 0))
        self.ip_entry.bind("<Return>", lambda _e: self._on_open_admin())

        self.open_btn = ctk.CTkButton(
            container,
            text="🌐  관리자 페이지 입장",
            font=ctk.CTkFont(family=self.font_family, size=14, weight="bold"),
            fg_color=COLOR_PRIMARY,
            hover_color=COLOR_PRIMARY_HOVER,
            height=42,
            corner_radius=8,
            command=self._on_open_admin,
        )
        self.open_btn.pack(fill="x")

        self.status_lbl = ctk.CTkLabel(
            container,
            text="버튼을 누르면 기본 브라우저 새 창으로 복합기 관리자 페이지가 열립니다.",
            font=ctk.CTkFont(family=self.font_family, size=11),
            text_color=COLOR_TEXT_SUB,
            anchor="w",
            justify="left",
            wraplength=405,
        )
        self.status_lbl.pack(fill="x", pady=(10, 0))

    def _on_open_admin(self) -> None:
        raw_ip = self.ip_var.get().strip()
        if not raw_ip:
            messagebox.showwarning("IP 입력 필요", "접속할 복합기의 IP 주소를 입력해 주세요.")
            self.ip_entry.focus_set()
            return

        scheme = self.web_scheme
        clean_ip = raw_ip
        if clean_ip.lower().startswith("https://"):
            scheme = "https"
            clean_ip = clean_ip[8:].split("/", 1)[0]
        elif clean_ip.lower().startswith("http://"):
            scheme = "http"
            clean_ip = clean_ip[7:].split("/", 1)[0]
        else:
            clean_ip = clean_ip.split("/", 1)[0]

        save_last_mfp_info(clean_ip, self.model_label, scheme)
        proxy_url = self.proxy.start(target_ip=clean_ip, scheme=scheme)
        webbrowser.open_new(proxy_url)

        self.status_lbl.configure(
            text=f"✓ XSLT 변환 중계 실행 중 ({clean_ip} → {proxy_url})\n   관리자 페이지를 사용하는 동안에는 이 창을 닫지 마세요.",
            text_color=COLOR_SUCCESS,
        )

    def _on_close(self) -> None:
        self.proxy.stop()
        self.destroy()


def main() -> None:
    initial_ip = ""
    if "--ip" in sys.argv:
        idx = sys.argv.index("--ip")
        if idx + 1 < len(sys.argv):
            initial_ip = sys.argv[idx + 1]
    app = AdminViewerApp(initial_ip=initial_ip)
    if "--self-test" in sys.argv:
        app.after(200, app._on_close)
    app.mainloop()


if __name__ == "__main__":
    main()
