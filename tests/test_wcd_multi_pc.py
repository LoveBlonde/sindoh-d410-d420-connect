import http.server
import os
import threading
import unittest
import urllib.parse

from core.scanner_installer import (
    find_existing_wcd_entry_ip,
    register_km_wcd_address_book,
)


class _MockSindohWcdState:
    def __init__(self, require_admin: bool = False, reject_webdav: bool = False):
        self.lock = threading.Lock()
        self.active_session: str | None = None
        self.admin_sessions: set[str] = set()
        self.require_admin = require_admin
        self.reject_webdav = reject_webdav
        self.entries: list[dict[str, str]] = []
        self.logout_count = 0
        self.next_session_id = 1


def _make_handler(state: _MockSindohWcdState):
    class MockWcdHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _get_sid(self) -> str:
            cookie = self.headers.get("Cookie", "")
            for part in cookie.split(";"):
                part = part.strip()
                if part.startswith("ID="):
                    return part[3:]
            return ""

        def _send_text(self, status: int, body: str, set_cookie: str | None = None):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            if set_cookie:
                self.send_header("Set-Cookie", f"ID={set_cookie}; Path=/")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            sid = self._get_sid()
            if self.path.startswith("/wcd/index.html"):
                with state.lock:
                    if state.active_session is not None and state.active_session != sid:
                        self._send_text(200, "<?xml version='1.0'?><Error>SessionBusy</Error>")
                        return
                    new_sid = f"S{state.next_session_id}"
                    state.next_session_id += 1
                    state.active_session = new_sid
                self._send_text(200, "<html>OK</html>", set_cookie=new_sid)
                return

            if self.path.startswith("/wcd/system_device.xml"):
                self._send_text(200, "<?xml version='1.0'?><Device>D420</Device>")
                return

            if self.path.startswith("/wcd/abbr.xml"):
                with state.lock:
                    items = "".join(
                        f"<Abbr><AbbrNo>{i+1}</AbbrNo><Name>{e['name']}</Name><Address>{e['ip']}</Address></Abbr>"
                        for i, e in enumerate(state.entries)
                    )
                self._send_text(200, f"<?xml version='1.0'?><AbbrList><Token>TOK1</Token>{items}</AbbrList>")
                return

            if self.path.startswith("/wcd/abbr_edit.xml"):
                self._send_text(200, "<?xml version='1.0'?><Edit><Token>TOK2</Token></Edit>")
                return

            self._send_text(404, "<Error>NotFound</Error>")

        def do_POST(self):
            sid = self._get_sid()
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="ignore")
            params = urllib.parse.parse_qs(raw, keep_blank_values=True)
            func = params.get("func", [""])[0]

            if self.path.startswith("/wcd/ulogin.cgi"):
                if func == "PSL_LP0_OUT":
                    with state.lock:
                        if state.active_session == sid:
                            state.active_session = None
                        state.admin_sessions.discard(sid)
                        state.logout_count += 1
                    self._send_text(200, "<?xml version='1.0'?><Result>LoggedOut</Result>")
                    return
                if func == "PSL_LP0_LOG":
                    pw = params.get("password", [""])[0]
                    if pw == "1234567812345678":
                        with state.lock:
                            state.admin_sessions.add(sid)
                        self._send_text(200, "<?xml version='1.0'?><Result>AdminOK</Result>")
                        return
                    self._send_text(200, "<?xml version='1.0'?><ErrCode>InvalidPassword</ErrCode>")
                    return

            if self.path.startswith("/wcd/scan.cgi"):
                with state.lock:
                    if state.active_session != sid:
                        self._send_text(200, "<?xml version='1.0'?><ErrCode>SessionBusy</ErrCode>")
                        return
                    if func == "PSL_C_ABR_NEW":
                        self._send_text(200, "<?xml version='1.0'?><Result>Ready</Result>")
                        return
                    if func == "PSL_C_ABR_DEL":
                        idx = int(params.get("C_ABR_H_NUM", ["0"])[0]) - 1
                        if 0 <= idx < len(state.entries):
                            state.entries.pop(idx)
                        self._send_text(200, "<?xml version='1.0'?><Result>Deleted</Result>")
                        return
                    if func in ("PSL_C_A_DAV_PTR", "PSL_C_A_FTP_PTR"):
                        if state.require_admin and sid not in state.admin_sessions:
                            self._send_text(200, "<?xml version='1.0'?><ErrCode>AdminRequired</ErrCode>")
                            return
                        if func == "PSL_C_A_DAV_PTR" and state.reject_webdav:
                            self._send_text(200, "<?xml version='1.0'?><ErrCode>WebDavDisabled</ErrCode>")
                            return
                        name = params.get("T_NAM", [""])[0]
                        host = params.get("T_HOS", [""])[0]
                        state.entries.append({"name": name, "ip": host, "func": func})
                        self._send_text(200, "<?xml version='1.0'?><Result>OK</Result>")
                        return

            self._send_text(400, "<?xml version='1.0'?><ErrCode>BadRequest</ErrCode>")

    return MockWcdHandler


class TestWcdMultiPcRegistration(unittest.TestCase):
    def _start_server(self, state: _MockSindohWcdState):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, f"127.0.0.1:{port}"

    def test_three_pcs_sequential_registration_with_strict_session_lock_and_proxy(self):
        state = _MockSindohWcdState()
        srv, addr = self._start_server(state)
        old_proxy = os.environ.get("HTTP_PROXY")
        os.environ["HTTP_PROXY"] = "http://127.0.0.1:9"
        try:
            for idx, (name, ip) in enumerate(
                [("PC1-Kim", "192.168.0.11"), ("PC2-Lee", "192.168.0.12"), ("PC3-Park", "192.168.0.13")],
                start=1,
            ):
                # Pre-check + register must both cleanly release WCD session
                self.assertIsNone(find_existing_wcd_entry_ip(addr, name))
                ok, msg = register_km_wcd_address_book(
                    mfp_ip=addr,
                    scan_name=name,
                    client_ip=ip,
                    protocol="WEBDAV",
                    max_retries=2,
                    retry_delay_sec=0.05,
                )
                self.assertTrue(ok, f"PC #{idx} failed: {msg}")

            self.assertEqual(len(state.entries), 3)
            self.assertIsNone(state.active_session)
            self.assertGreaterEqual(state.logout_count, 6)
        finally:
            if old_proxy is None:
                os.environ.pop("HTTP_PROXY", None)
            else:
                os.environ["HTTP_PROXY"] = old_proxy
            srv.shutdown()
            srv.server_close()

    def test_admin_required_falls_back_to_default_km_password(self):
        state = _MockSindohWcdState(require_admin=True)
        srv, addr = self._start_server(state)
        try:
            ok, msg = register_km_wcd_address_book(
                mfp_ip=addr,
                scan_name="OfficePC",
                client_ip="192.168.0.25",
                protocol="WEBDAV",
                admin_password="",
                max_retries=1,
                retry_delay_sec=0.05,
            )
            self.assertTrue(ok, f"Admin fallback failed: {msg}")
            self.assertEqual(len(state.entries), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_webdav_disabled_returns_clear_error_hint(self):
        state = _MockSindohWcdState(reject_webdav=True)
        srv, addr = self._start_server(state)
        try:
            ok, msg = register_km_wcd_address_book(
                mfp_ip=addr,
                scan_name="OfficePC",
                client_ip="192.168.0.26",
                protocol="WEBDAV",
                max_retries=1,
                retry_delay_sec=0.05,
            )
            self.assertFalse(ok)
            self.assertIn("WebDavDisabled", msg)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
