from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from core import browser_xslt
from core import diagnostics as diag
from core.snmp_discovery import _normalize_model_name


class PostItModelDiscoveryTests(unittest.TestCase):
    def test_sindoh_and_bizhub_color_models(self):
        cases = [
            ("SINDOH D410 Series", "SINDOH D410 Series"),
            ("SINDOH D422", "SINDOH D422 Series"),
            ("SINDOH N600 MFP", "SINDOH N600 Series"),
            ("KONICA MINOLTA bizhub C225dn", "KONICA MINOLTA bizhub C225dn"),
            ("KONICA MINOLTA bizhub C230", "KONICA MINOLTA bizhub C230"),
            ("KONICA MINOLTA bizhub C224e", "KONICA MINOLTA bizhub C224e"),
            ("KONICA MINOLTA bizhub C284e", "KONICA MINOLTA bizhub C284e"),
            ("KONICA MINOLTA bizhub C364e", "KONICA MINOLTA bizhub C364e"),
            ("KONICA MINOLTA bizhub C258", "KONICA MINOLTA bizhub C258"),
            ("KONICA MINOLTA bizhub C308", "KONICA MINOLTA bizhub C308"),
            ("KONICA MINOLTA bizhub C368", "KONICA MINOLTA bizhub C368"),
        ]
        for raw, expected in cases:
            model, is_target = _normalize_model_name(raw)
            self.assertEqual(model, expected, f"Failed for {raw}")
            self.assertTrue(is_target, f"Expected target=True for {raw}")

    def test_bizhub_monochrome_numeric_models(self):
        cases = [
            ("KONICA MINOLTA bizhub 287", "KONICA MINOLTA bizhub 287"),
            ("KONICA MINOLTA bizhub 367", "KONICA MINOLTA bizhub 367"),
            ("KONICA MINOLTA bizhub 128", "KONICA MINOLTA bizhub 128"),
            ("KONICA MINOLTA bizhub 136", "KONICA MINOLTA bizhub 136"),
        ]
        for raw, expected in cases:
            model, is_target = _normalize_model_name(raw)
            self.assertEqual(model, expected, f"Failed for {raw}")
            self.assertTrue(is_target, f"Expected target=True for {raw}")


class BrowserXsltTests(unittest.TestCase):
    def test_next_unused_index(self):
        self.assertEqual(browser_xslt._next_unused_index([]), "1")
        self.assertEqual(browser_xslt._next_unused_index(["1", "2"]), "3")
        self.assertEqual(browser_xslt._next_unused_index(["1", "3"]), "2")

    def test_dry_run_skips_registry(self):
        logs = []
        res = browser_xslt.configure_browser_xslt_windows(log_cb=logs.append, dry_run=True)
        self.assertTrue(res.success)
        self.assertEqual(res.configured_browsers, ["Chrome", "Edge"])
        self.assertTrue(logs)


class NonVbsPersistenceTests(unittest.TestCase):
    def test_ftp_scan_server_contains_no_vbs_generation(self):
        src = (Path(__file__).resolve().parent.parent / "core" / "ftp_scan_server.py").read_text(encoding="utf-8")
        self.assertNotIn("WScript.Shell", src)
        self.assertNotIn("wscript.exe", src)

    def test_diagnostics_accepts_direct_exe_startup_entry(self):
        with tempfile.TemporaryDirectory() as folder:
            fake_exe = Path(folder) / "SindohScanAgent.exe"
            fake_exe.write_bytes(b"MZ")
            run_val = f'"{fake_exe}" --daemon --webdav-port 50080 --port 2121'
            import json
            payload = json.dumps({"Firewall": True, "Run": run_val})
            with patch.object(diag.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=payload)):
                results = diag._windows_scan_checks(50080)
            by_name = {item.name: item.status for item in results}
            self.assertEqual(by_name["스캔 수신 방화벽"], "pass")
            self.assertEqual(by_name["로그인 시 자동 실행"], "pass")


class BizhubUpdRoutingTests(unittest.TestCase):
    def test_bizhub_routes_to_konica_universal_pcl_driver(self):
        from core.printer_installer import (
            _is_konica_bizhub_model,
            _is_monochrome_model,
            install_printer_windows,
        )

        self.assertTrue(_is_konica_bizhub_model("KONICA MINOLTA bizhub C224e"))
        self.assertTrue(_is_konica_bizhub_model("KONICA MINOLTA bizhub 287"))
        self.assertFalse(_is_konica_bizhub_model("SINDOH D410 Series"))
        self.assertFalse(_is_monochrome_model("KONICA MINOLTA bizhub C224e"))
        self.assertTrue(_is_monochrome_model("KONICA MINOLTA bizhub 287"))
        self.assertTrue(_is_monochrome_model("SINDOH N600 Series"))

        with tempfile.TemporaryDirectory() as folder:
            x64 = Path(folder) / "win_x64"
            x64.mkdir()
            inf = x64 / "KOAWOJ__.inf"
            inf.write_text(
                '"KONICA MINOLTA Universal PCL" = KOAWOJ\n'
                '"KONICA MINOLTA Universal PCL v3.9.13" = KOAWOJ\n',
                encoding="utf-8",
            )

            def fake_run(args, **kwargs):
                if args[0] == "pnputil.exe":
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                script = Path(args[-1]).read_text(encoding="utf-8-sig")
                self.assertIn("KONICA MINOLTA Universal PCL v3.9.13", script)
                self.assertIn("-PaperSize A4", script)
                self.assertIn("-Color $true", script)
                return SimpleNamespace(
                    returncode=0,
                    stdout="SUCCESS_DRIVER=KONICA MINOLTA Universal PCL v3.9.13",
                    stderr="",
                )

            with patch("core.printer_installer.ensure_driver_package", return_value=inf) as pkg, \
                 patch("core.printer_installer.subprocess.run", side_effect=fake_run):
                res = install_printer_windows(
                    "192.0.2.24",
                    "KONICA MINOLTA bizhub C224e",
                    device_model="KONICA MINOLTA bizhub C224e",
                )
            self.assertTrue(res.success)
            self.assertEqual(res.driver_used, "KONICA MINOLTA Universal PCL v3.9.13")
            pkg.assert_called_once_with(None, log_cb=None, prefer_default=True, driver_family="km_upd")


class WcdXsltProxyTests(unittest.TestCase):
    def test_xslt_proxy_transforms_xml_with_include_to_html(self):
        import http.server
        import threading
        import urllib.request
        from core.wcd_xslt_proxy import WcdXsltProxyServer

        class MockMfpHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/wcd/top.xml":
                    body = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<?xml-stylesheet type="text/xsl" href="top.xsl"?>'
                        "<MFP><ProductName>bizhub C224e</ProductName></MFP>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/xml; charset=utf-8")
                    self.send_header("Set-Cookie", "ID=abc123; Path=/; Secure")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/wcd/top.xsl":
                    body = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">'
                        '<xsl:include href="common.xsl"/>'
                        '<xsl:template match="/MFP"><html><body><h1><xsl:value-of select="ProductName"/></h1>'
                        '<xsl:call-template name="footer"/></body></html></xsl:template>'
                        "</xsl:stylesheet>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/xsl; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/wcd/common.xsl":
                    body = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">'
                        '<xsl:template name="footer"><p>WCD_OK</p></xsl:template>'
                        "</xsl:stylesheet>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/xsl; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

        mfp = http.server.HTTPServer(("127.0.0.1", 0), MockMfpHandler)
        mfp_port = mfp.server_address[1]
        t = threading.Thread(target=mfp.serve_forever, daemon=True)
        t.start()

        proxy = WcdXsltProxyServer()
        try:
            proxy_base = proxy.start(target_ip=f"127.0.0.1:{mfp_port}", scheme="http")
            with urllib.request.urlopen(f"{proxy_base}wcd/top.xml", timeout=5) as resp:
                ct = resp.headers.get("Content-Type", "")
                sc = resp.headers.get("Set-Cookie", "")
                html = resp.read().decode("utf-8")
            self.assertIn("text/html", ct.lower())
            self.assertIn("<h1>bizhub C224e</h1>", html)
            self.assertIn("<p>WCD_OK</p>", html)
            self.assertIn("ID=abc123", sc)
            self.assertNotIn("Secure", sc)
        finally:
            proxy.stop()
            mfp.shutdown()
            mfp.server_close()
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
