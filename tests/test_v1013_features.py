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


if __name__ == "__main__":
    unittest.main()
