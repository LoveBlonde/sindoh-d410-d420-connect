import http.server
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from core import diagnostics as diag
from core.ftp_scan_server import _ThreadingWebDavHTTPServer, _WebDavRequestHandler
from core.scanner_installer import configure_scanner_cross_platform


class DiagnosticTests(unittest.TestCase):
    def test_absent_windows_configuration_is_reported_per_item(self):
        with patch.object(diag.subprocess, 'run', return_value=SimpleNamespace(
            returncode=0, stdout='{"Firewall":false,"Run":""}')):
            results = diag._windows_scan_checks(50080)
        self.assertEqual([item.name for item in results], ['스캔 수신 방화벽', '로그인 시 자동 실행'])
        self.assertTrue(all(item.status == 'warning' for item in results))

    def test_real_receiver_response_and_selected_alternate_port(self):
        with tempfile.TemporaryDirectory() as folder:
            server = _ThreadingWebDavHTTPServer(
                ('127.0.0.1', 0), _WebDavRequestHandler, root_dir=Path(folder))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.server_address[1]
                self.assertTrue(diag.check_tcp('127.0.0.1', port))
                self.assertTrue(diag.check_webdav('127.0.0.1', port))
                self.assertEqual(list(Path(folder).iterdir()), [])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

    def test_unrelated_http_service_does_not_pass_receiver_check(self):
        class OtherService(http.server.BaseHTTPRequestHandler):
            def do_OPTIONS(self):
                self.send_response(200)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(('127.0.0.1', 0), OtherService)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            self.assertFalse(diag.check_webdav('127.0.0.1', server.server_address[1]))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_dry_run_makes_no_network_or_system_queries(self):
        with patch.object(diag, 'check_tcp') as tcp, patch.object(diag.subprocess, 'run') as run:
            result = diag.run_installation_checks('192.0.2.10', check_printer=True, check_scan=True, dry_run=True)
        tcp.assert_not_called()
        run.assert_not_called()
        self.assertEqual(result[0].status, 'manual')

    def test_local_success_does_not_claim_actual_scan_or_print_success(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(diag.platform, 'system', return_value='Linux'), \
                 patch.object(diag.subprocess, 'run', return_value=SimpleNamespace(returncode=1)), \
                 patch.object(diag, 'check_tcp', return_value=True), \
                 patch.object(diag, 'check_webdav', return_value=True) as webdav:
                results = diag.run_installation_checks('192.0.2.10', check_printer=True, check_scan=True,
                    scan_protocol='WEBDAV', scan_port=50081, scan_folder=folder,
                    client_ip='192.0.2.20', address_book_registered=False)
            webdav.assert_called_once_with('127.0.0.1', 50081, wait_seconds=3)
            by_name = {item.name: item for item in results}
            self.assertEqual(by_name['복합기 Ping'].status, 'warning')
            self.assertEqual(by_name['복합기 인쇄 포트'].status, 'pass')
            self.assertEqual(by_name['복합기 스캔 주소록 등록'].status, 'warning')
            self.assertEqual(by_name['복합기 → PC 스캔'].status, 'manual')
            self.assertEqual(by_name['실제 인쇄'].status, 'manual')
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_connection_and_folder_failures_are_reported(self):
        with patch.object(diag.platform, 'system', return_value='Linux'), \
             patch.object(diag.subprocess, 'run', side_effect=OSError), \
             patch.object(diag, 'check_tcp', return_value=False), \
             patch.object(diag, 'check_webdav', return_value=False):
            results = diag.run_installation_checks('192.0.2.10', check_printer=True, check_scan=True,
                scan_protocol='WEBDAV', scan_port=50080)
        by_name = {item.name: item.status for item in results}
        self.assertEqual(by_name['스캔 저장 폴더'], 'warning')
        self.assertEqual(by_name['복합기 웹 포트'], 'warning')
        self.assertEqual(by_name['WEBDAV 스캔 수신 서버'], 'warning')

    def test_scanner_returns_actual_receiver_port_and_registration_result(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch('core.scanner_installer.get_default_scan_folder', return_value=Path(folder)), \
                 patch('core.scanner_installer.get_client_ip_for_mfp', return_value='192.0.2.20'), \
                 patch('core.scanner_installer.ensure_background_ftp_agent', return_value=(True, 50081, 2121)), \
                 patch('core.scanner_installer.install_twain_driver_if_present', return_value=None), \
                 patch('core.scanner_installer.register_km_wcd_address_book', return_value=(False, 'Registration failed')), \
                 patch('core.scanner_installer.save_scan_profile'):
                result = configure_scanner_cross_platform('192.0.2.10', 'test')
            self.assertEqual(result.port, 50081)
            self.assertEqual(result.protocol, 'WEBDAV')
            self.assertFalse(result.address_book_registered)
