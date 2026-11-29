from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from core.printer_installer import install_printer_windows


class KmDriverSelectionTests(unittest.TestCase):
    def test_stages_km_package_even_with_existing_d450(self):
        with tempfile.TemporaryDirectory() as folder:
            inf = Path(folder) / 'km.inf'
            inf.write_text('"SINDOH D470/D740/CM Series PCL" = KM\n')
            calls = []

            def run(args, **kwargs):
                calls.append(args)
                if args[0] == 'pnputil.exe':
                    return SimpleNamespace(returncode=0, stdout='', stderr='')
                script = Path(args[-1]).read_text(encoding='utf-8-sig')
                self.assertIn("$candidates = @('SINDOH D470/D740/CM Series PCL')", script)
                self.assertIn('if (-not $chosenDriver -and $true)', script)
                self.assertLess(script.index('throw \'KM driver registration failed'), script.index('Add-Printer -Name'))
                return SimpleNamespace(returncode=0, stdout='SUCCESS_DRIVER=SINDOH D470/D740/CM Series PCL', stderr='')

            with patch('core.printer_installer._find_installed_windows_driver', return_value='SINDOH D450/D730/CM Series PCL') as existing, \
                 patch('core.printer_installer.ensure_driver_package', return_value=inf) as package, \
                 patch('core.printer_installer.subprocess.run', side_effect=run):
                result = install_printer_windows('192.0.2.10', 'KM test')
            self.assertTrue(result.success)
            existing.assert_not_called()
            package.assert_called_once_with(None, log_cb=None, prefer_default=True)
            self.assertEqual(calls[0][0], 'pnputil.exe')

    def test_missing_package_fails_without_reusing_installed_driver(self):
        with patch('core.printer_installer.ensure_driver_package', return_value=None), \
             patch('core.printer_installer.subprocess.run') as run:
            result = install_printer_windows('192.0.2.10', 'KM test')
        self.assertFalse(result.success)
        run.assert_not_called()

    def test_wrong_package_fails_before_printer_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            inf = Path(folder) / 'other.inf'
            inf.write_text('"SINDOH D450/D730/CM Series PCL" = OLD\n')
            with patch('core.printer_installer.ensure_driver_package', return_value=inf), \
                 patch('core.printer_installer.subprocess.run') as run:
                result = install_printer_windows('192.0.2.10', 'KM test')
            self.assertFalse(result.success)
            run.assert_not_called()
