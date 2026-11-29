import base64
import subprocess
import sys
import unittest
import uuid

from core.printer_installer import _build_km_excel_preference_script


@unittest.skipUnless(sys.platform == "win32", "Requires Windows registry")
class ExcelPreferenceTests(unittest.TestCase):
    def run_script(self, driver):
        # Exercise the real registry APIs in an isolated, disposable HKCU tree.
        root = "Software\\SindohConnectTests\\" + uuid.uuid4().hex
        preference = _build_km_excel_preference_script()
        # The namespace is part of the driver contract, not an arbitrary vendor
        # label. The former KONICA MINOLTA path saved successfully but was ignored.
        self.assertIn("'Software\\SINDOH\\'", preference)
        self.assertNotIn('KONICA MINOLTA', preference)
        preference = preference.replace("Software\\SINDOH", root)
        script = r'''
$ErrorActionPreference = 'Stop'
$chosenDriver = '__DRIVER__'
$printerName = "테스트 프린터 [1] O'Brien"
$root = '__ROOT__'
$path = $root + '\' + $chosenDriver + '\' + $printerName
try {
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, $view)
        try {
            $key = $hive.CreateSubKey($path)
            $key.SetValue('ExcelJobCtrl', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
            $key.SetValue('Unrelated', 'keep')
            $key.Dispose()
        } finally { $hive.Dispose() }
    }
    __PREFERENCE__
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, $view)
        try {
            $key = $hive.OpenSubKey($path)
            try {
                $expected = if ($chosenDriver -eq 'SINDOH D470/D740/CM Series PCL') { 0 } else { 1 }
                if ($key.GetValue('ExcelJobCtrl') -ne $expected) { throw 'Incorrect Excel preference' }
                if ($key.GetValueKind('ExcelJobCtrl') -ne [Microsoft.Win32.RegistryValueKind]::DWord) { throw 'Incorrect type' }
                if ($key.GetValue('Unrelated') -ne 'keep') { throw 'Unrelated preference changed' }
            } finally { $key.Dispose() }
        } finally { $hive.Dispose() }
    }
} finally {
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, $view)
        try { $hive.DeleteSubKeyTree($root, $false) } finally { $hive.Dispose() }
    }
}
'''.replace('__DRIVER__', driver).replace('__ROOT__', root).replace('__PREFERENCE__', preference)
        proc = subprocess.run(
            ['powershell', '-NoProfile', '-EncodedCommand',
             base64.b64encode(script.encode('utf-16le')).decode('ascii')],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn('WARNING_EXCEL_JOB_CTRL=', proc.stdout)
        return proc.stdout

    def test_disables_existing_excel_preference_in_both_views(self):
        self.assertIn('SUCCESS_EXCEL_JOB_CTRL=0', self.run_script('SINDOH D470/D740/CM Series PCL'))

    def test_leaves_unverified_drivers_unchanged(self):
        self.assertNotIn('SUCCESS_EXCEL_JOB_CTRL=', self.run_script('Microsoft PS Class Driver'))


if __name__ == '__main__':
    unittest.main()
