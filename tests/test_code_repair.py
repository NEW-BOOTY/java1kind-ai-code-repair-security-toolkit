# Copyright © Devin B. Royal. All Rights Reserved.
"""
JAVA1KIND™ AI Code Repair & Security Toolkit — Test Suite
Product ID: J1K-CRS-003
"""

import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from core.code_repair import (
    BrokenImportDetector,
    CodeRepairScanner,
    DependencyScanner,
    InsecureConfigDetector,
    PythonSyntaxAnalyzer,
    RepairEngine,
    RepairProposal,
    SecretScanner,
    Severity,
)


class TestPythonSyntaxAnalyzer(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def _write(self, path, content):
        full = os.path.join(self.tmpdir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        Path(full).write_text(textwrap.dedent(content))

    def test_no_findings_on_valid_python(self):
        self._write("app.py", """
        def add(a: int, b: int) -> int:
            return a + b
        """)
        analyzer = PythonSyntaxAnalyzer()
        findings = analyzer.scan(self.tmpdir)
        self.assertEqual(len(findings), 0)

    def test_detects_syntax_error(self):
        self._write("broken.py", "def foo(:\n    pass\n")
        analyzer = PythonSyntaxAnalyzer()
        findings = analyzer.scan(self.tmpdir)
        self.assertGreater(len(findings), 0)
        self.assertEqual(findings[0].severity, Severity.HIGH.value)

    def test_multiple_files_scanned(self):
        self._write("good.py", "x = 1\n")
        self._write("bad.py", "def foo(:\n    pass\n")
        analyzer = PythonSyntaxAnalyzer()
        findings = analyzer.scan(self.tmpdir)
        self.assertEqual(len(findings), 1)
        self.assertIn("bad.py", findings[0].file_path)


class TestSecretScanner(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def _write(self, path, content):
        full = os.path.join(self.tmpdir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        Path(full).write_text(textwrap.dedent(content))

    def test_detects_hardcoded_api_key(self):
        self._write("config.py", 'API_KEY = "sk-abcdefghijklmnopqrstuvwxyz123456"\n')
        scanner = SecretScanner()
        findings = scanner.scan(self.tmpdir)
        self.assertGreater(len(findings), 0)
        self.assertEqual(findings[0].severity, Severity.CRITICAL.value)

    def test_no_findings_in_clean_file(self):
        self._write("config.py", "DEBUG = False\nALLOWED_HOSTS = ['example.com']\n")
        scanner = SecretScanner()
        findings = scanner.scan(self.tmpdir)
        self.assertEqual(len(findings), 0)

    def test_ignores_env_example_file(self):
        self._write(".env.example", "API_KEY=your_api_key_here\n")
        scanner = SecretScanner()
        findings = scanner.scan(self.tmpdir)
        self.assertEqual(len(findings), 0)


class TestDependencyScanner(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def _write(self, path, content):
        full = os.path.join(self.tmpdir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        Path(full).write_text(textwrap.dedent(content))

    def test_flags_missing_requirements_txt(self):
        self._write("app.py", "import flask\n")
        scanner = DependencyScanner()
        findings = scanner.scan(self.tmpdir)
        # Should flag missing requirements.txt
        titles = [f.title for f in findings]
        self.assertTrue(any("dependency manifest" in t.lower() for t in titles))

    def test_no_finding_when_requirements_exists(self):
        self._write("app.py", "import flask\n")
        self._write("requirements.txt", "flask>=3.0\n")
        scanner = DependencyScanner()
        findings = scanner.scan(self.tmpdir)
        req_findings = [f for f in findings if "dependency manifest" in f.title.lower()]
        self.assertEqual(len(req_findings), 0)


class TestInsecureConfigDetector(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def _write(self, path, content):
        full = os.path.join(self.tmpdir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        Path(full).write_text(textwrap.dedent(content))

    def test_detects_debug_true(self):
        self._write("settings.py", "DEBUG = True\n")
        detector = InsecureConfigDetector()
        findings = detector.scan(self.tmpdir)
        self.assertTrue(any("DEBUG" in f.title for f in findings))

    def test_detects_ssl_verify_false(self):
        self._write("app.py", "requests.get(url, verify=False)\n")
        detector = InsecureConfigDetector()
        findings = detector.scan(self.tmpdir)
        self.assertTrue(any("SSL" in f.title or "certificate" in f.title.lower() for f in findings))

    def test_no_findings_in_secure_config(self):
        self._write("settings.py", "DEBUG = False\nSECRET_KEY = 'x' * 50 + 'y' * 50\n")
        detector = InsecureConfigDetector()
        findings = detector.scan(self.tmpdir)
        debug_findings = [f for f in findings if "DEBUG" in f.title]
        self.assertEqual(len(debug_findings), 0)


class TestRepairEngine(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.backup_dir = tempfile.mkdtemp()

    def _write(self, path, content):
        full = os.path.join(self.tmpdir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        Path(full).write_text(content)
        return full

    def test_requires_approval_before_applying(self):
        engine = RepairEngine(self.backup_dir)
        proposal = RepairProposal(
            finding_id="f1", file_path="app.py", line_number=1,
            description="Fix debug", before="DEBUG = True", after="DEBUG = False",
            is_deterministic=True, approved=False
        )
        result = engine.apply_repair(proposal, self.tmpdir)
        self.assertFalse(result["success"])
        self.assertIn("not approved", result["error"])

    def test_applies_approved_repair(self):
        self._write("app.py", "DEBUG = True\nSECRET_KEY = 'abc'\n")
        engine = RepairEngine(self.backup_dir)
        proposal = RepairProposal(
            finding_id="f1", file_path="app.py", line_number=1,
            description="Fix debug", before="DEBUG = True", after="DEBUG = False",
            is_deterministic=True, approved=True
        )
        result = engine.apply_repair(proposal, self.tmpdir)
        self.assertTrue(result["success"])
        content = Path(os.path.join(self.tmpdir, "app.py")).read_text()
        self.assertIn("DEBUG = False", content)

    def test_creates_backup_before_repair(self):
        self._write("app.py", "DEBUG = True\n")
        engine = RepairEngine(self.backup_dir)
        proposal = RepairProposal(
            finding_id="f1", file_path="app.py", line_number=1,
            description="Fix debug", before="DEBUG = True", after="DEBUG = False",
            approved=True
        )
        result = engine.apply_repair(proposal, self.tmpdir)
        self.assertTrue(result["success"])
        self.assertIsNotNone(result.get("backup_path"))
        self.assertTrue(os.path.exists(result["backup_path"]))

    def test_rollback_restores_file(self):
        fpath = self._write("app.py", "DEBUG = True\n")
        engine = RepairEngine(self.backup_dir)
        proposal = RepairProposal(
            finding_id="f1", file_path="app.py", line_number=1,
            description="Fix debug", before="DEBUG = True", after="DEBUG = False",
            approved=True
        )
        result = engine.apply_repair(proposal, self.tmpdir)
        self.assertTrue(result["success"])
        # Rollback
        rollback_result = engine.rollback(result["backup_path"], fpath)
        self.assertTrue(rollback_result["success"])
        content = Path(fpath).read_text()
        self.assertIn("DEBUG = True", content)


class TestCodeRepairScanner(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def _write(self, path, content):
        full = os.path.join(self.tmpdir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        Path(full).write_text(textwrap.dedent(content))

    def test_scan_returns_report(self):
        self._write("app.py", "import flask\nDEBUG = True\n")
        scanner = CodeRepairScanner()
        report = scanner.scan(self.tmpdir)
        self.assertIsNotNone(report)
        self.assertEqual(report.project_path, self.tmpdir)

    def test_scan_aggregates_findings(self):
        self._write("app.py", 'API_KEY = "sk-abcdefghijklmnopqrstuvwxyz123456"\nDEBUG = True\n')
        scanner = CodeRepairScanner()
        report = scanner.scan(self.tmpdir)
        self.assertGreater(report.total_findings, 0)

    def test_export_report_json(self):
        self._write("app.py", "x = 1\n")
        scanner = CodeRepairScanner()
        report = scanner.scan(self.tmpdir)
        import tempfile
        outpath = os.path.join(tempfile.mkdtemp(), "report.json")
        scanner.export_report(report, outpath, "json")
        self.assertTrue(os.path.exists(outpath))
        import json
        data = json.loads(Path(outpath).read_text())
        self.assertEqual(data["product_id"], "J1K-CRS-003")

    def test_export_report_markdown(self):
        self._write("app.py", "DEBUG = True\n")
        scanner = CodeRepairScanner()
        report = scanner.scan(self.tmpdir)
        import tempfile
        outpath = os.path.join(tempfile.mkdtemp(), "report.md")
        scanner.export_report(report, outpath, "markdown")
        content = Path(outpath).read_text()
        self.assertIn("JAVA1KIND™", content)


if __name__ == "__main__":
    unittest.main(verbosity=2)

# Copyright © Devin B. Royal. All Rights Reserved.
