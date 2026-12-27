# Copyright © Devin B. Royal. All Rights Reserved.
"""
JAVA1KIND™ AI Code Repair & Security Toolkit
Product ID: J1K-CRS-003
Version: 1.0.0

Help customers diagnose, repair, secure, and stabilize broken or
insecure software projects. Local-first, approval-controlled.
Never executes untrusted project code without isolation and authorization.
"""

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional


sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent.parent / "SHARED-COMPONENTS"))

try:
    from security.security import scan_file_for_secrets, scan_text_for_secrets
except ImportError:
    # Inline fallback
    def scan_text_for_secrets(text):
        import re
        patterns = [
            re.compile(r'(?i)(api[_\-]?key|secret|password|token)\s*[:=]\s*[\'"]?[A-Za-z0-9+/=_\-]{16,}[\'"]?'),
            re.compile(r'sk-[A-Za-z0-9]{20,}'),
            re.compile(r'AKIA[0-9A-Z]{16}'),
            re.compile(r'-----BEGIN (RSA |EC )?PRIVATE KEY-----'),
        ]
        findings = []
        for i, p in enumerate(patterns):
            for m in p.finditer(text):
                findings.append({"pattern_index": i, "matched_text": m.group()[:40] + "...", "position": m.start()})
        return findings

    def scan_file_for_secrets(path):
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                content = fh.read()
            findings = scan_text_for_secrets(content)
            for f in findings: f["file"] = path
            return findings
        except Exception:
            return []


# ─────────────────────────────────────────────────────────────────── #
# SEVERITY LEVELS
# ─────────────────────────────────────────────────────────────────── #

class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingCategory(Enum):
    SYNTAX_ERROR = "syntax_error"
    SECURITY_SECRET = "security_secret"
    SECURITY_VULNERABILITY = "security_vulnerability"
    MISSING_DEPENDENCY = "missing_dependency"
    BROKEN_IMPORT = "broken_import"
    INSECURE_CONFIGURATION = "insecure_configuration"
    BUILD_FAILURE = "build_failure"
    TEST_FAILURE = "test_failure"
    ENVIRONMENT = "environment"
    CONFIGURATION = "configuration"


# ─────────────────────────────────────────────────────────────────── #
# FINDINGS
# ─────────────────────────────────────────────────────────────────── #

@dataclass
class CodeFinding:
    id: str
    category: str
    severity: str
    file_path: str
    line_number: Optional[int]
    title: str
    description: str
    proposed_repair: Optional[str] = None
    is_deterministic: bool = False   # True if auto-repair is deterministic
    is_ai_assisted: bool = False     # True if repair requires AI
    requires_human_review: bool = True
    cwe: Optional[str] = None       # CWE ID for security findings


@dataclass
class RepairProposal:
    finding_id: str
    file_path: str
    line_number: Optional[int]
    description: str
    before: str
    after: str
    is_deterministic: bool = False
    requires_ai: bool = False
    approved: bool = False
    applied: bool = False


@dataclass
class ScanReport:
    project_path: str
    scanned_at: int
    total_files_scanned: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    findings: list[CodeFinding] = field(default_factory=list)
    proposals: list[RepairProposal] = field(default_factory=list)
    languages_detected: list[str] = field(default_factory=list)
    scan_duration_ms: float = 0.0


# ─────────────────────────────────────────────────────────────────── #
# LANGUAGE DETECTION
# ─────────────────────────────────────────────────────────────────── #

LANG_EXTENSIONS = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
    ".go": "Go", ".rs": "Rust", ".java": "Java", ".rb": "Ruby",
    ".php": "PHP", ".cs": "C#", ".cpp": "C++", ".c": "C",
}
IGNORE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", "target"}


def detect_languages(root_path: str) -> list[str]:
    langs = set()
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fname in filenames:
            ext = Path(fname).suffix.lower()
            lang = LANG_EXTENSIONS.get(ext)
            if lang:
                langs.add(lang)
    return sorted(langs)


# ─────────────────────────────────────────────────────────────────── #
# PYTHON SYNTAX ANALYZER
# ─────────────────────────────────────────────────────────────────── #

class PythonSyntaxAnalyzer:
    """Detects Python syntax errors in source files."""

    def scan(self, root_path: str) -> list[CodeFinding]:
        findings = []
        for dirpath, dirnames, filenames in os.walk(root_path):
            dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
            for fname in filenames:
                if not fname.endswith(".py"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel = os.path.relpath(fpath, root_path)
                finding = self._check_file(fpath, rel)
                if finding:
                    findings.append(finding)
        return findings

    def _check_file(self, file_path: str, rel_path: str) -> Optional[CodeFinding]:
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as fh:
                source = fh.read()
            ast.parse(source, filename=file_path)
            return None
        except SyntaxError as e:
            import uuid
            return CodeFinding(
                id=str(uuid.uuid4())[:8],
                category=FindingCategory.SYNTAX_ERROR.value,
                severity=Severity.HIGH.value,
                file_path=rel_path,
                line_number=e.lineno,
                title=f"Python syntax error: {e.msg}",
                description=f"Syntax error at line {e.lineno}: {e.msg}\n"
                            f"Text: {e.text.strip() if e.text else 'N/A'}",
                proposed_repair=f"Review and fix line {e.lineno} of {rel_path}.",
                is_deterministic=False,
                requires_human_review=True,
                cwe="CWE-710",
            )


# ─────────────────────────────────────────────────────────────────── #
# SECRET SCANNER
# ─────────────────────────────────────────────────────────────────── #

class SecretScanner:
    """Detects hardcoded secrets, API keys, passwords in source files."""

    def scan(self, root_path: str) -> list[CodeFinding]:
        findings = []
        scannable_exts = {".py", ".js", ".ts", ".go", ".rb", ".php", ".env",
                          ".yaml", ".yml", ".json", ".toml", ".cfg", ".conf", ".ini"}
        for dirpath, dirnames, filenames in os.walk(root_path):
            dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
            for fname in filenames:
                if fname.startswith(".env") and "example" in fname.lower():
                    continue  # skip .env.example files
                ext = Path(fname).suffix.lower()
                if ext not in scannable_exts and not fname.startswith(".env"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel = os.path.relpath(fpath, root_path)
                raw_findings = scan_file_for_secrets(fpath)
                for f in raw_findings:
                    import uuid
                    findings.append(CodeFinding(
                        id=str(uuid.uuid4())[:8],
                        category=FindingCategory.SECURITY_SECRET.value,
                        severity=Severity.CRITICAL.value,
                        file_path=rel,
                        line_number=None,
                        title=f"Potential hardcoded secret detected in {rel}",
                        description=f"Pattern match near: {f.get('matched_text', '')} "
                                    f"at position {f.get('position', 0)}",
                        proposed_repair=(
                            "Move secret to an environment variable. "
                            "Remove from source control history with git-filter-repo. "
                            "Rotate the exposed credential immediately."
                        ),
                        is_deterministic=False,
                        requires_human_review=True,
                        cwe="CWE-798",
                    ))
        return findings


# ─────────────────────────────────────────────────────────────────── #
# DEPENDENCY SCANNER
# ─────────────────────────────────────────────────────────────────── #

class DependencyScanner:
    """Checks for missing or outdated dependencies."""

    def scan(self, root_path: str) -> list[CodeFinding]:
        findings = []
        # Python: check requirements.txt exists when .py files present
        req_file = Path(root_path) / "requirements.txt"
        pyproject_file = Path(root_path) / "pyproject.toml"
        pipfile = Path(root_path) / "Pipfile"
        has_py_files = any(Path(root_path).rglob("*.py"))
        has_dep_manifest = req_file.exists() or pyproject_file.exists() or pipfile.exists()

        if has_py_files and not has_dep_manifest:
            import uuid
            findings.append(CodeFinding(
                id=str(uuid.uuid4())[:8],
                category=FindingCategory.MISSING_DEPENDENCY.value,
                severity=Severity.MEDIUM.value,
                file_path=".",
                line_number=None,
                title="No Python dependency manifest found",
                description="Python files detected but no requirements.txt, pyproject.toml, or Pipfile found.",
                proposed_repair="Create a requirements.txt with pip freeze > requirements.txt",
                is_deterministic=False,
                requires_human_review=True,
            ))

        # Node.js: check package.json exists when .js/.ts files present
        pkg_json = Path(root_path) / "package.json"
        has_js_files = any(Path(root_path).rglob("*.js")) or any(Path(root_path).rglob("*.ts"))
        if has_js_files and not pkg_json.exists():
            import uuid
            findings.append(CodeFinding(
                id=str(uuid.uuid4())[:8],
                category=FindingCategory.MISSING_DEPENDENCY.value,
                severity=Severity.MEDIUM.value,
                file_path=".",
                line_number=None,
                title="No Node.js package.json found",
                description="JavaScript/TypeScript files detected but no package.json found.",
                proposed_repair="Run npm init to create package.json",
                is_deterministic=False,
                requires_human_review=True,
            ))

        return findings


# ─────────────────────────────────────────────────────────────────── #
# BROKEN IMPORT DETECTOR (Python)
# ─────────────────────────────────────────────────────────────────── #

class BrokenImportDetector:
    """Detects broken Python imports by analyzing import statements."""

    STDLIB_MODULES = {
        "os", "sys", "re", "json", "time", "datetime", "pathlib", "math",
        "random", "string", "collections", "itertools", "functools", "typing",
        "abc", "io", "hashlib", "hmac", "base64", "uuid", "threading",
        "subprocess", "shutil", "tempfile", "zipfile", "tarfile", "gzip",
        "copy", "enum", "dataclasses", "contextlib", "logging", "warnings",
        "unittest", "traceback", "inspect", "importlib", "pkgutil", "ast",
        "textwrap", "csv", "configparser", "urllib", "http", "socket",
        "ssl", "struct", "array", "queue", "heapq", "bisect", "decimal",
        "fractions", "statistics", "numbers", "cmath", "operator",
    }

    def scan(self, root_path: str) -> list[CodeFinding]:
        findings = []
        # Collect all local module names
        local_modules = set()
        for f in Path(root_path).rglob("*.py"):
            local_modules.add(f.stem)

        for dirpath, dirnames, filenames in os.walk(root_path):
            dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
            for fname in filenames:
                if not fname.endswith(".py"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel = os.path.relpath(fpath, root_path)
                try:
                    with open(fpath, encoding="utf-8", errors="ignore") as fh:
                        source = fh.read()
                    tree = ast.parse(source, filename=fpath)
                except SyntaxError:
                    continue

                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            mod_root = alias.name.split(".")[0]
                            if (mod_root not in self.STDLIB_MODULES
                                    and mod_root not in local_modules
                                    and not mod_root.startswith("_")):
                                # Check if likely installed
                                import uuid
                                findings.append(CodeFinding(
                                    id=str(uuid.uuid4())[:8],
                                    category=FindingCategory.BROKEN_IMPORT.value,
                                    severity=Severity.LOW.value,
                                    file_path=rel,
                                    line_number=node.lineno,
                                    title=f"Potentially uninstalled import: {alias.name}",
                                    description=f"Import '{alias.name}' at line {node.lineno} may not be installed. "
                                                f"Verify with: pip show {mod_root}",
                                    proposed_repair=f"Add '{mod_root}' to requirements.txt",
                                    is_deterministic=False,
                                    requires_human_review=True,
                                ))
        return findings


# ─────────────────────────────────────────────────────────────────── #
# INSECURE CONFIGURATION DETECTOR
# ─────────────────────────────────────────────────────────────────── #

class InsecureConfigDetector:
    """Detects common insecure configuration patterns."""

    INSECURE_PATTERNS = [
        (re.compile(r'DEBUG\s*=\s*True', re.IGNORECASE), "DEBUG mode enabled in production config",
         Severity.HIGH, "CWE-215", "Set DEBUG = False in production configuration."),
        (re.compile(r'SECRET_KEY\s*=\s*["\'](.{1,10})["\']'), "Weak or short secret key",
         Severity.HIGH, "CWE-321", "Use a cryptographically random secret key of at least 32 characters."),
        (re.compile(r'ALLOWED_HOSTS\s*=\s*\[\s*["\'\*]["\']'), "Wildcard ALLOWED_HOSTS",
         Severity.MEDIUM, "CWE-183", "Restrict ALLOWED_HOSTS to specific production domains."),
        (re.compile(r'ssl\s*=\s*False', re.IGNORECASE), "SSL disabled",
         Severity.HIGH, "CWE-319", "Enable SSL for database and service connections."),
        (re.compile(r'verify\s*=\s*False'), "SSL certificate verification disabled",
         Severity.HIGH, "CWE-295", "Never disable SSL certificate verification in production."),
        (re.compile(r'password\s*=\s*["\']password["\']', re.IGNORECASE), "Default/weak password in config",
         Severity.CRITICAL, "CWE-521", "Change all default passwords before deployment."),
    ]

    def scan(self, root_path: str) -> list[CodeFinding]:
        findings = []
        scannable = {".py", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json", ".env"}
        for dirpath, dirnames, filenames in os.walk(root_path):
            dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
            for fname in filenames:
                ext = Path(fname).suffix.lower()
                if ext not in scannable and not fname.startswith(".env"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel = os.path.relpath(fpath, root_path)
                try:
                    with open(fpath, encoding="utf-8", errors="ignore") as fh:
                        content = fh.read()
                except OSError:
                    continue

                for pattern, title, severity, cwe, repair in self.INSECURE_PATTERNS:
                    for m in pattern.finditer(content):
                        import uuid
                        line_num = content[:m.start()].count("\n") + 1
                        findings.append(CodeFinding(
                            id=str(uuid.uuid4())[:8],
                            category=FindingCategory.INSECURE_CONFIGURATION.value,
                            severity=severity.value,
                            file_path=rel,
                            line_number=line_num,
                            title=title,
                            description=f"Found at {rel}:{line_num}: {m.group()[:80]}",
                            proposed_repair=repair,
                            is_deterministic=True,
                            requires_human_review=True,
                            cwe=cwe,
                        ))
        return findings


# ─────────────────────────────────────────────────────────────────── #
# BACKUP MANAGER (pre-repair)
# ─────────────────────────────────────────────────────────────────── #

class PreRepairBackupManager:
    """Creates a snapshot before any repair is applied."""

    def create_backup(self, file_path: str, backup_dir: str) -> str:
        """Backup a single file. Returns backup path."""
        backup_path = Path(backup_dir) / f"{Path(file_path).name}.{int(time.time())}.bak"
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(file_path, backup_path)
        return str(backup_path)

    def restore(self, backup_path: str, original_path: str):
        """Restore a file from backup."""
        shutil.copy2(backup_path, original_path)


# ─────────────────────────────────────────────────────────────────── #
# REPAIR ENGINE
# ─────────────────────────────────────────────────────────────────── #

class RepairEngine:
    """
    Applies approved repair proposals to source files.
    NEVER applies repairs without explicit approval.
    Creates pre-repair backups automatically.
    """

    def __init__(self, backup_dir: str):
        self._backup = PreRepairBackupManager()
        self._backup_dir = backup_dir

    def apply_repair(self, proposal: RepairProposal, root_path: str) -> dict:
        """Apply a single approved repair. Requires proposal.approved = True."""
        if not proposal.approved:
            return {"success": False, "error": "Repair not approved. Set proposal.approved = True to apply."}

        abs_path = os.path.join(root_path, proposal.file_path)
        if not os.path.exists(abs_path):
            return {"success": False, "error": f"File not found: {proposal.file_path}"}

        # Create backup before modifying
        backup_path = self._backup.create_backup(abs_path, self._backup_dir)

        try:
            with open(abs_path, encoding="utf-8") as fh:
                content = fh.read()

            if proposal.before not in content:
                return {"success": False, "error": "Target content not found in file — may have already been modified.",
                        "backup_path": backup_path}

            new_content = content.replace(proposal.before, proposal.after, 1)
            with open(abs_path, "w", encoding="utf-8") as fh:
                fh.write(new_content)

            proposal.applied = True
            return {"success": True, "backup_path": backup_path, "file": proposal.file_path}
        except Exception as e:
            # Auto-restore on failure
            self._backup.restore(backup_path, abs_path)
            return {"success": False, "error": str(e), "backup_path": backup_path, "restored": True}

    def rollback(self, backup_path: str, original_path: str) -> dict:
        """Restore a file from its pre-repair backup."""
        if not os.path.exists(backup_path):
            return {"success": False, "error": "Backup file not found."}
        self._backup.restore(backup_path, original_path)
        return {"success": True, "restored_to": original_path}


# ─────────────────────────────────────────────────────────────────── #
# SCAN ORCHESTRATOR
# ─────────────────────────────────────────────────────────────────── #

class CodeRepairScanner:
    """
    Runs all scanners against a project and produces a consolidated ScanReport.
    Does NOT execute any project code.
    Does NOT apply repairs without explicit approval.
    """

    def __init__(self):
        self._syntax = PythonSyntaxAnalyzer()
        self._secrets = SecretScanner()
        self._deps = DependencyScanner()
        self._imports = BrokenImportDetector()
        self._insecure = InsecureConfigDetector()

    def scan(self, project_path: str) -> ScanReport:
        if not os.path.isdir(project_path):
            raise ValueError(f"Project path is not a directory: {project_path}")

        start = time.monotonic()
        all_findings: list[CodeFinding] = []

        # Count files
        file_count = sum(
            1 for _, _, files in os.walk(project_path)
            for f in files
            if Path(f).suffix.lower() in LANG_EXTENSIONS
        )

        # Run all scanners
        all_findings.extend(self._syntax.scan(project_path))
        all_findings.extend(self._secrets.scan(project_path))
        all_findings.extend(self._deps.scan(project_path))
        all_findings.extend(self._imports.scan(project_path))
        all_findings.extend(self._insecure.scan(project_path))

        # Count by severity
        counts = {s.value: 0 for s in Severity}
        for f in all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        elapsed = (time.monotonic() - start) * 1000

        return ScanReport(
            project_path=project_path,
            scanned_at=int(time.time()),
            total_files_scanned=file_count,
            total_findings=len(all_findings),
            critical_count=counts.get(Severity.CRITICAL.value, 0),
            high_count=counts.get(Severity.HIGH.value, 0),
            medium_count=counts.get(Severity.MEDIUM.value, 0),
            low_count=counts.get(Severity.LOW.value, 0),
            findings=all_findings,
            languages_detected=detect_languages(project_path),
            scan_duration_ms=round(elapsed, 2),
        )

    def export_report(self, report: ScanReport, output_path: str, format: str = "json"):
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        if format == "json":
            from dataclasses import asdict
            data = {
                "product_id": "J1K-CRS-003",
                "project_path": report.project_path,
                "scanned_at": report.scanned_at,
                "summary": {
                    "total_files": report.total_files_scanned,
                    "total_findings": report.total_findings,
                    "critical": report.critical_count,
                    "high": report.high_count,
                    "medium": report.medium_count,
                    "low": report.low_count,
                    "languages": report.languages_detected,
                    "scan_duration_ms": report.scan_duration_ms,
                },
                "findings": [asdict(f) for f in report.findings],
                "copyright": "Copyright © Devin B. Royal. All Rights Reserved.",
            }
            Path(output_path).write_text(json.dumps(data, indent=2))
        elif format == "markdown":
            Path(output_path).write_text(self._to_markdown(report))

    def _to_markdown(self, report: ScanReport) -> str:
        lines = [
            "# JAVA1KIND™ AI Code Repair & Security Report",
            f"**Product:** J1K-CRS-003  |  **Project:** {report.project_path}",
            f"**Scanned:** {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(report.scanned_at))}",
            "",
            "## Summary",
            f"| Severity | Count |",
            f"|----------|-------|",
            f"| 🔴 Critical | {report.critical_count} |",
            f"| 🟠 High | {report.high_count} |",
            f"| 🟡 Medium | {report.medium_count} |",
            f"| 🔵 Low | {report.low_count} |",
            f"| **Total** | **{report.total_findings}** |",
            "",
            "## Findings",
            "",
        ]
        for f in report.findings:
            emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "ℹ️"}.get(f.severity, "•")
            lines.append(f"### {emoji} {f.title}")
            lines.append(f"**File:** `{f.file_path}`" + (f" **Line:** {f.line_number}" if f.line_number else ""))
            lines.append(f"**Category:** {f.category}  |  **Severity:** {f.severity}")
            if f.cwe:
                lines.append(f"**CWE:** [{f.cwe}](https://cwe.mitre.org/data/definitions/{f.cwe.replace('CWE-', '')}.html)")
            lines.append(f"\n{f.description}")
            if f.proposed_repair:
                lines.append(f"\n**Proposed Repair:** {f.proposed_repair}")
            lines.append("")
        lines.append("---")
        lines.append("_Copyright © Devin B. Royal. All Rights Reserved._")
        return "\n".join(lines)


# Copyright © Devin B. Royal. All Rights Reserved.
