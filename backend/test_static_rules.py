"""Automated tests for the VibePen Semgrep rules.

Each case writes one small file, scans it, and checks that the rule fires
on the bad code (expected=True) and stays quiet on the safe code (expected=False).
Run from the backend folder:  python -m pytest test_static_rules.py -v
"""
import pytest

from detector import static_analyzer
from detector.static_analyzer import analyze_directory

CASES = [
    # (name, file name, file content, rule id, should it be flagged?)
    ("openai key written in code", "config.js",
     'const openaiKey = "sk-proj-FAKEFAKEFAKEFAKEFAKEFAKE1234";',
     "detect-vibe-openai-keys", True),
    ("openai key read from environment", "config.js",
     "const openaiKey = process.env.OPENAI_API_KEY;",
     "detect-vibe-openai-keys", False),

    ("generic api key written in code", "client.js",
     'const apiKey = "abcd1234efgh5678ijkl";',
     "detect-hardcoded-generic-api-key", True),
    ("api key read from environment", "client.js",
     "const apiKey = process.env.API_KEY;",
     "detect-hardcoded-generic-api-key", False),
    ("unquoted api key assignment", ".env",
     "API_KEY=sk_test_123456789",
     "detect-hardcoded-generic-api-key", True),
    ("unquoted secret key assignment", ".env",
     "SECRET_KEY=abc123xyz",
     "detect-hardcoded-generic-api-key", True),
    ("unquoted jwt secret assignment", ".env.production",
     "JWT_SECRET=JwtSigningSecret-789",
     "detect-hardcoded-generic-api-key", True),
    ("quoted smtp password assignment", ".env",
     'SMTP_PASS="MailAccountSecret-456"',
     "detect-hardcoded-generic-api-key", True),
    ("supabase key in source config", "config.ts",
     'const SUPABASE_KEY = "SupabasePrivateKey-321";',
     "detect-hardcoded-generic-api-key", True),
    ("quoted database password assignment", ".env",
     'DATABASE_PASSWORD="mysecretpassword"',
     "detect-hardcoded-password", True),
    ("unquoted database password assignment", ".env",
     "DB_PASSWORD=mysecretpassword",
     "detect-hardcoded-password", True),
    ("auth token assignment", ".env",
     "AUTH_TOKEN=tok_1234567890",
     "detect-hardcoded-generic-api-key", True),
    ("private key assignment", ".env",
     "PRIVATE_KEY=key_value_12345",
     "detect-hardcoded-generic-api-key", True),
    ("aws access key id assignment", ".env",
     "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
     "detect-hardcoded-generic-api-key", True),
    ("ordinary config variable", ".env",
     "LOG_LEVEL=debug",
     "detect-hardcoded-generic-api-key", False),
    ("placeholder api key", ".env",
     "API_KEY=your_api_key_here",
     "detect-hardcoded-generic-api-key", False),
    ("replace-with password placeholder", ".env.example",
     "JWT_SECRET=replace-with-a-long-random-secret",
     "detect-hardcoded-generic-api-key", False),
    ("example smtp password placeholder", ".env.example",
     "SMTP_PASS=example-password-value",
     "detect-hardcoded-generic-api-key", False),
    ("empty secret assignment", ".env",
     "SECRET_KEY=",
     "detect-hardcoded-generic-api-key", False),

    ("password written in code", "db.js",
     'const password = "SuperSecret123";',
     "detect-hardcoded-password", True),
    ("password read from environment", "db.js",
     "const password = process.env.DB_PASSWORD;",
     "detect-hardcoded-password", False),

    ("service role key in public VITE variable", "supabase.js",
     "const key = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;",
     "vibepen-secret-in-public-env", True),
    ("normal public VITE variable", "api.js",
     "const url = import.meta.env.VITE_API_URL;",
     "vibepen-secret-in-public-env", False),

    ("database open to everyone", "firestore.rules",
     "allow read, write: if true;",
     "vibepen-open-database", True),
    ("database requires login", "firestore.rules",
     "allow read, write: if request.auth != null;",
     "vibepen-open-database", False),
]


@pytest.mark.parametrize("name,filename,content,rule,expected", CASES, ids=[c[0] for c in CASES])
def test_rule(tmp_path, name, filename, content, rule, expected):
    (tmp_path / filename).write_text(content, encoding="utf-8")
    findings = analyze_directory(str(tmp_path))
    assert not any("error" in f for f in findings), findings
    flagged = rule in {f["type"] for f in findings}
    assert flagged == expected


@pytest.mark.parametrize(
    ("stdout", "returncode", "expected_error"),
    [
        ("", 2, "Scanner returned no output."),
        ('{"errors":[{}],"results":[]}', 2, "Scanner execution failed."),
        ("not JSON", 0, "Failed to parse backend scanning JSON matrix."),
    ],
)
def test_scanner_failures_are_reported(tmp_path, monkeypatch, stdout, returncode, expected_error):
    monkeypatch.setattr(static_analyzer.shutil, "which", lambda _command: "semgrep")
    monkeypatch.setattr(
        static_analyzer.subprocess,
        "run",
        lambda *_args, **_kwargs: type("Result", (), {"stdout": stdout, "returncode": returncode})(),
    )

    findings = analyze_directory(str(tmp_path))

    assert findings == [{"error": expected_error}]


def test_missing_rules_file_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(static_analyzer, "__file__", str(tmp_path / "static_analyzer.py"))

    findings = analyze_directory(str(tmp_path))

    assert len(findings) == 1
    assert findings[0]["error"].startswith("Configuration file missing at ")


def test_missing_semgrep_binary_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(static_analyzer.shutil, "which", lambda _command: None)

    findings = analyze_directory(str(tmp_path))

    assert findings == [{
        "error": "Semgrep is not installed. Run: python -m pip install semgrep"
    }]