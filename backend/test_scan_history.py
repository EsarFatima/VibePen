import io
import shutil
import stat
import struct
import subprocess
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app as application
import auth
import db
import detector.package_checker as package_checker
import detector.static_analyzer as static_analyzer
from scan_history import record_scan
from detector.dynamic.results import ScanResults


@pytest.fixture()
def api(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    db.Base.metadata.create_all(engine)
    testing_sessions = sessionmaker(bind=engine, autoflush=False)

    def override_get_db():
        session = testing_sessions()
        try:
            yield session
        finally:
            session.close()

    application.app.dependency_overrides[db.get_db] = override_get_db
    monkeypatch.setattr(auth, "COOKIE_SECURE", False)
    client = TestClient(application.app)
    try:
        yield client, testing_sessions
    finally:
        client.close()
        application.app.dependency_overrides.clear()
        engine.dispose()


def create_user(testing_sessions, email: str) -> int:
    session = testing_sessions()
    user = db.User(
        name=email.split("@", maxsplit=1)[0],
        email=email,
        password_hash=auth.hasher.hash("test-password"),
        email_verified=True,
    )
    session.add(user)
    session.commit()
    user_id = user.id
    session.close()
    return user_id


def login(client: TestClient, email: str) -> None:
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": "test-password"},
        headers=same_origin_headers(),
    )
    assert response.status_code == 200


def same_origin_headers() -> dict[str, str]:
    return {"Origin": auth.APP_URL}


def sample_report(target: str = "https://example.test") -> dict:
    return {
        "target": target,
        "scan_type": "URL",
        "risk_score": 4.5,
        "total_findings": 1,
        "severity_counts": {"low": 1},
        "findings": [{"type": "sample", "severity": "low"}],
    }


def make_zip(
    entries: list[tuple[str, bytes]] | None = None,
    compression: int = zipfile.ZIP_STORED,
) -> bytes:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=compression) as zipped:
        if entries is None:
            entries = [("src/example.py", b"print('safe')\n")]
        for name, content in entries:
            zipped.writestr(name, content)
    return archive.getvalue()


def make_large_upload_zip(tmp_path: Path, payload_size: int) -> Path:
    source_path = tmp_path / "large-readme.md"
    archive_path = tmp_path / "large-project.zip"
    with source_path.open("wb") as source:
        source.truncate(payload_size)
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as zipped:
        zipped.write(source_path, "README.md")
        zipped.writestr(".env", "DB_PASSWORD=LargeArchiveFixtureSecret-12345\n")
    return archive_path


def make_git_backed_project_zip(tmp_path: Path) -> bytes:
    project = tmp_path / "Incozi"
    project.mkdir()
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    subprocess.run(["git", "-C", str(project), "config", "user.email", "test@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(project), "config", "user.name", "Test"], check=True)

    files = {
        ".gitignore": ".env\n.env.*\n",
        "README.md": "API_KEY=DocumentationExampleCredential-123\n",
        "backend/config.js": 'const API_KEY = "NestedConfigApiSecret-12345";\n',
        "backend/auth.js": 'const JWT_SECRET = "NestedJwtSigningSecret-789";\n',
        "frontend/config.ts": 'export const SUPABASE_KEY = "FrontendSupabaseKey-98765";\n',
        "history.txt": "SUPABASE_KEY=HistoryOnlySecret-654321\n",
    }
    for relative_path, content in files.items():
        path = project / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    subprocess.run(["git", "-C", str(project), "add", ".gitignore", "README.md", "backend", "frontend", "history.txt"], check=True)
    subprocess.run(["git", "-C", str(project), "commit", "-qm", "initial project"], check=True)
    (project / "history.txt").write_text("No credentials in the current file.\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(project), "add", "history.txt"], check=True)
    subprocess.run(["git", "-C", str(project), "commit", "-qm", "remove historical credential"], check=True)
    (project / ".git" / "historical-secret.txt").write_text(
        "API_KEY=GitHistoryOnlySecret-12345\n",
        encoding="utf-8",
    )

    env_files = {
        ".env": (
            "DB_PASSWORD=R3alisticDatabasePass-123\n"
            "JWT_SECRET=JwtSigningSecret-789\n"
            "SMTP_PASS=MailAccountSecret-456\n"
            "SUPABASE_KEY=SupabasePrivateKey-321\n"
        ),
        ".env.production": (
            "API_KEY=ProductionApiSecret-12345\n"
            "ACCESS_TOKEN=ProductionAccessToken-45678\n"
            "PRIVATE_KEY=ProductionPrivateKey-90123\n"
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        ),
        ".env.example": (
            "DB_PASSWORD=your-database-password\n"
            "JWT_SECRET=replace-with-a-long-random-secret\n"
            "SMTP_PASS=example-password-value\n"
            "SUPABASE_KEY=placeholder\n"
            "LOG_LEVEL=info\n"
        ),
    }
    for relative_path, content in env_files.items():
        (project / relative_path).write_text(content, encoding="utf-8")
    assets = project / "assets"
    assets.mkdir()
    (assets / "image.png").write_bytes(b"\x89PNG\r\n\x1a\nAPI_KEY=BinaryOnlySecret-12345\x00")

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zipped:
        for path in project.rglob("*"):
            if path.is_file():
                zipped.write(path, path.relative_to(project).as_posix())
    return archive.getvalue()


def make_symlink_zip() -> bytes:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zipped:
        link = zipfile.ZipInfo("src/link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        zipped.writestr(link, "target.py")
    return archive.getvalue()


def make_unsupported_compression_zip() -> bytes:
    archive = bytearray(make_zip())
    local_header = archive.find(b"PK\x03\x04")
    central_header = archive.find(b"PK\x01\x02")
    struct.pack_into("<H", archive, local_header + 8, 99)
    struct.pack_into("<H", archive, central_header + 10, 99)
    return bytes(archive)


def mock_zip_scanners(monkeypatch) -> None:
    monkeypatch.setattr(
        static_analyzer,
        "analyze_directory_with_summary",
        lambda _path: ([], {"files_scanned": 1, "files_not_scanned": 0, "git_history_scanned": False}),
    )
    monkeypatch.setattr(package_checker, "check_packages", lambda _path: [])


def mock_live_scanners(monkeypatch) -> None:
    profile = type(
        "Profile",
        (),
        {"kind": "generic", "label": "Website", "supported": True, "message": ""},
    )()
    monkeypatch.setattr(application, "detect_target", lambda _target: profile)
    monkeypatch.setattr(application, "run_generic_checks", lambda _target: [])
    monkeypatch.setattr(application, "scan_target_network", lambda _target: {})
    monkeypatch.setattr(application, "safe_secret_findings", lambda _target: [])


def test_scan_failure_is_not_returned_as_a_clean_report(api, monkeypatch):
    client, _ = api

    def fail_with_private_detail(_target):
        raise RuntimeError("C:/private/scanner/config.yml")

    monkeypatch.setattr(application, "detect_target", fail_with_private_detail)
    monkeypatch.setattr(application, "run_generic_checks", fail_with_private_detail)
    monkeypatch.setattr(application, "scan_target_network", fail_with_private_detail)
    monkeypatch.setattr(application, "safe_secret_findings", fail_with_private_detail)

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200
    report = response.json()
    assert report["scan_status"] == "failed"
    assert report["findings"] == []
    assert report["scan_summary"]["checks_completed"] == 0
    assert report["scan_summary"]["checks_failed"] >= 1
    assert report["scanner_errors"]
    assert "private" not in response.text
    assert "config.yml" not in response.text


def test_generic_http_checks_run_when_target_detection_fails(api, monkeypatch):
    client, _ = api
    mock_live_scanners(monkeypatch)
    generic_check_targets = []

    def fail_detection(_target):
        raise RuntimeError("fingerprinting unavailable")

    def run_generic_check(target):
        generic_check_targets.append(target)
        return [{
            "type": "insecure_transport",
            "location": target,
            "evidence": "The response used HTTP.",
        }]

    monkeypatch.setattr(application, "detect_target", fail_detection)
    monkeypatch.setattr(application, "run_generic_checks", run_generic_check)

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200
    report = response.json()
    assert generic_check_targets == ["http://localhost:3000"]
    assert any(
        finding["type"] == "insecure_transport"
        for finding in report["findings"]
    )
    assert any(
        check["label"] == "HTTPS, headers, and session cookies"
        and check["status"] == "finding"
        for check in report["check_results"]
    )
    assert any(
        check["label"] == "Application fingerprinting"
        and check["status"] == "error"
        for check in report["check_results"]
    )
    assert report["scan_status"] == "partial"


def test_scan_marks_mixed_check_results_as_partial(api, monkeypatch):
    client, _ = api
    profile = type(
        "Profile",
        (),
        {"kind": "generic", "label": "Website", "supported": True, "message": ""},
    )()
    scanner_results = ScanResults(
        check_results=[
            {
                "id": "headers",
                "label": "Security headers",
                "scanner": "Generic",
                "status": "passed",
                "detail": "Completed.",
            },
            {
                "id": "auth",
                "label": "Authentication checks",
                "scanner": "Generic",
                "status": "error",
                "detail": "This check could not complete.",
            },
        ],
        scanner_errors=[
            {
                "scanner": "Generic",
                "check": "Authentication checks",
                "message": "This check could not complete.",
            },
        ],
    )
    monkeypatch.setattr(application, "detect_target", lambda _target: profile)
    monkeypatch.setattr(application, "run_generic_checks", lambda _target: scanner_results)
    monkeypatch.setattr(
        application,
        "scan_target_network",
        lambda _target: {"status": "success", "open_ports": []},
    )
    monkeypatch.setattr(application, "safe_secret_findings", lambda _target: [])

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200
    report = response.json()
    assert report["scan_status"] == "partial"
    assert report["scan_summary"]["checks_completed"] >= 1
    assert report["scan_summary"]["checks_failed"] == 1
    assert any(check["status"] == "error" for check in report["check_results"])


def test_scan_report_includes_sanitized_browser_coverage(api, monkeypatch):
    client, _ = api
    mock_live_scanners(monkeypatch)

    class BrowserResults(list):
        crawled = {
            "pages": [{
                "url": "https://owned.example.test/account?token=private-value",
                "status": "error",
                "error": "private browser detail",
            }],
            "links": ["https://owned.example.test/login"],
            "forms": [{"action": "https://owned.example.test/login"}],
            "scripts": ["https://owned.example.test/app.js"],
            "scripts_inspected": 0,
            "api_calls": [{
                "method": "GET",
                "url": "https://owned.example.test/api/me?token=private-value",
                "status": 500,
            }],
            "out_of_scope_requests_blocked": 1,
        }

    monkeypatch.setattr(
        application,
        "safe_secret_findings",
        lambda _target: BrowserResults([{"error": "incomplete browser scan"}]),
    )

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200
    report = response.json()
    observations = report["browser_observations"]
    assert observations["pages"] == [{
        "url": "https://owned.example.test/account",
        "status": "error",
        "detail": "This page could not be fully inspected.",
    }]
    assert observations["api_observations"] == [{
        "method": "GET",
        "url": "https://owned.example.test/api/me",
        "status": 500,
    }]
    assert observations["out_of_scope_requests_blocked"] == 1
    assert report["scan_status"] == "partial"
    assert "private-value" not in response.text
    assert "private browser detail" not in response.text


def add_verified_domain(
    testing_sessions,
    user_id: int,
    domain: str,
    method: str,
    expires_at=None,
) -> None:
    now = db.utcnow()
    session = testing_sessions()
    session.add(
        db.Domain(
            user_id=user_id,
            domain=domain,
            token="test-token",
            status="verified",
            method=method,
            verified_at=now,
            expires_at=expires_at or now + timedelta(days=30),
        )
    )
    session.commit()
    session.close()


def post_zip(client: TestClient, content: bytes, filename: str = "project.zip"):
    return client.post(
        "/api/scan/upload",
        files={"file": (filename, content, "application/zip")},
        headers=same_origin_headers(),
    )


def test_zip_upload_limits_match_security_requirements():
    assert application.MAX_COMPRESSED_UPLOAD_BYTES >= 100 * application.MIB
    assert application.MAX_REQUEST_BODY_BYTES == (
        application.MAX_COMPRESSED_UPLOAD_BYTES + application.MAX_MULTIPART_OVERHEAD_BYTES
    )
    assert application.MAX_ZIP_ENTRIES == 30_000
    assert application.MAX_EXTRACTED_FILES == 25_000
    assert application.MAX_UNCOMPRESSED_FILE_BYTES == 128 * application.MIB
    assert application.MAX_TOTAL_UNCOMPRESSED_BYTES == 1024 * application.MIB
    assert application.MAX_ZIP_EXPANSION_RATIO == 1000


def test_compressed_upload_below_configured_limit_succeeds(api, monkeypatch):
    client, _ = api
    content = make_zip()
    monkeypatch.setattr(application, "MAX_COMPRESSED_UPLOAD_BYTES", len(content) + 1)
    monkeypatch.setattr(application, "MAX_MULTIPART_OVERHEAD_BYTES", 4096)
    mock_zip_scanners(monkeypatch)

    response = post_zip(client, content)

    assert response.status_code == 200
    assert response.json()["findings"] == []
    assert response.json()["scan_status"] == "complete"


def test_zip_report_exposes_incomplete_package_scan_coverage(api, monkeypatch):
    client, _ = api
    mock_zip_scanners(monkeypatch)
    package_results = ScanResults()
    package_results.add_error(
        "Package dependency scan",
        "npm registry lookups",
        "One or more npm package lookups could not be completed.",
    )
    monkeypatch.setattr(package_checker, "check_packages", lambda _path: package_results)

    response = post_zip(client, make_zip())

    assert response.status_code == 200
    report = response.json()
    assert report["scan_status"] == "failed"
    assert report["scan_summary"] == {
        "checks_attempted": 1,
        "checks_completed": 0,
        "checks_failed": 1,
        "checks_skipped": 0,
    }
    assert report["check_results"][0]["status"] == "error"
    assert report["scanner_errors"][0]["message"] == (
        "One or more npm package lookups could not be completed."
    )


def test_zip_upload_rejects_compressed_size_over_limit_and_cleans_temp_files(api, monkeypatch, tmp_path):
    client, _ = api
    upload_dir = tmp_path / "zip-work"
    monkeypatch.setattr(application, "MAX_COMPRESSED_UPLOAD_BYTES", 16)

    def create_upload_dir():
        upload_dir.mkdir()
        return str(upload_dir)

    monkeypatch.setattr(application.tempfile, "mkdtemp", create_upload_dir)

    response = post_zip(client, b"x" * 17)

    assert response.status_code == 413
    assert not upload_dir.exists()


def test_multipart_overhead_is_allowed_in_addition_to_zip_limit(api, monkeypatch):
    client, _ = api
    content = make_zip()
    monkeypatch.setattr(application, "MAX_COMPRESSED_UPLOAD_BYTES", len(content))
    monkeypatch.setattr(application, "MAX_MULTIPART_OVERHEAD_BYTES", 4096)
    mock_zip_scanners(monkeypatch)

    response = post_zip(client, content)

    assert response.status_code == 200


def test_request_body_limit_rejects_excess_multipart_overhead_before_temp_creation(api, monkeypatch, tmp_path):
    client, _ = api
    upload_dir = tmp_path / "zip-work"
    monkeypatch.setattr(application, "MAX_COMPRESSED_UPLOAD_BYTES", 8)
    monkeypatch.setattr(application, "MAX_MULTIPART_OVERHEAD_BYTES", 4)

    def create_upload_dir():
        upload_dir.mkdir()
        return str(upload_dir)

    monkeypatch.setattr(application.tempfile, "mkdtemp", create_upload_dir)

    response = post_zip(client, b"12345678")

    assert response.status_code == 413
    assert response.json()["detail"] == "Upload request exceeds the configured size limit."
    assert not upload_dir.exists()


def test_middleware_accepts_controlled_53_mib_upload_request_size(monkeypatch):
    import asyncio

    compressed_size = int(53.06 * application.MIB)
    monkeypatch.setattr(application, "MAX_COMPRESSED_UPLOAD_BYTES", 128 * application.MIB)
    monkeypatch.setattr(application, "MAX_MULTIPART_OVERHEAD_BYTES", 2 * application.MIB)
    events = []

    async def downstream(_scope, receive, send):
        message = await receive()
        while message.get("more_body", False):
            message = await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = application.UploadRequestSizeLimitMiddleware(downstream)

    async def receive():
        return {"type": "http.request", "body": b"x" * 1024, "more_body": False}

    async def send(event):
        events.append(event)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/scan/upload",
        "headers": [(b"content-length", str(compressed_size + 1024).encode("ascii"))],
    }

    asyncio.run(middleware(scope, receive, send))

    assert events[0]["status"] == 200
    assert application._max_upload_request_body_bytes() > compressed_size + 1024


def test_middleware_rejects_request_over_limit_including_multipart_overhead(monkeypatch):
    import asyncio

    monkeypatch.setattr(application, "MAX_COMPRESSED_UPLOAD_BYTES", 50 * application.MIB)
    monkeypatch.setattr(application, "MAX_MULTIPART_OVERHEAD_BYTES", application.MIB)
    events = []
    downstream_called = False

    async def downstream(_scope, _receive, _send):
        nonlocal downstream_called
        downstream_called = True

    middleware = application.UploadRequestSizeLimitMiddleware(downstream)
    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(event):
        events.append(event)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/scan/upload",
        "headers": [(b"content-length", str(int(53.06 * application.MIB)).encode("ascii"))],
    }

    asyncio.run(middleware(scope, receive, send))

    assert events[0]["status"] == 413
    assert not downstream_called


def test_middleware_limits_streamed_body_without_content_length(monkeypatch):
    import asyncio

    monkeypatch.setattr(application, "MAX_COMPRESSED_UPLOAD_BYTES", 8)
    monkeypatch.setattr(application, "MAX_MULTIPART_OVERHEAD_BYTES", 4)
    events = []
    received = False

    async def downstream(_scope, receive, send):
        nonlocal received
        message = await receive()
        received = True
        assert message["more_body"] is False
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = application.UploadRequestSizeLimitMiddleware(downstream)

    async def receive():
        return {"type": "http.request", "body": b"x" * 13, "more_body": True}

    async def send(event):
        events.append(event)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/scan/upload",
        "headers": [],
    }

    asyncio.run(middleware(scope, receive, send))

    assert received
    assert events[0]["status"] == 413


def test_upload_endpoint_accepts_real_53_mib_zip_request(api, tmp_path):
    client, _ = api
    archive_path = make_large_upload_zip(tmp_path, int(53.06 * application.MIB))

    with archive_path.open("rb") as archive_file:
        assert archive_path.stat().st_size >= int(53.06 * application.MIB)
        assert archive_path.stat().st_size < application.MAX_COMPRESSED_UPLOAD_BYTES
        response = client.post(
            "/api/scan/upload",
            files={"file": ("Incozi.zip", archive_file, "application/zip")},
            headers=same_origin_headers(),
        )

    assert response.status_code == 200, response.text
    report = response.json()
    assert report["scan_status"] == "complete"
    assert report["scan_type"] == "ZIP"
    assert any(
        finding["type"] == "detect-hardcoded-password"
        and finding["location"].startswith(".env ")
        and "DB_PASSWORD" in finding["evidence"]
        for finding in report["findings"]
    )
    assert "LargeArchiveFixtureSecret-12345" not in response.text
    assert report["analysis_summary"]["files_not_scanned"] == 1


def test_zip_upload_rejects_too_many_entries(api, monkeypatch):
    client, _ = api
    monkeypatch.setattr(application, "MAX_ZIP_ENTRIES", 2)

    response = post_zip(client, make_zip([
        ("one.py", b"1"),
        ("two.py", b"2"),
        ("three.py", b"3"),
    ]))

    assert response.status_code == 413


def test_zip_upload_rejects_individual_file_over_limit(api, monkeypatch):
    client, _ = api
    monkeypatch.setattr(application, "MAX_UNCOMPRESSED_FILE_BYTES", 10)

    response = post_zip(client, make_zip([("large.py", b"x" * 11)]))

    assert response.status_code == 413


def test_zip_upload_rejects_total_uncompressed_size_over_limit(api, monkeypatch):
    client, _ = api
    monkeypatch.setattr(application, "MAX_UNCOMPRESSED_FILE_BYTES", 10)
    monkeypatch.setattr(application, "MAX_TOTAL_UNCOMPRESSED_BYTES", 10)

    response = post_zip(client, make_zip([
        ("one.py", b"123456"),
        ("two.py", b"abcdef"),
    ]))

    assert response.status_code == 413


def test_zip_upload_rejects_expansion_ratio_over_limit(api, monkeypatch):
    client, _ = api
    monkeypatch.setattr(application, "MAX_ZIP_EXPANSION_RATIO", 1.0)

    response = post_zip(
        client,
        make_zip([("large.txt", b"a" * 1024)], compression=zipfile.ZIP_DEFLATED),
    )

    assert response.status_code == 413


def test_zip_upload_rejects_excessive_file_count(api, monkeypatch):
    client, _ = api
    monkeypatch.setattr(application, "MAX_EXTRACTED_FILES", 1)

    response = post_zip(client, make_zip([("one.txt", b"1"), ("two.txt", b"2")]))

    assert response.status_code == 413


@pytest.mark.parametrize("name", ["../outside.py", "/outside.py", "C:\\outside.py"])
def test_zip_upload_rejects_traversal_and_absolute_paths(api, name):
    client, _ = api

    response = post_zip(client, make_zip([(name, b"unsafe")]))

    assert response.status_code == 400


@pytest.mark.parametrize(
    "name",
    [
        "CON",
        "PRN.txt",
        "AUX",
        "NUL.log",
        "COM1",
        "COM9.txt",
        "LPT1",
        "LPT9.log",
        "CON/child.py",
        "dir/NUL.txt",
    ],
)
def test_zip_upload_rejects_reserved_windows_device_names_in_all_components(api, name):
    client, _ = api

    response = post_zip(client, make_zip([(name, b"unsafe")]))

    assert response.status_code == 400


@pytest.mark.parametrize("name", ["folder /file.py", "folder./file.py", "file.py ", "file.py."])
def test_zip_upload_rejects_components_ending_in_space_or_period(api, name):
    client, _ = api

    response = post_zip(client, make_zip([(name, b"unsafe")]))

    assert response.status_code == 400


@pytest.mark.parametrize("name", ["bad<.py", "bad>.py", "bad:.py", 'bad".py', "bad|.py", "bad?.py", "bad*.py"])
def test_zip_upload_rejects_windows_invalid_characters_in_components(api, name):
    client, _ = api

    response = post_zip(client, make_zip([(name, b"unsafe")]))

    assert response.status_code == 400


def test_zip_upload_rejects_symbolic_links(api):
    client, _ = api

    response = post_zip(client, make_symlink_zip())

    assert response.status_code == 400


@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("project.txt", make_zip()),
        ("project.zip", b"not a zip archive"),
    ],
)
def test_zip_upload_rejects_invalid_extensions_and_malformed_archives(api, filename, content):
    client, _ = api

    response = post_zip(client, content, filename)

    assert response.status_code == 400


def test_zip_upload_rejects_unsupported_compression(api):
    client, _ = api

    response = post_zip(client, make_unsupported_compression_zip())

    assert response.status_code == 400


def test_zip_scan_failure_returns_generic_error_and_logs_details(api, monkeypatch, caplog):
    client, _ = api

    def fail_scan(_path):
        raise RuntimeError("private scanner path")

    monkeypatch.setattr(static_analyzer, "analyze_directory_with_summary", fail_scan)
    response = post_zip(client, make_zip())

    assert response.status_code == 500
    assert response.json() == {"detail": "Upload scan failed."}
    assert "private scanner path" not in response.text
    assert "private scanner path" in caplog.text


def test_zip_scanner_error_finding_returns_generic_error(api, monkeypatch):
    client, _ = api
    monkeypatch.setattr(
        static_analyzer,
        "analyze_directory_with_summary",
        lambda _path: (
            [{"error": "Configuration file missing at /private/server/path/rules.yaml"}],
            {"files_scanned": 0, "files_not_scanned": 1, "git_history_scanned": False},
        ),
    )

    response = post_zip(client, make_zip())

    assert response.status_code == 500
    assert response.json() == {"detail": "Upload scan failed."}
    assert "/private/server/path" not in response.text


def test_realistic_git_backed_zip_reports_dotfile_and_nested_source_findings(api, tmp_path):
    client, _ = api
    if shutil.which("git") is None:
        pytest.skip("Git is required to build the ignored-dotfile ZIP fixture.")

    response = post_zip(client, make_git_backed_project_zip(tmp_path), "Incozi.zip")

    assert response.status_code == 200, response.text
    report = response.json()
    findings = report["findings"]
    locations = [finding["location"].replace("\\", "/") for finding in findings]
    assert any(location.startswith(".env ") for location in locations)
    assert any(location.startswith(".env.production ") for location in locations)
    assert any(location.startswith("backend/config.js ") for location in locations)
    assert any(location.startswith("backend/auth.js ") for location in locations)
    assert any(location.startswith("frontend/config.ts ") for location in locations)
    assert not any(".env.example" in location or "README.md" in location for location in locations)
    assert not any("history.txt" in location or ".git/" in location or "image.png" in location for location in locations)
    evidence = "\n".join(finding["evidence"] for finding in findings)
    for variable in (
        "DB_PASSWORD",
        "JWT_SECRET",
        "SMTP_PASS",
        "SUPABASE_KEY",
        "API_KEY",
        "ACCESS_TOKEN",
        "PRIVATE_KEY",
        "AWS_ACCESS_KEY_ID",
    ):
        assert variable in evidence
    assert report["total_findings"] == len(findings)
    assert report["risk_score"] > 0
    assert report["analysis_summary"]["files_scanned"] > 0
    assert report["analysis_summary"]["files_not_scanned"] > 0
    assert report["analysis_summary"]["git_history_scanned"] is False
    for secret in (
        "R3alisticDatabasePass-123",
        "JwtSigningSecret-789",
        "MailAccountSecret-456",
        "SupabasePrivateKey-321",
        "ProductionApiSecret-12345",
        "HistoryOnlySecret-654321",
        "BinaryOnlySecret-12345",
    ):
        assert secret not in response.text


def test_clean_zip_returns_empty_findings_with_file_coverage(api):
    client, _ = api
    response = post_zip(client, make_zip([
        (".env", b"DB_PASSWORD=\nJWT_SECRET=your-secret-here\nLOG_LEVEL=info\n"),
        (".env.example", b"SUPABASE_KEY=replace-with-a-real-key\n"),
        ("backend/config.js", b"const apiKey = process.env.API_KEY;\n"),
    ]))

    assert response.status_code == 200, response.text
    report = response.json()
    assert report["scan_status"] == "complete"
    assert report["findings"] == []
    assert report["risk_score"] == 0
    assert report["analysis_summary"]["files_scanned"] >= 3


def test_history_endpoints_require_authentication(api):
    client, _ = api
    requests = (
        client.get("/api/history"),
        client.get("/api/history/all"),
        client.get("/api/history/unknown"),
        client.delete("/api/history/unknown"),
        client.post(
            "/api/domains",
            json={"domain": "unauthorized.example.test"},
            headers=same_origin_headers(),
        ),
        client.post(
            "/api/domains/unauthorized.example.test/verify",
            json={"method": "dns"},
            headers=same_origin_headers(),
        ),
        client.delete(
            "/api/domains/unauthorized.example.test",
            headers=same_origin_headers(),
        ),
    )
    assert [response.status_code for response in requests] == [401] * len(requests)


def test_cookie_authenticated_mutations_require_same_origin(api, monkeypatch):
    client, testing_sessions = api
    user_id = create_user(testing_sessions, "csrf-user@example.test")
    login(client, "csrf-user@example.test")

    domain = "csrf.example.test"
    session = testing_sessions()
    application.domain_service.issue_challenge(session, user_id, domain)
    history_entry = record_scan(sample_report("https://csrf.example.test"), user_id, session)
    session.close()

    requests = (
        lambda headers: client.post(
            "/api/domains",
            json={"domain": "new-csrf.example.test"},
            headers=headers,
        ),
        lambda headers: client.post(
            f"/api/domains/{domain}/verify",
            json={"method": "dns"},
            headers=headers,
        ),
        lambda headers: client.delete(f"/api/domains/{domain}", headers=headers),
        lambda headers: client.delete(
            f"/api/history/{history_entry['id']}",
            headers=headers,
        ),
        lambda headers: client.post("/api/auth/logout", headers=headers),
    )
    for send_request in requests:
        assert send_request({"Origin": "https://attacker.example"}).status_code == 403
        assert send_request({}).status_code == 403

    added = client.post(
        "/api/domains",
        json={"domain": "new-csrf.example.test"},
        headers=same_origin_headers(),
    )
    assert added.status_code == 200, added.text

    monkeypatch.setattr(
        application.domain_service,
        "verify_domain",
        lambda _session, _user_id, verified_domain, method: {
            "domain": verified_domain,
            "status": "verified",
            "method": method,
        },
    )
    verified = client.post(
        f"/api/domains/{domain}/verify",
        json={"method": "file"},
        headers=same_origin_headers(),
    )
    assert verified.status_code == 200, verified.text

    removed_domain = client.delete(
        f"/api/domains/{domain}",
        headers=same_origin_headers(),
    )
    assert removed_domain.status_code == 200
    removed_history = client.delete(
        f"/api/history/{history_entry['id']}",
        headers=same_origin_headers(),
    )
    assert removed_history.status_code == 200
    logged_out = client.post(
        "/api/auth/logout",
        headers=same_origin_headers(),
    )
    assert logged_out.status_code == 200


def test_scan_endpoints_require_post_and_same_origin(api, monkeypatch):
    client, _ = api
    mock_live_scanners(monkeypatch)
    mock_zip_scanners(monkeypatch)
    cross_origin = {"Origin": "https://attacker.example"}

    assert client.get("/api/scan").status_code == 405
    assert client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers=cross_origin,
    ).status_code == 403
    assert client.post("/api/scan", params={"target": "http://localhost:3000"}).status_code == 403
    assert client.post(
        "/api/scan/upload",
        files={"file": ("project.zip", make_zip(), "application/zip")},
        headers=cross_origin,
    ).status_code == 403


def test_scan_accepts_valid_configured_origin(api, monkeypatch):
    client, _ = api
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers={"Origin": auth.APP_URL},
    )

    assert response.status_code == 200


@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost:8443",
        "http://127.0.0.1:8443",
        "https://localhost:8443",
        "https://127.0.0.1:8443",
    ],
)
def test_scan_accepts_exact_local_development_origins(api, monkeypatch, origin):
    client, _ = api
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers={"Origin": origin},
    )

    assert response.status_code == 200


def test_scan_keeps_http_and_https_origins_distinct():
    assert application._origin_key("http://127.0.0.1:8443") != application._origin_key(
        "https://127.0.0.1:8443"
    )


def test_scan_rejects_local_origin_when_development_opt_in_is_disabled(api, monkeypatch):
    client, _ = api
    monkeypatch.setenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", "false")
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers={"Origin": "https://127.0.0.1:8443"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Cross-origin scan request rejected."


@pytest.mark.parametrize("target", ["http://localhost:3000", "http://127.0.0.1:3000"])
def test_scan_accepts_localhost_and_loopback_aliases_as_sandbox_targets(api, monkeypatch, target):
    client, _ = api
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": target},
        headers={"Origin": "https://127.0.0.1:8443"},
    )

    assert response.status_code == 200


def test_local_frontend_origin_does_not_authorize_other_private_targets(api, monkeypatch):
    client, _ = api
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "http://192.168.1.1:3000"},
        headers={"Origin": "https://127.0.0.1:8443"},
    )

    assert response.status_code == 403
    assert "Cross-origin" not in response.json()["detail"]


def test_scan_accepts_valid_referer_when_origin_is_absent(api, monkeypatch):
    client, _ = api
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers={"Referer": f"{auth.APP_URL}/scanner"},
    )

    assert response.status_code == 200


def test_scan_rejects_mismatched_origin(api, monkeypatch):
    client, _ = api
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers={"Origin": "https://attacker.example"},
    )

    assert response.status_code == 403


def test_scan_rejects_missing_origin_and_referer(api, monkeypatch):
    client, _ = api
    mock_live_scanners(monkeypatch)

    response = client.post("/api/scan", params={"target": "http://localhost:3000"})

    assert response.status_code == 403


@pytest.mark.parametrize("method", ["dns", "file", "meta"])
def test_user_cannot_scan_domain_verified_by_another_user(api, monkeypatch, method):
    client, testing_sessions = api
    owner_id = create_user(testing_sessions, "domain-owner@example.test")
    create_user(testing_sessions, "other-user@example.test")
    add_verified_domain(testing_sessions, owner_id, "owned.example.test", method)
    login(client, "other-user@example.test")
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "https://owned.example.test"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 403


def test_guest_cannot_scan_unverified_external_domain(api, monkeypatch):
    client, _ = api
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "https://unverified.example.test"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 403


def test_expired_domain_verification_cannot_authorize_scan(api, monkeypatch):
    client, testing_sessions = api
    user_id = create_user(testing_sessions, "expired-owner@example.test")
    add_verified_domain(
        testing_sessions,
        user_id,
        "expired.example.test",
        "dns",
        db.utcnow() - timedelta(seconds=1),
    )
    login(client, "expired-owner@example.test")
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "https://expired.example.test"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 403


def test_dns_verified_domain_authorizes_its_subdomains(api, monkeypatch):
    client, testing_sessions = api
    user_id = create_user(testing_sessions, "dns-owner@example.test")
    add_verified_domain(testing_sessions, user_id, "dns.example.test", "dns")
    login(client, "dns-owner@example.test")
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": "https://app.dns.example.test"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200


@pytest.mark.parametrize("method", ["file", "meta"])
def test_file_and_meta_verification_do_not_authorize_subdomains(api, monkeypatch, method):
    client, testing_sessions = api
    user_id = create_user(testing_sessions, f"{method}-owner@example.test")
    add_verified_domain(testing_sessions, user_id, f"{method}.example.test", method)
    login(client, f"{method}-owner@example.test")
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": f"https://app.{method}.example.test"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 403

@pytest.mark.parametrize("method", ["file", "meta"])
def test_file_and_meta_verification_authorize_exact_domain(api, monkeypatch, method):
    client, testing_sessions = api
    user_id = create_user(testing_sessions, f"{method}-exact@example.test")
    domain = f"{method}-exact.example.test"

    add_verified_domain(testing_sessions, user_id, domain, method)
    login(client, f"{method}-exact@example.test")
    mock_live_scanners(monkeypatch)
    scanned_targets = []
    monkeypatch.setattr(
        application,
        "run_generic_checks",
        lambda target: scanned_targets.append(target) or [{
            "type": "missing_security_headers",
            "location": target,
            "evidence": "Expected scanner result",
        }],
    )

    response = client.post(
        "/api/scan",
        params={"target": f"https://{domain}"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200, response.text
    report = response.json()
    assert report["target"] == f"https://{domain}"
    assert report["scan_type"] == "URL"
    assert any(
        finding["type"] == "missing_security_headers"
        for finding in report["findings"]
    )
    assert scanned_targets == [f"https://{domain}"]
@pytest.mark.parametrize("target", ["http://localhost:3000", "http://127.0.0.1:8080"])
def test_approved_sandbox_hosts_remain_accessible_to_guests(api, monkeypatch, target):
    client, _ = api
    mock_live_scanners(monkeypatch)

    response = client.post(
        "/api/scan",
        params={"target": target},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200


def test_development_launcher_binds_services_to_loopback():
    launcher = (Path(__file__).resolve().parents[1] / "start.ps1").read_text(encoding="utf-8")

    assert launcher.count("--host 127.0.0.1") == 1
    assert "--host 0.0.0.0" not in launcher
    assert "`$env:FIGMA_DEV_SERVER_HOST = '127.0.0.1'" in launcher
    assert "`$env:PORT = '8443'" in launcher
    assert "`$env:VIBEPEN_COOKIE_SECURE = 'false'" in launcher


def test_scan_history_is_private_and_not_deletable_by_other_users(api):
    client, testing_sessions = api
    user_a_id = create_user(testing_sessions, "a@example.test")
    create_user(testing_sessions, "b@example.test")
    client_a = TestClient(application.app)
    client_b = TestClient(application.app)
    try:
        login(client_a, "a@example.test")
        login(client_b, "b@example.test")
        session = testing_sessions()
        entry = record_scan(sample_report(), user_a_id, session)
        session.close()

        own_report = client_a.get(f"/api/history/{entry['id']}")
        foreign_report = client_b.get(f"/api/history/{entry['id']}")
        foreign_delete = client_b.delete(
            f"/api/history/{entry['id']}",
            headers=same_origin_headers(),
        )

        assert own_report.status_code == 200
        assert own_report.json()["findings"][0]["type"] == "sample"
        assert foreign_report.status_code == 404
        assert foreign_delete.status_code == 404
        assert client_a.get(f"/api/history/{entry['id']}").status_code == 200
    finally:
        client_a.close()
        client_b.close()


def test_each_user_sees_only_their_own_target_history(api):
    client, testing_sessions = api
    user_a_id = create_user(testing_sessions, "a@example.test")
    user_b_id = create_user(testing_sessions, "b@example.test")
    session = testing_sessions()
    own_entry = record_scan(sample_report(), user_a_id, session)
    other_entry = record_scan(sample_report("https://other.example.test"), user_a_id, session)
    foreign_entry = record_scan(sample_report(), user_b_id, session)
    session.close()

    client_a = TestClient(application.app)
    client_b = TestClient(application.app)
    try:
        login(client_a, "a@example.test")
        login(client_b, "b@example.test")
        history_a = client_a.get("/api/history/all").json()["history"]
        history_b = client_b.get("/api/history/all").json()["history"]
        target_history = client_a.get(
            "/api/history",
            params={"target": "https://example.test/"},
        ).json()["history"]

        assert {entry["id"] for entry in history_a} == {own_entry["id"], other_entry["id"]}
        assert [entry["id"] for entry in history_b] == [foreign_entry["id"]]
        assert [entry["id"] for entry in target_history] == [own_entry["id"]]
    finally:
        client_a.close()
        client_b.close()


def test_authenticated_zip_scan_is_saved_to_the_correct_account(api, monkeypatch):
    client, testing_sessions = api
    user_id = create_user(testing_sessions, "zipper@example.test")
    login(client, "zipper@example.test")
    mock_zip_scanners(monkeypatch)

    response = client.post(
        "/api/scan/upload",
        files={"file": ("project.zip", make_zip(), "application/zip")},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200
    report = response.json()
    session = testing_sessions()
    row = session.query(db.ScanHistory).filter_by(id=report["id"]).one()
    session.close()
    assert row.user_id == user_id
    assert row.target_type == "ZIP"
    assert row.report_json


def test_guest_live_and_zip_scans_are_returned_but_not_persisted(api, monkeypatch):
    client, testing_sessions = api
    monkeypatch.setattr(
        application,
        "detect_target",
        lambda _target: type(
            "Profile",
            (),
            {"kind": "generic", "label": "Website", "supported": True, "message": ""},
        )(),
    )
    monkeypatch.setattr(application, "run_generic_checks", lambda _target: [])
    monkeypatch.setattr(application, "scan_target_network", lambda _target: {})
    monkeypatch.setattr(application, "safe_secret_findings", lambda _target: [])
    mock_zip_scanners(monkeypatch)

    live_response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers=same_origin_headers(),
    )
    zip_response = client.post(
        "/api/scan/upload",
        files={"file": ("project.zip", make_zip(), "application/zip")},
        headers=same_origin_headers(),
    )
    session = testing_sessions()
    persisted_count = session.query(db.ScanHistory).count()
    session.close()

    assert live_response.status_code == 200
    assert live_response.json()["id"]
    assert zip_response.status_code == 200
    assert zip_response.json()["id"]
    assert persisted_count == 0


def test_authenticated_live_scan_is_saved_for_current_user(api, monkeypatch):
    client, testing_sessions = api
    user_id = create_user(testing_sessions, "live-scan@example.test")
    login(client, "live-scan@example.test")
    monkeypatch.setattr(
        application,
        "detect_target",
        lambda _target: type(
            "Profile",
            (),
            {"kind": "generic", "label": "Website", "supported": True, "message": ""},
        )(),
    )
    monkeypatch.setattr(application, "run_generic_checks", lambda _target: [])
    monkeypatch.setattr(application, "scan_target_network", lambda _target: {})
    monkeypatch.setattr(application, "safe_secret_findings", lambda _target: [])

    response = client.post(
        "/api/scan",
        params={"target": "http://localhost:3000"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200
    session = testing_sessions()
    row = session.query(db.ScanHistory).filter_by(id=response.json()["id"]).one()
    session.close()
    assert row.user_id == user_id


def test_login_logout_and_secure_cookie_behavior(api, monkeypatch):
    client, testing_sessions = api
    create_user(testing_sessions, "login@example.test")
    monkeypatch.setattr(auth, "COOKIE_SECURE", False)

    response = client.post(
        "/api/auth/login",
        json={"email": "login@example.test", "password": "test-password"},
        headers=same_origin_headers(),
    )

    assert response.status_code == 200
    assert "httponly" in response.headers["set-cookie"].lower()
    assert "vibepen_session" not in response.json()
    assert client.get("/api/auth/me").status_code == 200
    assert client.post(
        "/api/auth/logout",
        headers=same_origin_headers(),
    ).status_code == 200
    assert client.get("/api/auth/me").status_code == 401

    monkeypatch.setattr(auth, "COOKIE_SECURE", True)
    secure_response = client.post(
        "/api/auth/login",
        json={"email": "login@example.test", "password": "test-password"},
        headers=same_origin_headers(),
    )
    assert secure_response.status_code == 200
    assert "secure" in secure_response.headers["set-cookie"].lower()


def test_cookie_secure_environment_setting_defaults_secure_and_rejects_invalid_values(monkeypatch):
    monkeypatch.delenv("VIBEPEN_COOKIE_SECURE", raising=False)
    assert auth._cookie_secure_setting() is True
    monkeypatch.setenv("VIBEPEN_COOKIE_SECURE", "false")
    assert auth._cookie_secure_setting() is False
    monkeypatch.setenv("VIBEPEN_COOKIE_SECURE", "sometimes")
    with pytest.raises(RuntimeError, match="VIBEPEN_COOKIE_SECURE"):
        auth._cookie_secure_setting()


def test_database_failure_does_not_expose_details_or_look_successful(api, monkeypatch):
    client, testing_sessions = api
    create_user(testing_sessions, "db-error@example.test")
    login(client, "db-error@example.test")
    mock_zip_scanners(monkeypatch)

    def fail_record(_report, _user_id, _session):
        raise SQLAlchemyError("private database detail")

    monkeypatch.setattr(application, "record_scan", fail_record)
    response = client.post(
        "/api/scan/upload",
        files={"file": ("project.zip", make_zip(), "application/zip")},
        headers=same_origin_headers(),
    )

    assert response.status_code == 503
    assert response.json() == {"detail": "Database operation failed."}
    assert "private database detail" not in response.text
