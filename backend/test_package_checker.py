import json
from types import SimpleNamespace

import pytest
import requests

import detector.package_checker as package_checker


def write_manifest(directory, dependencies):
    (directory / "package.json").write_text(
        json.dumps({"dependencies": dependencies}),
        encoding="utf-8",
    )


def test_registry_timeout_marks_package_coverage_incomplete(tmp_path, monkeypatch):
    write_manifest(tmp_path, {"example-package": "1.0.0"})

    def timeout(*_args, **_kwargs):
        raise requests.Timeout("sensitive registry response")

    monkeypatch.setattr(package_checker, "safe_get", timeout)

    results = package_checker.check_packages(tmp_path)

    assert results == []
    assert results.check_results[0]["status"] == "error"
    assert results.scanner_errors[0]["message"] == (
        "One or more npm package lookups could not be completed."
    )
    assert "sensitive registry response" not in repr(results.scanner_errors)


def test_registry_server_error_marks_package_coverage_incomplete(tmp_path, monkeypatch):
    write_manifest(tmp_path, {"example-package": "1.0.0"})
    monkeypatch.setattr(
        package_checker,
        "safe_get",
        lambda *_args, **_kwargs: SimpleNamespace(
            status_code=503,
            text="sensitive response content",
        ),
    )

    results = package_checker.check_packages(tmp_path)

    assert results.check_results[0]["status"] == "error"
    assert "sensitive response content" not in repr(results.scanner_errors)


def test_confirmed_registry_404_remains_a_package_finding(tmp_path, monkeypatch):
    write_manifest(tmp_path, {"invented-package": "1.0.0"})
    monkeypatch.setattr(
        package_checker,
        "safe_get",
        lambda *_args, **_kwargs: SimpleNamespace(status_code=404),
    )

    results = package_checker.check_packages(tmp_path)

    assert len(results) == 1
    assert results[0]["type"] == "vibepen-nonexistent-package"
    assert results.check_results[0]["status"] == "finding"


def test_malformed_manifest_marks_package_coverage_incomplete(tmp_path):
    (tmp_path / "package.json").write_text("{ invalid json", encoding="utf-8")

    results = package_checker.check_packages(tmp_path)

    assert results == []
    assert any(
        check["label"] == "Package manifests" and check["status"] == "error"
        for check in results.check_results
    )


def test_unreadable_manifest_marks_package_coverage_incomplete(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")

    def unreadable(*_args, **_kwargs):
        raise PermissionError("private path detail")

    monkeypatch.setattr(package_checker, "open", unreadable, raising=False)

    results = package_checker.check_packages(tmp_path)

    assert any(
        check["label"] == "Package manifests" and check["status"] == "error"
        for check in results.check_results
    )
    assert "private path detail" not in repr(results.scanner_errors)


def test_package_limit_is_reported_as_skipped_coverage(tmp_path, monkeypatch):
    write_manifest(
        tmp_path,
        {f"package-{index}": "1.0.0" for index in range(package_checker.MAX_PACKAGES + 1)},
    )
    calls = []
    monkeypatch.setattr(package_checker, "package_exists", lambda name: calls.append(name) or True)

    results = package_checker.check_packages(tmp_path)

    assert len(calls) == package_checker.MAX_PACKAGES
    assert any(
        check["label"] == "Package limit" and check["status"] == "skipped"
        for check in results.check_results
    )


def test_non_registry_dependencies_are_explicitly_skipped(tmp_path, monkeypatch):
    write_manifest(
        tmp_path,
        {
            "local-package": "file:../local-package",
            "git-package": "git+https://example.test/repo.git",
            "registry-package": "1.0.0",
        },
    )
    checked = []
    monkeypatch.setattr(package_checker, "package_exists", lambda name: checked.append(name) or True)

    results = package_checker.check_packages(tmp_path)

    assert checked == ["registry-package"]
    assert any(
        check["label"] == "Non-registry dependencies" and check["status"] == "skipped"
        for check in results.check_results
    )
