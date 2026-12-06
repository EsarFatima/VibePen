import logging
import lzma
import os
import stat
import struct
import zlib
import uuid
import zipfile
import shutil
import tempfile
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

import auth
import db
import domain_service
from auth import current_user, optional_user
from db import User, get_db
from request_security import _origin_key, require_same_origin
from scan_history import delete_scan, get_all_scan_history, get_scan, get_scan_history, record_scan
from detector.dynamic.results import ScanResults, merge_results, run_checks
from detector.dynamic.run_dynamic_juice_shop import run_juice_shop_checks
from detector.dynamic.generic_checks import run_generic_checks
from detector.dynamic.run_dynamic_dvwa import run_dvwa_checks
from detector.scoring.scorer import _redact_report_url, build_scan_report
from target_detection import detect_target
import verification
from scanners.network_scanner import scan_target_network ; from scanners.web_scan import safe_secret_findings


app = FastAPI(title="VibePen Security Dashboard")
logger = logging.getLogger(__name__)
db.Base.metadata.create_all(db.engine)
app.include_router(auth.router)

MIB = 1024 * 1024
MAX_COMPRESSED_UPLOAD_BYTES = int(os.getenv("VIBEPEN_MAX_COMPRESSED_UPLOAD_BYTES", str(128 * MIB)))
MAX_MULTIPART_OVERHEAD_BYTES = int(os.getenv("VIBEPEN_MAX_MULTIPART_OVERHEAD_BYTES", str(2 * MIB)))
MAX_REQUEST_BODY_BYTES = MAX_COMPRESSED_UPLOAD_BYTES + MAX_MULTIPART_OVERHEAD_BYTES
MAX_ZIP_ENTRIES = int(os.getenv("VIBEPEN_MAX_ZIP_ENTRIES", "30_000"))
MAX_EXTRACTED_FILES = int(os.getenv("VIBEPEN_MAX_EXTRACTED_FILES", "25_000"))
MAX_UNCOMPRESSED_FILE_BYTES = int(os.getenv("VIBEPEN_MAX_UNCOMPRESSED_FILE_BYTES", str(128 * MIB)))
MAX_TOTAL_UNCOMPRESSED_BYTES = int(os.getenv("VIBEPEN_MAX_TOTAL_UNCOMPRESSED_BYTES", str(1024 * MIB)))
MAX_ZIP_EXPANSION_RATIO = float(os.getenv("VIBEPEN_MAX_ZIP_EXPANSION_RATIO", "1000"))
UPLOAD_COPY_CHUNK_BYTES = 64 * 1024


class _InvalidZipArchive(Exception):
    pass


class _UploadLimitExceeded(Exception):
    pass


def _max_upload_request_body_bytes() -> int:
    return MAX_COMPRESSED_UPLOAD_BYTES + MAX_MULTIPART_OVERHEAD_BYTES


class UploadRequestSizeLimitMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or scope.get("method") != "POST"
            or scope.get("path") != "/api/scan/upload"
        ):
            await self.app(scope, receive, send)
            return

        max_request_bytes = _max_upload_request_body_bytes()
        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")
        if content_length:
            try:
                declared_size = int(content_length)
            except ValueError:
                declared_size = 0
            if declared_size > max_request_bytes:
                await self._send_too_large(send)
                return

        received_size = 0
        exceeded = False
        response_replaced = False

        async def limited_receive():
            nonlocal received_size, exceeded
            message = await receive()
            if message["type"] == "http.request":
                chunk_size = len(message.get("body", b""))
                if received_size + chunk_size > max_request_bytes:
                    exceeded = True
                    return {"type": "http.request", "body": b"", "more_body": False}
                received_size += chunk_size
            return message

        async def limited_send(message):
            nonlocal response_replaced
            if message["type"] == "http.response.start" and exceeded:
                response_replaced = True
                await self._send_too_large(send)
                return
            if not response_replaced:
                await send(message)

        try:
            await self.app(scope, limited_receive, limited_send)
        except Exception:
            if exceeded and not response_replaced:
                await self._send_too_large(send)
                return
            raise

    @staticmethod
    async def _send_too_large(send):
        body = b'{"detail":"Upload request exceeds the configured size limit."}'
        await send({
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})


app.add_middleware(UploadRequestSizeLimitMiddleware)


@app.exception_handler(SQLAlchemyError)
async def database_error_handler(_request: Request, _exc: SQLAlchemyError) -> JSONResponse:
    logger.error("A database operation failed.")
    return JSONResponse(status_code=503, content={"detail": "Database operation failed."})


def _store_scan_report(report: dict[str, Any], user: User | None, session: Session) -> dict[str, Any]:
    if user is None:
        report["id"] = str(report.get("id") or uuid.uuid4().hex)
        return report
    record_scan(report, user.id, session)
    return report


def _browser_observations(crawled: dict[str, Any]) -> dict[str, Any]:
  pages = []
  for page in crawled.get("pages", []):
    item = {
      "url": _redact_report_url(page.get("url", "")),
      "status": page.get("status", "error"),
    }
    if page.get("error"):
      item["detail"] = "This page could not be fully inspected."
    pages.append(item)

  api_observations = []
  for observation in crawled.get("api_calls", []):
    if not isinstance(observation, dict):
      continue
    api_observations.append({
      "method": observation.get("method", "Unknown"),
      "url": _redact_report_url(observation.get("url", "")),
      "status": observation.get("status"),
    })

  return {
    "pages": pages,
    "links_inspected": len(crawled.get("links", [])),
    "forms_inspected": len(crawled.get("forms", [])),
    "scripts_discovered": len(crawled.get("scripts", [])),
    "scripts_inspected": crawled.get("scripts_inspected", 0),
    "api_observations": api_observations,
    "blocked_requests": crawled.get("blocked_requests", 0),
    "out_of_scope_requests_blocked": crawled.get(
      "out_of_scope_requests_blocked", 0
    ),
    "resource_limit_reached": crawled.get("resource_limit_reached", False),
    "link_limit_reached": crawled.get("link_limit_reached", False),
    "page_limit_reached": crawled.get("page_limit_reached", False),
    "secret_scan_incomplete": crawled.get("secret_scan_incomplete", False),
  }


def _validated_zip_members(
    zip_ref: zipfile.ZipFile,
) -> list[tuple[zipfile.ZipInfo, tuple[str, ...]]]:
    members = zip_ref.infolist()
    if len(members) > MAX_ZIP_ENTRIES:
        raise _UploadLimitExceeded("ZIP contains too many archive entries.")

    total_size = 0
    file_count = 0
    validated: list[tuple[zipfile.ZipInfo, tuple[str, ...]]] = []
    seen_paths: set[tuple[str, ...]] = set()
    paths_with_descendants: set[tuple[str, ...]] = set()
    file_paths: set[tuple[str, ...]] = set()
    supported_compression = {
        zipfile.ZIP_STORED,
        zipfile.ZIP_DEFLATED,
        zipfile.ZIP_BZIP2,
        zipfile.ZIP_LZMA,
    }
    reserved_device_names = {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{number}" for number in range(1, 10)),
        *(f"LPT{number}" for number in range(1, 10)),
    }

    for member in members:
        if not member.is_dir():
            file_count += 1
            if file_count > MAX_EXTRACTED_FILES:
                raise _UploadLimitExceeded("ZIP contains too many files.")
            if member.file_size > MAX_UNCOMPRESSED_FILE_BYTES:
                raise _UploadLimitExceeded("A ZIP file exceeds the configured extracted-file size limit.")
            expansion_ratio = member.file_size / max(1, member.compress_size)
            if expansion_ratio > MAX_ZIP_EXPANSION_RATIO:
                raise _UploadLimitExceeded("ZIP exceeds the configured expansion-ratio limit.")
        total_size += member.file_size
        if total_size > MAX_TOTAL_UNCOMPRESSED_BYTES:
            raise _UploadLimitExceeded("ZIP exceeds the configured total extracted size limit.")
        if member.flag_bits & 0x1 or member.compress_type not in supported_compression:
            raise _InvalidZipArchive

        unix_mode = member.external_attr >> 16
        if stat.S_ISLNK(unix_mode):
            raise _InvalidZipArchive

        raw_name = getattr(member, "orig_filename", member.filename)
        if not raw_name or "\x00" in raw_name:
            raise _InvalidZipArchive
        normalized_name = raw_name.replace("\\", "/")
        posix_path = PurePosixPath(normalized_name)
        windows_path = PureWindowsPath(raw_name)
        if (
            posix_path.is_absolute()
            or windows_path.is_absolute()
            or windows_path.drive
            or ":" in normalized_name
            or ".." in posix_path.parts
        ):
            raise _InvalidZipArchive

        parts = posix_path.parts
        if not parts:
            raise _InvalidZipArchive
        for part in parts:
            if (
                part.endswith((" ", "."))
                or any(character in part for character in '<>:"|?*')
                or part.split(".", maxsplit=1)[0].rstrip(" .").upper() in reserved_device_names
            ):
                raise _InvalidZipArchive

        path_key = tuple(part.casefold() for part in parts)
        if path_key in seen_paths:
            raise _InvalidZipArchive
        if any(path_key[:depth] in file_paths for depth in range(1, len(path_key))):
            raise _InvalidZipArchive
        if not member.is_dir() and path_key in paths_with_descendants:
            raise _InvalidZipArchive
        if member.is_dir() and member.file_size:
            raise _InvalidZipArchive

        seen_paths.add(path_key)
        for depth in range(1, len(path_key)):
            paths_with_descendants.add(path_key[:depth])
        if not member.is_dir():
            file_paths.add(path_key)
        validated.append((member, parts))

    return validated


def _extract_validated_zip(
    zip_ref: zipfile.ZipFile,
    members: list[tuple[zipfile.ZipInfo, tuple[str, ...]]],
    extract_root: str,
) -> None:
    total_written = 0
    for member, parts in members:
        destination = os.path.abspath(os.path.join(extract_root, *parts))
        try:
            if os.path.normcase(os.path.commonpath([extract_root, destination])) != os.path.normcase(extract_root):
                raise _InvalidZipArchive
        except ValueError as exc:
            raise _InvalidZipArchive from exc

        if member.is_dir():
            os.makedirs(destination, exist_ok=True)
            continue

        os.makedirs(os.path.dirname(destination), exist_ok=True)
        file_written = 0
        try:
            source = zip_ref.open(member, "r")
        except (RuntimeError, NotImplementedError, EOFError, zipfile.BadZipFile) as exc:
            raise _InvalidZipArchive from exc

        with source, open(destination, "wb") as output:
            while True:
                try:
                    chunk = source.read(UPLOAD_COPY_CHUNK_BYTES)
                except (OSError, RuntimeError, NotImplementedError, EOFError, zlib.error, lzma.LZMAError, zipfile.BadZipFile) as exc:
                    raise _InvalidZipArchive from exc
                if not chunk:
                    break

                file_written += len(chunk)
                total_written += len(chunk)
                if (
                    file_written > MAX_UNCOMPRESSED_FILE_BYTES
                    or total_written > MAX_TOTAL_UNCOMPRESSED_BYTES
                ):
                    raise _UploadLimitExceeded("ZIP exceeds the configured extracted size limits.")
                output.write(chunk)


@app.post("/api/scan/upload")
def scan_uploaded_code(
    file: UploadFile = File(...),
    user: User | None = Depends(optional_user),
    session: Session = Depends(get_db),
    _origin_check: None = Depends(require_same_origin),
) -> dict:
    """Accepts a source code .zip, extracts it safely, and scans it with Semgrep."""
    filename = os.path.basename((file.filename or "").replace("\\", "/"))
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip files are accepted.")

    temp_dir = tempfile.mkdtemp()
    zip_path = os.path.join(temp_dir, filename)

    try:
        with open(zip_path, "wb") as buffer:
            uploaded_size = 0
            while True:
                chunk = file.file.read(UPLOAD_COPY_CHUNK_BYTES)
                if not chunk:
                    break
                uploaded_size += len(chunk)
                if uploaded_size > MAX_COMPRESSED_UPLOAD_BYTES:
                    raise _UploadLimitExceeded(
                        f"ZIP file exceeds the {MAX_COMPRESSED_UPLOAD_BYTES // MIB} MiB compressed upload limit."
                    )
                buffer.write(chunk)

        extract_dir = os.path.join(temp_dir, "extracted_source")
        os.makedirs(extract_dir, exist_ok=True)
        extract_root = os.path.abspath(extract_dir)

        try:
            with zipfile.ZipFile(zip_path, "r") as zip_ref:
                validated_members = _validated_zip_members(zip_ref)
                _extract_validated_zip(zip_ref, validated_members, extract_root)
        except _InvalidZipArchive:
            raise
        except (
            zipfile.BadZipFile,
            zipfile.LargeZipFile,
            EOFError,
            struct.error,
            zlib.error,
            lzma.LZMAError,
            RuntimeError,
            NotImplementedError,
        ) as exc:
            raise _InvalidZipArchive from exc

        from detector.static_analyzer import analyze_directory_with_summary ; from detector.package_checker import check_packages

        static_findings, analysis_summary = analyze_directory_with_summary(extract_dir)
        raw_package_results = check_packages(extract_dir)
        package_results = (
            raw_package_results
            if isinstance(raw_package_results, ScanResults)
            else run_checks(
                "Package dependency scan",
                [("npm package dependencies", lambda: raw_package_results)],
            )
        )
        findings = static_findings + list(package_results)

        errors = [f for f in findings if "error" in f]
        if errors:
            logger.error("ZIP scanner returned an error: %s", errors[0]["error"])
            raise HTTPException(status_code=500, detail="Upload scan failed.")

        # Use the team's shared scoring, so uploads get the same report format as live scans
        report = build_scan_report(filename, findings)
        report["target_type"] = "Source Code Archive"
        report["scan_type"] = "ZIP"
        completed_checks = sum(
            check["status"] in {"passed", "finding"}
            for check in package_results.check_results
        )
        failed_checks = sum(
            check["status"] == "error" for check in package_results.check_results
        )
        skipped_checks = sum(
            check["status"] == "skipped" for check in package_results.check_results
        )
        if failed_checks and not completed_checks:
            report["scan_status"] = "failed"
        elif failed_checks or skipped_checks:
            report["scan_status"] = "partial"
        else:
            report["scan_status"] = "complete"
        report["scan_summary"] = {
            "checks_attempted": completed_checks + failed_checks,
            "checks_completed": completed_checks,
            "checks_failed": failed_checks,
            "checks_skipped": skipped_checks,
        }
        report["status"] = {
            "complete": "Success",
            "partial": "Partial",
            "failed": "Failed",
        }[report["scan_status"]]
        report["check_results"] = package_results.check_results
        report["scanner_errors"] = package_results.scanner_errors
        report["analysis_summary"] = analysis_summary
        _store_scan_report(report, user, session)
        return report

    except SQLAlchemyError:
        session.rollback()
        raise
    except HTTPException:
        raise
    except _UploadLimitExceeded as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except _InvalidZipArchive as exc:
        raise HTTPException(status_code=400, detail="Invalid or unsupported ZIP archive.") from exc
    except Exception as exc:
        logger.exception("ZIP upload scan failed.")
        raise HTTPException(status_code=500, detail="Upload scan failed.") from exc
    finally:
        try:
            shutil.rmtree(temp_dir)
        except OSError:
            logger.exception("Failed to clean up temporary ZIP scan files.")


@app.post("/api/scan")
def scan(
  target: str = Query("http://localhost:3000", min_length=1),
  user: User | None = Depends(optional_user),
  session: Session = Depends(get_db),
  _origin_check: None = Depends(require_same_origin),
) -> dict:
  if not domain_service.is_authorized(session, user.id if user else None, target):
    raise HTTPException(status_code=403, detail="Domain ownership has not been verified. Verify this domain before scanning it.")
  scanner_results = ScanResults()
  account = None
  profile = None
  try:
    profile = detect_target(target)
  except Exception as error:
    logger.warning(
      "Target detection failed (error_type=%s).",
      type(error).__name__,
    )
    scanner_results.add_error(
      "Target detection",
      "Application fingerprinting",
      "The application type could not be determined.",
    )
    scanner_results.add_skipped(
      "Dynamic analysis",
      "Target-specific checks",
      "Target-specific checks were skipped because fingerprinting failed.",
    )

  try:
    raw_http_results = run_generic_checks(target)
    http_results = (
      raw_http_results
      if isinstance(raw_http_results, ScanResults)
      else run_checks(
        "HTTP security observations",
        [("HTTPS, headers, and session cookies", lambda: raw_http_results)],
      )
    )
    scanner_results = merge_results(scanner_results, http_results)
  except Exception as error:
    logger.warning(
      "HTTP security observations failed (error_type=%s).",
      type(error).__name__,
    )
    scanner_results.add_error(
      "HTTP security observations",
      "HTTPS, headers, and session cookies",
      "The HTTP security observations could not complete.",
    )

  if profile is not None:
    target_results = ScanResults()
    try:
      if profile.kind == "juice_shop":
        target_results, account = run_juice_shop_checks(
          target,
          email=os.getenv("JUICE_SHOP_EMAIL"),
          password=os.getenv("JUICE_SHOP_PASSWORD"),
          second_email=os.getenv("JUICE_SHOP_SECOND_EMAIL"),
          second_password=os.getenv("JUICE_SHOP_SECOND_PASSWORD"),
          basket_id=int(os.getenv("JUICE_SHOP_BASKET_ID", "1")),
        )
      elif profile.kind == "dvwa":
        target_results, account = run_dvwa_checks(
          target,
          username=os.getenv("DVWA_USERNAME"),
          password=os.getenv("DVWA_PASSWORD"),
          security_level=os.getenv("DVWA_SECURITY_LEVEL", "low"),
          include_intrusive_checks=os.getenv(
            "VIBEPEN_ENABLE_INTRUSIVE_TESTS", ""
          ).strip().lower() in {"1", "true", "yes", "on"},
        )
      elif profile.kind != "generic":
        target_results.add_skipped(
          "Dynamic analysis",
          "Target-specific checks",
          profile.message or "No target-specific checks are available.",
        )
      if not isinstance(target_results, ScanResults):
        raw_results = target_results
        target_results = run_checks(
          "Dynamic analysis",
          [("Target-specific checks", lambda: raw_results)],
        )
    except Exception as error:
      logger.warning(
        "Target scanner failed (error_type=%s).",
        type(error).__name__,
      )
      target_results.add_error(
        "Dynamic analysis",
        "Target-specific checks",
        "Target-specific checks could not complete.",
      )
    scanner_results = merge_results(scanner_results, target_results)

  try:
    network_info = scan_target_network(target)
    if not isinstance(network_info, dict):
      raise TypeError("Network scanner returned an invalid result.")
  except Exception as error:
    logger.warning(
      "Host discovery failed (error_type=%s).",
      type(error).__name__,
    )
    network_info = {"status": "error", "open_ports": []}

  network_results = ScanResults()
  if network_info.get("status") == "success":
    network_results.check_results.append({
      "id": "network-host-discovery",
      "label": "Host and port discovery",
      "scanner": "Network discovery",
      "status": "passed",
      "detail": "Host discovery completed.",
    })
  elif network_info.get("status") == "error":
    network_results.add_error(
      "Network discovery",
      "Host and port discovery",
      "Host discovery could not complete.",
    )
    network_info = {"status": "error", "open_ports": []}
  else:
    network_results.add_skipped(
      "Network discovery",
      "Host and port discovery",
      "The network scanner did not report a completion status.",
    )

  browser_scan_data: dict[str, Any] = {}

  def collect_browser_secrets() -> list[dict[str, Any]]:
    results = safe_secret_findings(target)
    crawled = getattr(results, "crawled", None)
    if isinstance(crawled, dict):
      browser_scan_data.update(crawled)
    return results

  secret_results = run_checks(
    "Browser secret scan",
    [("Crawled JavaScript", collect_browser_secrets)],
  )
  all_results = merge_results(scanner_results, network_results, secret_results)
  findings = list(all_results)
  report = build_scan_report(target, findings)
  completed_checks = sum(
    check["status"] in {"passed", "finding"}
    for check in all_results.check_results
  )
  failed_checks = sum(
    check["status"] == "error" for check in all_results.check_results
  )
  skipped_checks = sum(
    check["status"] == "skipped" for check in all_results.check_results
  )
  if failed_checks and not completed_checks:
    scan_status = "failed"
  elif failed_checks or skipped_checks:
    scan_status = "partial"
  else:
    scan_status = "complete"

  report["scan_status"] = scan_status
  report["scan_summary"] = {
    "checks_attempted": completed_checks + failed_checks,
    "checks_completed": completed_checks,
    "checks_failed": failed_checks,
    "checks_skipped": skipped_checks,
  }
  report["check_results"] = all_results.check_results
  report["scanner_errors"] = all_results.scanner_errors
  report["target_type"] = profile.label if profile is not None else "Website"
  report["scan_type"] = "URL"
  report["supported"] = profile.supported if profile is not None else False
  report["message"] = profile.message if profile is not None else "Target detection failed."
  report["authentication"] = {"checked": account is not None, "account": account}
  report["network_info"] = network_info
  if browser_scan_data:
    report["browser_observations"] = _browser_observations(browser_scan_data)
  _store_scan_report(report, user, session)
  return report

class DomainIn(BaseModel):
  domain: str

class VerifyIn(BaseModel):
  method: str = "dns"

@app.post("/api/domains")
def add_domain(
    body: DomainIn,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    _origin_check: None = Depends(require_same_origin),
) -> dict:
  try:
    return domain_service.issue_challenge(session, user.id, body.domain)
  except ValueError as error:
    raise HTTPException(status_code=400, detail=str(error))

@app.get("/api/domains")
def get_domains(user: User = Depends(current_user), session: Session = Depends(get_db)) -> dict:
  return {"domains": domain_service.list_domains(session, user.id)}

@app.post("/api/domains/{domain}/verify")
def verify_domain(
    domain: str,
    body: VerifyIn,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    _origin_check: None = Depends(require_same_origin),
) -> dict:
  try:
    return domain_service.verify_domain(session, user.id, domain, body.method)
  except ValueError as error:
    raise HTTPException(status_code=400, detail=str(error))
  except KeyError:
    raise HTTPException(status_code=404, detail="Add this domain first to get a verification token.")

@app.delete("/api/domains/{domain}")
def delete_domain(
    domain: str,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    _origin_check: None = Depends(require_same_origin),
) -> dict:
  try:
    return {"deleted": domain_service.remove_domain(session, user.id, domain)}
  except ValueError as error:
    raise HTTPException(status_code=400, detail=str(error))

@app.get("/api/history")
def history(
    target: str = Query("http://localhost:3000", min_length=1),
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
) -> dict:
  return {"target": target.rstrip("/"), "history": get_scan_history(target, user.id, session)}


@app.get("/api/history/all")
def all_history(user: User = Depends(current_user), session: Session = Depends(get_db)) -> dict:
  return {"history": get_all_scan_history(user.id, session)}


@app.get("/api/history/{scan_id}")
def history_report(
    scan_id: str,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
) -> dict:
  entry = get_scan(scan_id, user.id, session)
  if entry is None:
    raise HTTPException(status_code=404, detail="Scan not found.")
  report = dict(entry.get("report", {}))
  report.update({
      "id": entry["id"],
      "scanned_at": entry["scanned_at"],
      "target": entry["target"],
      "target_type": entry.get("target_type", report.get("target_type", "URL")),
  })
  return report


@app.delete("/api/history/{scan_id}")
def remove_history(
    scan_id: str,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    _origin_check: None = Depends(require_same_origin),
) -> dict:
  if not delete_scan(scan_id, user.id, session):
    raise HTTPException(status_code=404, detail="Scan not found.")
  return {"deleted": True}


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return DASHBOARD_HTML


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>VibePen Security Dashboard</title>
  <style>
    :root { --ink:#182225; --muted:#667276; --paper:#f5f2eb; --panel:#fffdf8; --line:#d9d5ca; --red:#b83b32; --amber:#b97920; --blue:#276b75; }
    * { box-sizing:border-box; }
    body { margin:0; color:var(--ink); background:var(--paper); font-family: Georgia, 'Times New Roman', serif; }
    main { width:min(1120px, calc(100% - 32px)); margin:0 auto; padding:44px 0 64px; }
    header { display:flex; align-items:end; justify-content:space-between; gap:24px; border-bottom:1px solid var(--line); padding-bottom:24px; }
    h1 { margin:0; font-size:clamp(2.2rem, 5vw, 4.2rem); line-height:.95; letter-spacing:-.02em; font-weight:500; }
    .eyebrow { color:var(--red); font:700 .75rem/1.2 Arial, sans-serif; letter-spacing:.12em; text-transform:uppercase; margin-bottom:12px; }
    .target { color:var(--muted); font: .9rem Arial, sans-serif; }
    .target-form { display:flex; gap:8px; align-items:center; margin-top:14px; }
    .target-input { width:min(360px, 65vw); border:1px solid var(--line); background:var(--panel); color:var(--ink); padding:12px; font: .9rem Arial, sans-serif; }
    button { border:0; background:var(--ink); color:white; padding:13px 18px; font:700 .78rem Arial, sans-serif; letter-spacing:.08em; text-transform:uppercase; cursor:pointer; }
    button:hover { background:var(--red); }
    button:disabled { background:#667276; cursor:wait; }
    .scan-gear { display:inline-block; margin-right:7px; }
    .scan-gear.spinning { animation:spin 1s linear infinite; }
    @keyframes spin { to { transform:rotate(360deg); } }
    .summary { display:grid; grid-template-columns:1.2fr repeat(3, 1fr); gap:12px; margin:28px 0; }
    .metric { background:var(--panel); border:1px solid var(--line); padding:20px; min-height:110px; }
    .metric:first-child { background:var(--ink); color:white; }
    .metric label { display:block; color:var(--muted); font:700 .7rem Arial, sans-serif; letter-spacing:.1em; text-transform:uppercase; margin-bottom:16px; }
    .metric:first-child label { color:#b9c6c3; }
    .value { font-size:2.4rem; }
    .findings-head { display:flex; align-items:center; justify-content:space-between; margin:34px 0 12px; }
    h2 { font-size:1.7rem; font-weight:500; margin:0; }
    #status { color:var(--muted); font: .85rem Arial, sans-serif; }
    .finding { background:var(--panel); border:1px solid var(--line); border-left:5px solid var(--blue); padding:20px; margin:10px 0; }
    .finding.critical { border-left-color:var(--red); } .finding.high { border-left-color:#d05a36; } .finding.medium { border-left-color:var(--amber); }
    .finding-top { display:flex; justify-content:space-between; gap:16px; }
    .finding h3 { margin:0 0 8px; font-size:1.25rem; font-weight:500; }
    .badge { align-self:start; padding:6px 9px; color:white; background:var(--blue); font:700 .68rem Arial, sans-serif; letter-spacing:.08em; text-transform:uppercase; }
    .critical .badge { background:var(--red); } .high .badge { background:#d05a36; } .medium .badge { background:var(--amber); }
    .finding p { margin:7px 0; color:#3d484a; font: .92rem/1.5 Arial, sans-serif; }
    .finding code { display:block; overflow-wrap:anywhere; color:var(--muted); font: .78rem/1.45 Consolas, monospace; margin-top:12px; }
    .empty { border:1px dashed var(--line); padding:42px; text-align:center; color:var(--muted); font:1rem Arial, sans-serif; }
    .timeline { margin:0 0 34px; padding:18px 20px; background:var(--panel); border:1px solid var(--line); }
    .timeline-list { display:flex; gap:0; overflow-x:auto; padding:18px 0 6px; }
    .timeline-item { position:relative; min-width:150px; padding:0 18px 0 0; margin-right:18px; border-top:2px solid var(--blue); }
    .timeline-item::before { content:''; position:absolute; top:-7px; left:0; width:10px; height:10px; border-radius:50%; background:var(--blue); }
    .timeline-date { padding-top:12px; color:var(--muted); font:700 .72rem Arial, sans-serif; }
    .timeline-score { margin-top:8px; font-size:1.55rem; }
    .timeline-findings { color:var(--muted); font: .78rem Arial, sans-serif; }
    .network-card { background:var(--panel); border:1px solid var(--line); padding:22px; margin:0 0 28px; }
    .network-head { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--line); padding-bottom:14px; margin-bottom:16px; flex-wrap:wrap; gap:10px; }
    .network-meta { display:grid; grid-template-columns:repeat(auto-fit, minmax(200px, 1fr)); gap:14px; font: .88rem Arial, sans-serif; }
    .meta-box { background:var(--paper); border:1px solid var(--line); padding:12px 14px; }
    .meta-box label { display:block; color:var(--muted); font:700 .68rem Arial, sans-serif; text-transform:uppercase; letter-spacing:.08em; margin-bottom:4px; }
    .meta-box .val { font-size:1.05rem; font-weight:600; color:var(--ink); font-family:Consolas, monospace; }
    .ports-grid { display:grid; grid-template-columns:repeat(auto-fill, minmax(220px, 1fr)); gap:10px; margin-top:14px; }
    .port-item { background:var(--paper); border:1px solid var(--line); padding:10px 14px; display:flex; justify-content:space-between; align-items:center; }
    .port-num { font:700 .9rem/1.2 Consolas, monospace; color:var(--ink); }
    .port-svc { font:.75rem Arial, sans-serif; color:var(--muted); text-transform:uppercase; margin-top:2px; }
    .port-open { background:#e1efe6; color:#236838; font:700 .68rem Arial, sans-serif; padding:3px 7px; border-radius:3px; }
    @media (max-width:760px) { main { padding-top:28px; } header { align-items:start; flex-direction:column; } .summary { grid-template-columns:1fr 1fr; } .metric:first-child { grid-column:span 2; } .finding-top { flex-direction:column; } }
  </style>
</head>
<body>
<main>
  <header>
    <div><div class="eyebrow">Website safety check</div><h1>VibePen</h1><div class="target-form"><label class="target" for="target-input">Website</label><input class="target-input" id="target-input" type="url" value="http://localhost:3000" placeholder="https://example.com"></div><div class="target" id="target">Website: loading...</div></div>
    <button id="scan" type="button"><span id="scan-gear" class="scan-gear" hidden aria-hidden="true">⚙</span><span id="scan-label">Run scan</span></button>
  </header>
  <section class="summary" aria-label="Scan summary">
    <div class="metric"><label>Risk score</label><div class="value" id="risk">--</div></div>
    <div class="metric"><label>Total findings</label><div class="value" id="total">--</div></div>
    <div class="metric"><label>Critical</label><div class="value" id="critical">--</div></div>
    <div class="metric"><label>High / medium</label><div class="value" id="highmedium">--</div></div>
  </section>

  <section class="network-card" aria-label="Network Reconnaissance">
    <div class="network-head">
      <div>
        <h2 style="font-size:1.35rem; margin:0 0 4px;">Host & Port Discovery (Nmap)</h2>
        <div class="target" id="recon-engine">Scanner: Ready</div>
      </div>
      <div id="target-ip-badge" class="badge" style="background:var(--ink); font-size:.8rem; padding:8px 12px;">IP: Tracking...</div>
    </div>
    <div class="network-meta">
      <div class="meta-box"><label>Domain / Host</label><div class="val" id="meta-host">--</div></div>
      <div class="meta-box"><label>Resolved IP Address</label><div class="val" id="meta-ip">--</div></div>
      <div class="meta-box"><label>Target Scope</label><div class="val" id="meta-scope">--</div></div>
      <div class="meta-box"><label>Open Ports Found</label><div class="val" id="meta-ports">--</div></div>
    </div>
    <div id="ports-list-wrap">
      <div class="empty" style="padding:20px; margin-top:14px;">Run a scan to discover open ports and services.</div>
    </div>
  </section>

  <section class="timeline" aria-label="Scan history"><div class="findings-head"><h2>Recent checks</h2><div class="target">Brief history for this website</div></div><div id="history" class="timeline-list"><div class="empty">No previous checks yet.</div></div></section>
  <div class="findings-head"><h2>What we found</h2><div id="status" role="status" aria-live="polite">Ready</div></div>
  <section id="findings"><div class="empty">Run a scan to inspect the live target.</div></section>
</main>
<script>
  let target = localStorage.getItem('vibepen-target') || 'http://localhost:3000';
  const $ = (id) => document.getElementById(id);
  $('target-input').value = target;
  function render(report) {
    const counts = report.severity_counts || {};
    const net = report.network_info || {};
    $('target').textContent = `${report.target_type || 'Website'}: ${report.target}`;
    $('risk').textContent = report.risk_score;
    $('total').textContent = report.total_findings;
    $('critical').textContent = counts.critical || 0;
    $('highmedium').textContent = `${counts.high || 0} / ${counts.medium || 0}`;

    // Render Network Reconnaissance & IP Tracking
    $('recon-engine').textContent = `Recon Engine: ${net.scanner || 'Nmap 7.991'}${net.duration_seconds ? ' (' + net.duration_seconds + 's)' : ''}`;
    $('target-ip-badge').textContent = net.ip_address ? `IP: ${net.ip_address}` : 'IP: Unresolved';
    $('meta-host').textContent = net.hostname || '--';
    $('meta-ip').textContent = net.ip_address || 'Unresolved';
    $('meta-scope').textContent = net.is_local ? 'Local Sandbox' : 'External Host';
    $('meta-ports').textContent = (net.open_ports && net.open_ports.length) ? `${net.open_ports.length} Open` : 'None open';

    if (net.open_ports && net.open_ports.length) {
      $('ports-list-wrap').innerHTML = `<div class="ports-grid">` + net.open_ports.map(p => `
        <div class="port-item">
          <div>
            <div class="port-num">${p.port}/${p.protocol}</div>
            <div class="port-svc">${escapeHtml(p.service)}${p.product ? ' · ' + escapeHtml(p.product) : ''}</div>
          </div>
          <span class="port-open">OPEN</span>
        </div>
      `).join('') + `</div>`;
    } else {
      $('ports-list-wrap').innerHTML = `<div class="empty" style="padding:16px; margin-top:14px;">No open ports identified in the checked range.</div>`;
    }

    $('findings').innerHTML = !report.supported ? `<div class="empty">${escapeHtml(report.message || 'This website is not supported yet.')}</div>` : report.findings.length ? report.findings.map((item) => `
      <article class="finding ${item.severity}">
        <div class="finding-top"><div><h3>${escapeHtml(item.title)}</h3><p>${escapeHtml(item.description)}</p></div><span class="badge">${item.severity} · ${item.score}</span></div>
        <p><strong>Why this was flagged:</strong> ${escapeHtml(item.evidence)}</p><p><strong>What to do:</strong> ${escapeHtml(item.remediation || 'Review this result manually.')}</p>
        <code>Technical detail: ${escapeHtml(item.location || 'No location supplied')} · confidence ${Math.round(item.confidence * 100)}%</code>
      </article>`).join('') : '<div class="empty">No vulnerabilities were reported by this scan.</div>';
  }
  function renderHistory(entries) {
    $('history').innerHTML = entries.length ? entries.map((item) => {
      const date = new Date(item.scanned_at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
      return `<article class="timeline-item"><div class="timeline-date">${escapeHtml(date)}</div><div class="timeline-score">${item.risk_score}</div><div class="timeline-findings">${item.total_findings} problem${item.total_findings === 1 ? '' : 's'}</div></article>`;
    }).join('') : '<div class="empty">No previous checks yet.</div>';
  }
  function loadHistory() {
    return fetch(`/api/history?target=${encodeURIComponent(target)}`)
      .then(res => res.ok ? res.json() : {history: []})
      .then(data => renderHistory(data.history || []))
      .catch(() => {});
  }
  function escapeHtml(value) { return String(value).replace(/[&<>'"]/g, (char) => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[char])); }
  async function runScan() {
    $('status').textContent = 'Checking host & scanning website...'; $('scan').disabled = true; $('scan-gear').hidden = false; $('scan-gear').classList.add('spinning'); $('scan-label').textContent = 'Scanning...';
    try {
      target = $('target-input').value.trim().replace(/\/$/, '');
      if (!/^https?:\/\//i.test(target)) throw new Error('Enter a website address starting with http:// or https://.');
      localStorage.setItem('vibepen-target', target);
      const response = await fetch(`/api/scan?target=${encodeURIComponent(target)}`, { method: 'POST' });
      if (!response.ok) throw new Error(await response.text());
      render(await response.json()); await loadHistory(); $('status').textContent = 'Scan complete';
    }
    catch (error) { $('status').textContent = 'Scan failed'; $('findings').innerHTML = `<div class="empty">${escapeHtml(error.message)}</div>`; }
    finally { $('scan').disabled = false; $('scan-gear').hidden = true; $('scan-gear').classList.remove('spinning'); $('scan-label').textContent = 'Run scan'; }
  }
  $('scan').addEventListener('click', runScan); runScan();
</script>
</body>
</html>"""