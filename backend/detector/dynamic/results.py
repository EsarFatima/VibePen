import logging
import re
from collections.abc import Callable, Iterable
from typing import Any


logger = logging.getLogger(__name__)


class ScanResults(list[dict[str, Any]]):
    def __init__(
        self,
        findings: Iterable[dict[str, Any]] = (),
        *,
        check_results: Iterable[dict[str, str]] = (),
        scanner_errors: Iterable[dict[str, str]] = (),
    ) -> None:
        super().__init__(findings)
        self.check_results = list(check_results)
        self.scanner_errors = list(scanner_errors)

    def add_error(self, scanner: str, check: str, detail: str) -> None:
        error = {"scanner": scanner, "check": check, "message": detail}
        self.scanner_errors.append(error)
        self.check_results.append({
            "id": _check_id(scanner, check),
            "label": check,
            "scanner": scanner,
            "status": "error",
            "detail": detail,
        })

    def add_skipped(self, scanner: str, check: str, detail: str) -> None:
        self.check_results.append({
            "id": _check_id(scanner, check),
            "label": check,
            "scanner": scanner,
            "status": "skipped",
            "detail": detail,
        })


def _check_id(scanner: str, check: str) -> str:
    value = f"{scanner}-{check}".lower()
    return re.sub(r"[^a-z0-9]+", "-", value).strip("-")


def run_checks(
    scanner: str,
    checks: Iterable[tuple[str, Callable[[], list[dict[str, Any]]]]],
) -> ScanResults:
    results = ScanResults()
    seen: set[tuple[str, str, str]] = set()

    for check_name, check in checks:
        try:
            output = check()
        except Exception as error:
            logger.warning(
                "Scanner check failed: scanner=%s check=%s error_type=%s",
                scanner,
                check_name,
                type(error).__name__,
            )
            results.add_error(scanner, check_name, "This check could not complete.")
            continue

        if not isinstance(output, list):
            logger.warning(
                "Scanner returned an invalid result: scanner=%s check=%s",
                scanner,
                check_name,
            )
            results.add_error(scanner, check_name, "The scanner returned an invalid result.")
            continue

        findings = []
        had_error = False
        for item in output:
            if not isinstance(item, dict):
                had_error = True
                continue
            if "error" in item:
                had_error = True
                continue
            findings.append(item)

        if had_error:
            logger.warning(
                "Scanner check reported an error: scanner=%s check=%s",
                scanner,
                check_name,
            )

        for item in findings:
            finding = dict(item)
            finding.setdefault("source", scanner)
            identity = (
                str(finding.get("type", "")),
                str(finding.get("location", "")),
                str(finding.get("evidence", "")),
            )
            if identity not in seen:
                seen.add(identity)
                results.append(finding)

        if had_error:
            results.add_error(scanner, check_name, "This check could not complete.")
        else:
            results.check_results.append({
                "id": _check_id(scanner, check_name),
                "label": check_name,
                "scanner": scanner,
                "status": "finding" if findings else "passed",
                "detail": (
                    f"{len(findings)} finding(s) returned."
                    if findings
                    else "No issue was detected by this check."
                ),
            })

    return results


def merge_results(*batches: ScanResults) -> ScanResults:
    return ScanResults(
        (finding for batch in batches for finding in batch),
        check_results=(check for batch in batches for check in batch.check_results),
        scanner_errors=(error for batch in batches for error in batch.scanner_errors),
    )
