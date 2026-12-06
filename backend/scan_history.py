import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from db import ScanHistory, utcnow


def _target_key(target: str) -> str:
    return target.rstrip("/")


def _serialize_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _entry_from_row(row: ScanHistory) -> dict[str, Any]:
    report = json.loads(row.report_json)
    return {
        "id": row.id,
        "scanned_at": _serialize_timestamp(row.scanned_at),
        "target": row.target,
        "target_type": row.target_type,
        "risk_score": row.risk_score,
        "total_findings": row.total_findings,
        "severity_counts": report.get("severity_counts", {}),
        "report": report,
    }


def record_scan(report: dict[str, Any], user_id: int, db: Session) -> dict[str, Any]:
    scan_id = str(report.get("id") or uuid.uuid4().hex)
    report["id"] = scan_id
    row = ScanHistory(
        id=scan_id,
        user_id=user_id,
        target=_target_key(report["target"]),
        target_type=report.get("scan_type", report.get("target_type", "URL")),
        scanned_at=utcnow(),
        risk_score=float(report.get("risk_score", 0)),
        total_findings=int(report.get("total_findings", len(report.get("findings", [])))),
        report_json=json.dumps(report, separators=(",", ":"), ensure_ascii=False),
    )
    entry = _entry_from_row(row)
    try:
        db.add(row)
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        raise
    return entry


def get_scan_history(target: str, user_id: int, db: Session, limit: int = 10) -> list[dict[str, Any]]:
    rows = (
        db.query(ScanHistory)
        .filter_by(user_id=user_id, target=_target_key(target))
        .order_by(ScanHistory.scanned_at.desc())
        .limit(limit)
        .all()
    )
    return [_entry_from_row(row) for row in rows]


def get_all_scan_history(user_id: int, db: Session) -> list[dict[str, Any]]:
    rows = (
        db.query(ScanHistory)
        .filter_by(user_id=user_id)
        .order_by(ScanHistory.scanned_at.desc())
        .all()
    )
    return [_entry_from_row(row) for row in rows]


def get_scan(scan_id: str, user_id: int, db: Session) -> dict[str, Any] | None:
    row = (
        db.query(ScanHistory)
        .filter_by(id=scan_id, user_id=user_id)
        .first()
    )
    return _entry_from_row(row) if row else None


def delete_scan(scan_id: str, user_id: int, db: Session) -> bool:
    row = (
        db.query(ScanHistory)
        .filter_by(id=scan_id, user_id=user_id)
        .first()
    )
    if row is None:
        return False
    try:
        db.delete(row)
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        raise
    return True
