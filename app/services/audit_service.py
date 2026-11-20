"""Write entries to the audit log (see models/system.py)."""

from sqlalchemy.orm import Session

from app.models.system import AuditLog


def log_action(
    db: Session,
    action: str,
    *,
    actor_id: int | None = None,
    ip: str | None = None,
    target_type: str | None = None,
    target_id: int | None = None,
    details: dict | None = None,
) -> None:
    """
    Add an audit entry to the current transaction.

    It is saved when the caller commits, together with the change it describes.
    That way we never record an action that did not actually happen.
    """
    db.add(
        AuditLog(
            action=action,
            actor_id=actor_id,
            ip=ip,
            target_type=target_type,
            target_id=target_id,
            details_json=details or {},
        )
    )
