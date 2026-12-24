from flask_login import current_user

from app.extensions import db
from app.models import AuditRecord


def audit(action, target_type=None, target_id=None, details=None):
    actor = current_user.username if getattr(current_user, 'is_authenticated', False) else 'system'
    db.session.add(AuditRecord(
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        details=details,
    ))
