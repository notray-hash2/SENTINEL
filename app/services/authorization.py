from functools import wraps

from flask import jsonify
from flask_login import current_user, login_required


def role_required(*roles):
    """Require an authenticated session with one of the allowed roles."""
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return jsonify({'error': 'Authentication required'}), 401
            role = getattr(current_user, 'role', 'ADMIN')
            if role not in roles:
                return jsonify({'error': 'Forbidden'}), 403
            return view(*args, **kwargs)
        return wrapped
    return decorator


admin_required = role_required('ADMIN')
analyst_required = role_required('ADMIN', 'ANALYST')
