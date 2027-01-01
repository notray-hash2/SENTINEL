import ipaddress
import json
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from uuid import UUID

from flask import current_app, jsonify, request
from flask_login import current_user
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from app.blueprints.api import api_bp
from app.extensions import csrf, db
from app.models import (
    EXTERNAL_EVENT_TYPES,
    EVT_HTTP_REQUEST,
    Event,
    Host,
    Integration,
    User,
    utcnow,
)
from app.services.audit import audit
from app.services.authorization import admin_required
from app.services.log_analyzer import ClientEventConflict, LogAnalyzer


_rate_lock = threading.Lock()
_rate_buckets = {}
_PRIVILEGED_FIELDS = {
    'host_id', 'trusted_host_id', 'severity', 'alert_severity',
    'origin', 'acknowledged', 'alert_id', 'integrity_hash',
    'integration_id', 'event_id', 'rule_id', 'detection_results',
    'host_name', 'application_name', 'alerts', 'alert_type',
}
_SENSITIVE_FIELDS = {
    'password', 'passwd', 'token', 'access_token', 'refresh_token', 'secret',
    'api_key', 'authorization', 'authorization_header', 'proxy_authorization',
    'cookie', 'cookies', 'set_cookie', 'headers', 'request_headers',
    'request_body', 'body',
}
_SENSITIVE_HEADER = re.compile(
    r"""(?i)["']?(?:authorization|proxy-authorization|cookie|set-cookie)["']?\s*[:=].*$"""
)
_SENSITIVE_VALUE = re.compile(
    r"""(?i)["']?(?:password|passwd|token|access_token|refresh_token|api[_-]?key|secret)["']?"""
    r"""\s*[:=]\s*["']?[^,"'\s;}]+"""
)
_BEARER_VALUE = re.compile(r'(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+')


def _credential():
    value = request.headers.get('X-Integration-Credential', '').strip()
    return value if value else None


def _check_credential(value):
    if not value or len(value) > 512:
        return None
    for integration in Integration.query.filter_by(active=True).all():
        if check_password_hash(integration.credential_hash, value):
            if integration.revoked_at is not None:
                return None
            integration.last_used_at = utcnow()
            return integration
    return None


def _rate_limited():
    limit = max(int(current_app.config.get('INGEST_RATE_LIMIT', 60)), 1)
    key = request.remote_addr or 'unknown'
    now = time.monotonic()
    with _rate_lock:
        timestamps = [stamp for stamp in _rate_buckets.get(key, []) if now - stamp < 60]
        if len(timestamps) >= limit:
            _rate_buckets[key] = timestamps
            return True
        timestamps.append(now)
        _rate_buckets[key] = timestamps
    return False


@api_bp.route('/ingest', methods=['POST'])
@csrf.exempt
def ingest_external_event():
    if _rate_limited():
        return jsonify({'error': 'Rate limit exceeded'}), 429

    credential = _credential()
    if credential is None:
        return jsonify({'error': 'Missing integration credential'}), 401

    integration = _check_credential(credential)
    if integration is None:
        return jsonify({'error': 'Invalid or revoked integration credential'}), 401

    content_length = request.content_length
    limit = int(current_app.config.get('MAX_INGEST_BYTES', 64 * 1024))
    if content_length is not None and content_length > limit:
        return jsonify({'error': 'Payload too large'}), 413

    raw = request.stream.read(limit + 1)
    if len(raw) > limit:
        return jsonify({'error': 'Payload too large'}), 413
    if not request.is_json:
        return jsonify({'error': 'Content-Type must be application/json'}), 415

    try:
        payload = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return jsonify({'error': 'Malformed JSON'}), 400
    if not isinstance(payload, dict):
        return jsonify({'error': 'JSON payload must be an object'}), 400

    privileged = sorted(
        key for key in payload
        if key.lower().replace('-', '_') in _PRIVILEGED_FIELDS
    )
    if privileged:
        return jsonify({'error': 'Payload contains privileged server fields'}), 400
    sensitive = sorted(
        key for key in payload
        if key.lower().replace('-', '_') in _SENSITIVE_FIELDS
    )
    if sensitive:
        return jsonify({'error': 'Payload must not contain credentials or request secrets'}), 400

    event = _validate_event(payload)
    if isinstance(event, tuple):
        return jsonify({'error': event[0]}), event[1]

    integration_id = integration.id
    try:
        result = LogAnalyzer.ingest(
            [event], integration.host_id, origin='EXTERNAL', archive=False,
            integration_id=integration_id,
        )
    except ClientEventConflict:
        db.session.rollback()
        return jsonify({
            'error': 'client_event_id is already associated with different event data',
        }), 409
    except IntegrityError:
        db.session.rollback()
        duplicate = (
            Event.query.filter_by(
                integration_id=integration_id,
                client_event_id=event.get('client_event_id'),
            ).first()
            if event.get('client_event_id') else None
        )
        if duplicate is not None:
            if not LogAnalyzer.client_event_matches(
                    duplicate, event, integration.host_id, integration_id):
                return jsonify({
                    'error': (
                        'client_event_id is already associated with '
                        'different event data'
                    ),
                }), 409
            return jsonify({
                'message': 'Event accepted',
                'events_stored': 0,
                'duplicates_skipped': 1,
                'alerts': 0,
            }), 202
        return jsonify({'error': 'Event ingestion failed'}), 500
    except Exception:
        db.session.rollback()
        return jsonify({'error': 'Event ingestion failed'}), 500

    return jsonify({
        'message': 'Event accepted',
        'events_stored': result['events_stored'],
        'duplicates_skipped': result['duplicates_skipped'],
        'alerts': result['alerts']['total'],
    }), 202 if result['events_stored'] == 0 else 201


def _validate_event(payload):
    required = ('timestamp', 'event_type', 'message')
    missing = [name for name in required if name not in payload]
    if missing:
        return f"Missing required fields: {', '.join(missing)}", 400

    event_type = payload['event_type']
    if not isinstance(event_type, str) or event_type.upper() not in EXTERNAL_EVENT_TYPES:
        return 'Invalid event type', 400
    event_type = event_type.strip().upper()

    timestamp = payload['timestamp']
    if not isinstance(timestamp, str) or len(timestamp) > 64:
        return 'Invalid timestamp', 400
    try:
        parsed = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return 'Invalid timestamp', 400
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)

    message = payload['message']
    if (not isinstance(message, str) or not (1 <= len(message.strip()) <= 1000)
            or _has_control_characters(message)):
        return 'Invalid message length', 400
    message = _redact_sensitive_text(message.strip())

    source_ip = payload.get('source_ip')
    source = payload.get('source')
    if source_ip is not None:
        if (not isinstance(source_ip, str) or len(source_ip) > 45
                or _has_control_characters(source_ip)):
            return 'Invalid source_ip length', 400
        try:
            source_ip = str(ipaddress.ip_address(source_ip.strip()))
        except ValueError:
            return 'Invalid source_ip', 400
    elif source is not None:
        if (not isinstance(source, str) or not (1 <= len(source.strip()) <= 200)
                or _has_control_characters(source)):
            return 'Invalid source length', 400
        try:
            source_ip = str(ipaddress.ip_address(source.strip()))
        except ValueError:
            # Older integrations used `source` for labels as well as IPs.
            # Keep accepting those payloads, but never store a label as an IP.
            source_ip = None
    else:
        source_ip = None

    username = payload.get('user')
    if username is not None:
        if not isinstance(username, str) or len(username) > 100 \
                or _has_control_characters(username):
            return 'Invalid user length', 400
    raw_log = payload.get('raw_log')
    if raw_log is not None:
        if not isinstance(raw_log, str) or len(raw_log) > 4000 \
                or _has_control_characters(raw_log):
            return 'Invalid raw_log length', 400
        raw_log = _redact_sensitive_text(raw_log)
    device_name = payload.get('device_name')
    if device_name is not None:
        if not isinstance(device_name, str) or len(device_name) > 200 \
                or _has_control_characters(device_name):
            return 'Invalid device_name length', 400
    file_path = payload.get('file_path')
    if file_path is not None:
        if not isinstance(file_path, str) or len(file_path) > 500 \
                or _has_control_characters(file_path):
            return 'Invalid file_path length', 400

    client_event_id = payload.get('client_event_id')
    if client_event_id is not None:
        if not isinstance(client_event_id, str) or len(client_event_id) > 36 \
                or _has_control_characters(client_event_id):
            return 'Invalid client_event_id', 400
        try:
            client_event_id = str(UUID(client_event_id))
        except ValueError:
            return 'Invalid client_event_id', 400

    http_method = payload.get('http_method')
    if http_method is not None:
        if not isinstance(http_method, str) \
                or not re.fullmatch(r'[A-Za-z]{1,16}', http_method) \
                or _has_control_characters(http_method):
            return 'Invalid http_method', 400
        http_method = http_method.upper()

    request_path = payload.get('request_path')
    if request_path is not None:
        if (not isinstance(request_path, str) or len(request_path) > 500
                or not request_path.startswith('/')
                or '?' in request_path or '#' in request_path
                or _has_control_characters(request_path)):
            return 'Invalid request_path', 400

    http_status_code = payload.get('http_status_code')
    if http_status_code is not None:
        if (type(http_status_code) is not int
                or not 100 <= http_status_code <= 599):
            return 'Invalid http_status_code', 400

    if (http_method is None) != (request_path is None):
        return 'http_method and request_path must be supplied together', 400
    if event_type == 'HTTP_ERROR' and (
            http_status_code is None or http_status_code < 400):
        return 'HTTP_ERROR requires an HTTP error status code', 400
    if event_type == EVT_HTTP_REQUEST and (
            http_method is None or request_path is None):
        return 'HTTP_REQUEST requires HTTP method and request path', 400
    if event_type == 'SUSPICIOUS_REQUEST' and (
            http_method is None or request_path is None):
        return 'SUSPICIOUS_REQUEST requires HTTP method and request path', 400

    return {
        'timestamp': parsed,
        'alert_type': event_type,
        'source_ip': source_ip,
        'user': username.strip() if username else username,
        'message': message,
        'raw_log': raw_log,
        'device_name': device_name.strip() if device_name else device_name,
        'file_path': file_path.strip() if file_path else file_path,
        'client_event_id': client_event_id,
        'http_method': http_method,
        'request_path': request_path,
        'http_status_code': http_status_code,
    }


def _has_control_characters(value):
    return any(ord(character) < 32 or ord(character) == 127 for character in value)


def _redact_sensitive_text(value):
    """Remove common credential values and sensitive HTTP headers before storage."""
    value = _SENSITIVE_HEADER.sub('[REDACTED HTTP CREDENTIAL HEADER]', value)
    value = _BEARER_VALUE.sub('Bearer [REDACTED]', value)
    return _SENSITIVE_VALUE.sub('[REDACTED CREDENTIAL]', value)


def _new_credential():
    credential = 'siem_' + secrets.token_urlsafe(32)
    return credential, generate_password_hash(credential), credential[:12]


@api_bp.route('/integrations', methods=['GET'])
@admin_required
def list_integrations():
    return jsonify([integration.to_dict() for integration in Integration.query.order_by(Integration.name).all()])


@api_bp.route('/integrations', methods=['POST'])
@admin_required
def create_integration():
    data = request.get_json(silent=True) or {}
    name = data.get('name')
    host_id = data.get('host_id')
    if not isinstance(name, str) or not (1 <= len(name.strip()) <= 100):
        return jsonify({'error': 'Invalid integration name'}), 400
    if not isinstance(host_id, int):
        return jsonify({'error': 'A valid host_id is required'}), 400
    host = Host.query.get(host_id)
    if host is None:
        return jsonify({'error': 'Host not found'}), 404
    if Integration.query.filter_by(name=name.strip()).first():
        return jsonify({'error': 'Integration name already exists'}), 409

    credential, credential_hash, prefix = _new_credential()
    integration = Integration(
        name=name.strip(),
        host_id=host.id,
        credential_hash=credential_hash,
        credential_prefix=prefix,
        active=True,
    )
    db.session.add(integration)
    audit('integration_created', 'integration', None, f"Integration {name.strip()} created")
    db.session.commit()
    return jsonify({
        'integration': integration.to_dict(),
        'credential': credential,
        'warning': 'Store this credential securely; it cannot be retrieved again.',
    }), 201


@api_bp.route('/integrations/<int:integration_id>/revoke', methods=['POST'])
@admin_required
def revoke_integration(integration_id):
    integration = Integration.query.get_or_404(integration_id)
    integration.active = False
    integration.revoked_at = utcnow()
    audit('integration_revoked', 'integration', integration.id)
    db.session.commit()
    return jsonify(integration.to_dict()), 200


@api_bp.route('/integrations/<int:integration_id>/regenerate', methods=['POST'])
@admin_required
def regenerate_integration(integration_id):
    integration = Integration.query.get_or_404(integration_id)
    credential, credential_hash, prefix = _new_credential()
    integration.credential_hash = credential_hash
    integration.credential_prefix = prefix
    integration.active = True
    integration.revoked_at = None
    integration.last_used_at = None
    audit('integration_credential_regenerated', 'integration', integration.id)
    db.session.commit()
    return jsonify({
        'integration': integration.to_dict(),
        'credential': credential,
        'warning': 'Store this credential securely; it cannot be retrieved again.',
    }), 200


@api_bp.route('/users', methods=['GET'])
@admin_required
def list_users():
    return jsonify([{
        'id': user.id,
        'username': user.username,
        'role': getattr(user, 'role', 'ADMIN'),
        'created_at': user.created_at.isoformat() if user.created_at else None,
    } for user in User.query.order_by(User.username).all()])


@api_bp.route('/users', methods=['POST'])
@admin_required
def create_user():
    data = request.get_json(silent=True) or {}
    username = data.get('username')
    password = data.get('password')
    role = data.get('role', 'ANALYST')
    if not isinstance(username, str) or not (3 <= len(username.strip()) <= 64):
        return jsonify({'error': 'Invalid username'}), 400
    if not isinstance(password, str) or len(password) < 12:
        return jsonify({'error': 'Password must be at least 12 characters'}), 400
    if role not in ('ADMIN', 'ANALYST'):
        return jsonify({'error': 'Invalid role'}), 400
    if User.query.filter_by(username=username.strip()).first():
        return jsonify({'error': 'Username already exists'}), 409
    user = User(username=username.strip(), role=role)
    user.set_password(password)
    db.session.add(user)
    audit('user_created', 'user', None, f"User {username.strip()} created with role {role}")
    db.session.commit()
    return jsonify({'id': user.id, 'username': user.username, 'role': user.role}), 201


@api_bp.route('/users/<int:user_id>', methods=['PUT'])
@admin_required
def update_user(user_id):
    user = User.query.get_or_404(user_id)
    data = request.get_json(silent=True) or {}
    if 'role' in data:
        if data['role'] not in ('ADMIN', 'ANALYST'):
            return jsonify({'error': 'Invalid role'}), 400
        user.role = data['role']
    if 'password' in data:
        if not isinstance(data['password'], str) or len(data['password']) < 12:
            return jsonify({'error': 'Password must be at least 12 characters'}), 400
        user.set_password(data['password'])
    audit('user_updated', 'user', user.id)
    db.session.commit()
    return jsonify({'id': user.id, 'username': user.username, 'role': user.role}), 200


@api_bp.route('/users/<int:user_id>', methods=['DELETE'])
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == getattr(current_user, 'id', None):
        return jsonify({'error': 'Cannot delete the current administrator'}), 400
    db.session.delete(user)
    audit('user_deleted', 'user', user.id, f"User {user.username} deleted")
    db.session.commit()
    return jsonify({'message': 'User removed'}), 200
