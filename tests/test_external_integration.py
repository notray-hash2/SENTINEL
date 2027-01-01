from datetime import datetime, timedelta
from uuid import uuid4

import pytest
from app.extensions import db
from app.models import (
    Alert,
    AuditRecord,
    Event,
    Host,
    Integration,
    IPRegistry,
    User,
)
import app.blueprints.api.integrations as integration_api


@pytest.fixture(autouse=True)
def clear_ingest_rate_buckets():
    integration_api._rate_buckets.clear()
    yield
    integration_api._rate_buckets.clear()


def _create_integration(auth_client, host, name='Customer Portal'):
    response = auth_client.post('/api/integrations', json={
        'name': name,
        'host_id': host.id,
    })
    assert response.status_code == 201
    body = response.get_json()
    return body['credential'], body['integration']['id']


def _payload(timestamp='2026-12-22T12:00:00Z', event_type='FAILED_LOGIN',
             source='203.0.113.10', message='Authentication failed'):
    return {
        'timestamp': timestamp,
        'event_type': event_type,
        'source_ip': source,
        'message': message,
        'user': 'portal-user',
    }


def test_valid_credential_submits_external_event(auth_client, host):
    credential, _ = _create_integration(
        auth_client, host, name='MIMSA QR Attendance'
    )
    response = auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json=_payload(),
    )
    assert response.status_code == 201
    event = Event.query.one()
    assert event.source_ip == '203.0.113.10'
    assert event.username == 'portal-user'
    assert event.origin == 'EXTERNAL'
    assert event.integrity_hash
    assert event.verify_integrity() is True


def test_application_label_is_not_stored_as_a_source_ip(auth_client, host):
    credential, _ = _create_integration(
        auth_client, host, name='MIMSA QR Attendance'
    )
    payload = _payload()
    payload.pop('source_ip')
    payload['source'] = 'MIMSA QR Attendance'
    payload['user'] = 'attendance-user'
    payload['message'] = 'Invalid credentials for attendance-user'

    response = auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json=payload,
    )

    assert response.status_code == 201
    event = Event.query.one()
    assert event.source_ip is None
    assert event.username == 'attendance-user'
    api_event = auth_client.get('/api/events').get_json()['events'][0]
    assert api_event['source_ip'] is None
    assert api_event['host_name'] == host.hostname
    assert api_event['application_name'] == 'MIMSA QR Attendance'
    assert api_event['event_type'] == 'FAILED_LOGIN'
    assert api_event['username'] == 'attendance-user'
    assert api_event['message'] == payload['message']


def test_existing_non_ip_external_source_is_hidden_without_rewriting(auth_client, host):
    legacy_event = Event(
        host_id=host.id,
        timestamp=datetime(2026, 12, 22, 12, 0),
        event_type='FAILED_LOGIN',
        source_ip='MIMSA QR Attendance',
        username='portal-user',
        message='Authentication failed',
        origin='EXTERNAL',
    )
    db.session.add(legacy_event)
    db.session.commit()

    api_event = auth_client.get('/api/events').get_json()['events'][0]

    assert api_event['source_ip'] is None
    assert db.session.get(Event, legacy_event.id).source_ip == 'MIMSA QR Attendance'


def test_ingest_accepts_missing_source_ip_without_fabricating_one(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    payload = _payload()
    payload.pop('source_ip')

    response = auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json=payload,
    )

    assert response.status_code == 201
    assert Event.query.one().source_ip is None


def test_external_timestamp_offset_is_normalized_to_utc(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    response = auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json=_payload(timestamp='2026-12-23T20:00:00+08:00'),
    )

    assert response.status_code == 201
    event = Event.query.one()
    assert event.timestamp == datetime(2026, 12, 23, 12, 0, 0)
    api_event = auth_client.get('/api/events').get_json()['events'][0]
    assert api_event['timestamp'] == '2026-12-23 12:00:00'


def test_example_sender_uses_server_peer_and_ignores_forwarded_header(monkeypatch):
    from examples import external_flask_app

    sent = {}

    class SentinelResponse:
        status_code = 202

        @staticmethod
        def json():
            return {'message': 'Event accepted'}

    def capture_post(url, **kwargs):
        sent.update(kwargs['json'])
        return SentinelResponse()

    monkeypatch.setattr(external_flask_app.requests, 'post', capture_post)
    response = external_flask_app.app.test_client().post(
        '/security-event',
        headers={'X-Forwarded-For': '198.51.100.23'},
    )

    assert response.status_code == 202
    assert sent['source_ip'] == '127.0.0.1'
    assert sent['user'] == 'demo-user'
    assert 'password' not in sent


def test_missing_invalid_and_revoked_credentials_are_rejected(auth_client, host):
    credential, integration_id = _create_integration(auth_client, host)
    assert auth_client.post('/api/ingest', json=_payload()).status_code == 401
    assert auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': 'invalid-secret'},
        json=_payload(),
    ).status_code == 401

    revoke = auth_client.post(f'/api/integrations/{integration_id}/revoke')
    assert revoke.status_code == 200
    assert auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json=_payload(),
    ).status_code == 401


def test_credential_is_not_stored_or_returned_after_creation(auth_client, host):
    credential, integration_id = _create_integration(auth_client, host)
    integration = Integration.query.get(integration_id)
    assert integration.credential_hash != credential
    assert credential not in integration.credential_hash
    listed = auth_client.get('/api/integrations').get_json()
    assert credential not in str(listed)


def test_integration_payload_validation(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}

    assert auth_client.post('/api/ingest', headers=headers, json={
        'timestamp': '2026-12-22T12:00:00Z',
        'event_type': 'FAILED_LOGIN',
        'source_ip': '203.0.113.10',
    }).status_code == 400
    assert auth_client.post('/api/ingest', headers=headers, json={
        **_payload(), 'timestamp': 'not-a-time',
    }).status_code == 400
    assert auth_client.post('/api/ingest', headers=headers, json={
        **_payload(), 'event_type': 'NOT_REAL',
    }).status_code == 400
    assert auth_client.post('/api/ingest', headers=headers, json={
        **_payload(), 'source_ip': 'MIMSA QR Attendance',
    }).status_code == 400
    malformed = auth_client.post(
        '/api/ingest',
        headers={**headers, 'Content-Type': 'application/json'},
        data='{"timestamp":',
    )
    assert malformed.status_code == 400


@pytest.mark.parametrize(('field', 'value'), [
    ('host_id', 123),
    ('trusted_host_id', 123),
    ('severity', 'HIGH'),
    ('alert_severity', 'HIGH'),
    ('origin', 'COLLECTED'),
    ('acknowledged', True),
    ('alert_id', 1),
    ('integrity_hash', 'forged'),
    ('integration_id', 1),
    ('event_id', 1),
    ('rule_id', 'R-01'),
    ('detection_results', []),
    ('host_name', 'spoofed'),
    ('application_name', 'spoofed'),
    ('alerts', []),
    ('alert_type', 'R-13'),
])
def test_ingestion_rejects_all_privileged_fields(auth_client, host, field, value):
    credential, _ = _create_integration(auth_client, host)
    response = auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json={**_payload(), field: value},
    )
    assert response.status_code == 400


def test_external_event_is_stored_detected_and_duplicate_safe(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    now = datetime.now().replace(microsecond=0)
    for i in range(5):
        payload = _payload(
            timestamp=(now - timedelta(seconds=i)).isoformat() + 'Z',
            source='203.0.113.20',
        )
        response = auth_client.post('/api/ingest', headers=headers, json=payload)
        assert response.status_code in (201, 202)

    events = auth_client.get('/api/events?source_ip=203.0.113.20').get_json()
    assert events['total'] == 5

    duplicate = auth_client.post(
        '/api/ingest',
        headers=headers,
        json=_payload(timestamp=now.isoformat() + 'Z', source='203.0.113.20'),
    )
    assert duplicate.status_code in (201, 202)


def test_oversized_payload_and_field_lengths_are_rejected(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    assert auth_client.post(
        '/api/ingest',
        headers=headers,
        data=' ' * 70000,
        content_type='application/json',
    ).status_code == 413
    assert auth_client.post('/api/ingest', headers=headers, json={
        **_payload(), 'message': 'x' * 1001,
    }).status_code == 400
    assert auth_client.post('/api/ingest', headers=headers, json={
        **_payload(), 'raw_log': 'x' * 4001,
    }).status_code == 400


def test_regenerated_credential_replaces_revoked_credential(auth_client, host):
    old_credential, integration_id = _create_integration(auth_client, host)
    response = auth_client.post(f'/api/integrations/{integration_id}/regenerate')
    assert response.status_code == 200
    new_credential = response.get_json()['credential']
    assert old_credential != new_credential
    assert auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': old_credential},
        json=_payload(),
    ).status_code == 401
    assert auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': new_credential},
        json=_payload(),
    ).status_code == 201


def test_analyst_read_and_acknowledge_but_cannot_administer(
        app, analyst, host):
    analyst_client = app.test_client()
    with analyst_client.session_transaction() as session:
        session['_user_id'] = str(analyst.id)
        session['_fresh'] = True
    with app.app_context():
        assert User.query.get(analyst.id).role == 'ANALYST'
    assert analyst.role == 'ANALYST'
    assert analyst_client.get('/api/users').status_code == 403

    assert analyst_client.get('/api/events').status_code == 200
    assert analyst_client.get('/api/alerts').status_code == 200
    assert analyst_client.post('/api/hosts', json={
        'hostname': 'Forbidden',
        'ip_address': '192.0.2.55',
        'os_type': 'LINUX',
    }).status_code == 403
    assert analyst_client.post('/api/integrations', json={
        'name': 'Forbidden',
        'host_id': host.id,
    }).status_code == 403
    assert analyst_client.delete('/api/events').status_code == 403
    assert analyst_client.post('/api/scheduler/run').status_code == 403
    assert analyst_client.get('/config').status_code == 403


def test_sensitive_actions_create_audit_records(auth_client, host):
    credential, integration_id = _create_integration(auth_client, host)
    auth_client.post(f'/api/integrations/{integration_id}/revoke')
    assert AuditRecord.query.filter_by(action='integration_created').count() == 1
    assert AuditRecord.query.filter_by(action='integration_revoked').count() == 1


def test_ingest_rate_limit_is_enforced(app, auth_client, host):
    integration_api._rate_buckets.clear()
    credential, _ = _create_integration(auth_client, host)
    app.config['INGEST_RATE_LIMIT'] = 2
    headers = {'X-Integration-Credential': credential}

    assert auth_client.post('/api/ingest', headers=headers, json=_payload()).status_code == 201
    assert auth_client.post('/api/ingest', headers=headers, json=_payload(
        timestamp='2026-12-22T12:00:01Z')).status_code == 201
    assert auth_client.post('/api/ingest', headers=headers, json=_payload(
        timestamp='2026-12-22T12:00:02Z')).status_code == 429


def test_web_event_metadata_and_application_identity(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    response = auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json={
            **_payload(event_type='SUCCESSFUL_LOGIN'),
            'client_event_id': str(uuid4()),
            'http_method': 'post',
            'request_path': '/auth/login',
            'http_status_code': 200,
        },
    )

    assert response.status_code == 201
    event = Event.query.one()
    assert event.host_id == host.id
    assert event.integration.name == 'Customer Portal'
    assert event.to_dict()['application_name'] == 'Customer Portal'
    assert event.to_dict()['http_method'] == 'POST'
    assert event.to_dict()['request_path'] == '/auth/login'
    assert event.to_dict()['http_status_code'] == 200
    assert event.verify_integrity() is True


@pytest.mark.parametrize('payload_changes', [
    {'http_method': 'BAD METHOD', 'request_path': '/login'},
    {'http_method': 'GET', 'request_path': '/login?token=secret'},
    {'http_method': 'GET', 'request_path': 'login'},
    {'http_status_code': True},
    {'http_status_code': '401'},
    {'http_method': 'GET'},
    {'event_type': 'HTTP_ERROR', 'http_status_code': 200},
    {'event_type': 'HTTP_REQUEST'},
    {'event_type': 'SUSPICIOUS_REQUEST'},
])
def test_invalid_http_metadata_is_rejected(auth_client, host, payload_changes):
    credential, _ = _create_integration(auth_client, host)
    response = auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json={**_payload(), **payload_changes},
    )
    assert response.status_code == 400


def test_secret_fields_and_log_injection_are_rejected_or_redacted(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}

    rejected = auth_client.post('/api/ingest', headers=headers, json={
        **_payload(), 'Authorization': 'Bearer do-not-store',
    })
    assert rejected.status_code == 400

    injected = auth_client.post('/api/ingest', headers=headers, json={
        **_payload(), 'message': 'login failed\nforged event',
    })
    assert injected.status_code == 400

    redacted = auth_client.post('/api/ingest', headers=headers, json={
        **_payload(),
        'message': 'Authentication failed Authorization: Bearer do-not-store',
        'raw_log': 'password=hunter2 token=do-not-store',
    })
    assert redacted.status_code == 201
    event = Event.query.one()
    assert 'do-not-store' not in event.message
    assert 'do-not-store' not in event.raw_log
    assert 'hunter2' not in event.raw_log


def test_integration_cannot_select_host_and_separate_integrations_are_isolated(
        auth_client, host):
    other_host = Host(
        hostname='Other application host',
        ip_address='192.0.2.50',
        os_type='LINUX',
    )
    db.session.add(other_host)
    db.session.commit()
    first_credential, _ = _create_integration(auth_client, host, 'Portal A')
    second_credential, _ = _create_integration(auth_client, host, 'Portal B')
    headers = {'X-Integration-Credential': first_credential}

    spoofed = auth_client.post('/api/ingest', headers=headers, json={
        **_payload(), 'host_id': other_host.id,
    })
    assert spoofed.status_code == 400

    shared_id = str(uuid4())
    for credential in (first_credential, second_credential):
        response = auth_client.post(
            '/api/ingest',
            headers={'X-Integration-Credential': credential},
            json={
                **_payload(),
                'client_event_id': shared_id,
                'http_method': 'GET',
                'request_path': '/same-second',
                'http_status_code': 200,
            },
        )
        assert response.status_code == 201

    events = Event.query.order_by(Event.id).all()
    assert len(events) == 2
    assert [event.host_id for event in events] == [host.id, host.id]
    assert [event.integration.name for event in events] == ['Portal A', 'Portal B']


def test_client_event_id_prevents_replay_but_preserves_distinct_same_second_events(
        auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    timestamp = datetime.now().replace(microsecond=0).isoformat() + 'Z'
    first_id = str(uuid4())
    base = {
        **_payload(timestamp=timestamp),
        'http_method': 'GET',
        'request_path': '/resource',
        'http_status_code': 200,
    }

    first = auth_client.post('/api/ingest', headers=headers, json={
        **base, 'client_event_id': first_id,
    })
    retry = auth_client.post('/api/ingest', headers=headers, json={
        **base, 'client_event_id': first_id,
    })
    separate = auth_client.post('/api/ingest', headers=headers, json={
        **base, 'client_event_id': str(uuid4()),
    })

    assert first.status_code == 201
    assert retry.status_code == 202
    assert separate.status_code == 201
    assert Event.query.count() == 2


def test_reusing_client_event_id_with_different_evidence_conflicts(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    event_id = str(uuid4())
    payload = {
        **_payload(),
        'client_event_id': event_id,
        'raw_log': 'first evidence',
    }

    first = auth_client.post('/api/ingest', headers=headers, json=payload)
    retry = auth_client.post('/api/ingest', headers=headers, json=payload)
    conflict = auth_client.post('/api/ingest', headers=headers, json={
        **payload,
        'message': 'different evidence',
    })

    assert first.status_code == 201
    assert retry.status_code == 202
    assert conflict.status_code == 409
    assert Event.query.count() == 1


def test_legacy_deduplication_preserves_distinct_evidence(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    base = {
        **_payload(),
        'timestamp': '2026-12-22T12:00:00Z',
        'raw_log': 'same raw evidence',
        'device_name': 'scanner-a',
    }

    first = auth_client.post('/api/ingest', headers=headers, json=base)
    identical = auth_client.post('/api/ingest', headers=headers, json=base)
    changed_message = auth_client.post('/api/ingest', headers=headers, json={
        **base, 'message': 'different finding',
    })
    changed_raw = auth_client.post('/api/ingest', headers=headers, json={
        **base, 'raw_log': 'different raw evidence',
    })
    changed_device = auth_client.post('/api/ingest', headers=headers, json={
        **base, 'device_name': 'scanner-b',
    })

    assert [response.status_code for response in (
        first, identical, changed_message, changed_raw, changed_device
    )] == [201, 202, 201, 201, 201]
    assert Event.query.count() == 4


def test_external_failed_login_detection_is_application_scoped_and_idempotent(
        auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    now = datetime.now().replace(microsecond=0)

    for index in range(5):
        response = auth_client.post('/api/ingest', headers=headers, json={
            **_payload(
                timestamp=(now + timedelta(seconds=index)).isoformat() + 'Z',
                source='203.0.113.31',
            ),
            'client_event_id': str(uuid4()),
        })
        assert response.status_code == 201

    alert = Alert.query.filter_by(rule_id='R-01').one()
    assert alert.to_dict()['application_name'] == 'Customer Portal'
    from app.services.detection import DetectionEngine
    assert DetectionEngine.run()['R-01'] == 0
    assert Alert.query.filter_by(rule_id='R-01').count() == 1


def test_failed_login_thresholds_are_independent_per_integration(auth_client, host):
    first, _ = _create_integration(auth_client, host, 'Portal One')
    second, _ = _create_integration(auth_client, host, 'Portal Two')
    now = datetime.now().replace(microsecond=0)

    for credential in (first, second):
        for index in range(3):
            response = auth_client.post(
                '/api/ingest',
                headers={'X-Integration-Credential': credential},
                json={
                    **_payload(
                        timestamp=(now + timedelta(seconds=index)).isoformat() + 'Z',
                        source='203.0.113.55',
                    ),
                    'client_event_id': str(uuid4()),
                },
            )
            assert response.status_code == 201

    assert Alert.query.filter_by(rule_id='R-01').count() == 0
    assert Alert.query.filter_by(rule_id='R-11').count() == 0


def test_distributed_failures_against_one_account_raise_r11(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    now = datetime.now().replace(microsecond=0)

    for index in range(5):
        source_ip = '8.8.8.8' if index < 3 else '1.1.1.1'
        response = auth_client.post('/api/ingest', headers=headers, json={
            **_payload(
                timestamp=(now + timedelta(seconds=index)).isoformat() + 'Z',
                source=source_ip,
            ),
            'client_event_id': str(uuid4()),
        })
        assert response.status_code == 201

    alert = Alert.query.filter_by(rule_id='R-11').one()
    assert alert.severity == 'HIGH'
    assert alert.to_dict()['application_name'] == 'Customer Portal'


def test_http_request_burst_threshold_is_configurable_and_idempotent(
        app, auth_client, host):
    app.config['DETECTION_HTTP_REQUEST_THRESHOLD'] = 3
    app.config['DETECTION_HTTP_REQUEST_WINDOW_SECONDS'] = 60
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    now = datetime.now().replace(microsecond=0)

    for index in range(3):
        response = auth_client.post('/api/ingest', headers=headers, json={
            **_payload(
                timestamp=(now + timedelta(seconds=index)).isoformat() + 'Z',
                event_type='HTTP_REQUEST',
            ),
            'client_event_id': str(uuid4()),
            'http_method': 'GET',
            'request_path': '/page/' if index % 2 else '/page',
            'http_status_code': 200,
        })
        assert response.status_code == 201

    assert Alert.query.filter_by(rule_id='R-12').count() == 1
    from app.services.detection import DetectionEngine
    assert DetectionEngine.run()['R-12'] == 0
    assert Alert.query.filter_by(rule_id='R-12').one().to_dict()[
        'application_name'
    ] == 'Customer Portal'


def test_r12_does_not_combine_unrelated_event_types_methods_or_paths(
        app, auth_client, host):
    app.config['DETECTION_HTTP_REQUEST_THRESHOLD'] = 2
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    now = datetime.now().replace(microsecond=0)
    events = [
        ('SUCCESSFUL_LOGIN', 'GET', '/same', 200),
        ('SUCCESSFUL_LOGIN', 'GET', '/same', 200),
        ('HTTP_REQUEST', 'GET', '/first', 200),
        ('HTTP_REQUEST', 'GET', '/second', 200),
        ('HTTP_REQUEST', 'POST', '/first', 200),
        ('HTTP_ERROR', 'GET', '/first', 500),
    ]

    for index, (event_type, method, path, status) in enumerate(events):
        response = auth_client.post('/api/ingest', headers=headers, json={
            **_payload(
                timestamp=(now + timedelta(seconds=index)).isoformat() + 'Z',
                event_type=event_type,
            ),
            'client_event_id': str(uuid4()),
            'http_method': method,
            'request_path': path,
            'http_status_code': status,
        })
        assert response.status_code == 201

    assert Alert.query.filter_by(rule_id='R-12').count() == 0


def test_r12_does_not_combine_requests_from_separate_applications(
        app, auth_client, host):
    app.config['DETECTION_HTTP_REQUEST_THRESHOLD'] = 2
    first, _ = _create_integration(auth_client, host, 'Portal One')
    second, _ = _create_integration(auth_client, host, 'Portal Two')
    now = datetime.now().replace(microsecond=0)

    for index, credential in enumerate((first, second)):
        response = auth_client.post(
            '/api/ingest',
            headers={'X-Integration-Credential': credential},
            json={
                **_payload(
                    timestamp=(now + timedelta(seconds=index)).isoformat() + 'Z',
                    event_type='HTTP_REQUEST',
                ),
                'client_event_id': str(uuid4()),
                'http_method': 'GET',
                'request_path': '/same',
            },
        )
        assert response.status_code == 201

    assert Alert.query.filter_by(rule_id='R-12').count() == 0


def test_r12_does_not_combine_requests_outside_the_time_window(
        app, auth_client, host):
    app.config['DETECTION_HTTP_REQUEST_THRESHOLD'] = 2
    app.config['DETECTION_HTTP_REQUEST_WINDOW_SECONDS'] = 10
    credential, _ = _create_integration(auth_client, host)
    headers = {'X-Integration-Credential': credential}
    now = datetime.now().replace(microsecond=0)

    for index, offset in enumerate((0, 11)):
        response = auth_client.post('/api/ingest', headers=headers, json={
            **_payload(
                timestamp=(now + timedelta(seconds=offset)).isoformat() + 'Z',
                event_type='HTTP_REQUEST',
            ),
            'client_event_id': str(uuid4()),
            'http_method': 'GET',
            'request_path': '/same',
        })
        assert response.status_code == 201

    assert Alert.query.filter_by(rule_id='R-12').count() == 0


def test_r12_safely_ignores_missing_or_malformed_legacy_metadata(app, host):
    from app.services.detection import DetectionEngine

    timestamp = datetime.now().replace(microsecond=0)
    events = [
        Event(
            host_id=host.id,
            timestamp=timestamp,
            event_type='HTTP_REQUEST',
            source_ip=source,
            http_method=method,
            request_path=path,
        )
        for source, method, path in (
            (None, 'GET', '/valid'),
            ('not-an-ip', 'GET', '/valid'),
            ('8.8.8.8', None, '/valid'),
            ('8.8.8.8', 'GET', None),
            ('8.8.8.8', 'GET', 'relative'),
            ('8.8.8.8', 'GET', '/valid?token=secret'),
        )
    ]

    assert DetectionEngine.rule_12_http_request_burst(events) == []


def test_application_reported_suspicious_request_alert_has_no_attack_mapping(
        auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    response = auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json={
            **_payload(event_type='SUSPICIOUS_REQUEST'),
            'client_event_id': str(uuid4()),
            'http_method': 'GET',
            'request_path': '/unexpected',
        },
    )

    assert response.status_code == 201
    alert = Alert.query.filter_by(rule_id='R-13').one()
    payload = alert.to_dict()
    assert payload['application_name'] == 'Customer Portal'
    assert payload['technique_id'] is None


def test_r13_report_from_trusted_source_is_suppressed(auth_client, host):
    credential, _ = _create_integration(auth_client, host)
    db.session.add(IPRegistry(ip_address='203.0.113.90', status='TRUSTED'))
    db.session.commit()

    response = auth_client.post(
        '/api/ingest',
        headers={'X-Integration-Credential': credential},
        json={
            **_payload(event_type='SUSPICIOUS_REQUEST', source='203.0.113.90'),
            'client_event_id': str(uuid4()),
            'http_method': 'GET',
            'request_path': '/trusted-source',
        },
    )

    assert response.status_code == 201
    assert Event.query.count() == 1
    assert Alert.query.filter_by(rule_id='R-13').count() == 0


def test_collected_events_keep_host_without_application_attribution(
        auth_client, host):
    from app.services.log_analyzer import LogAnalyzer

    LogAnalyzer.ingest([{
        'timestamp': datetime.now().replace(microsecond=0),
        'alert_type': 'FAILED_LOGIN',
        'source_ip': '203.0.113.91',
        'user': 'local-user',
        'message': 'Collected failure',
        'raw_log': 'native log record',
    }], host.id, archive=False)

    response = auth_client.get('/api/events')
    event = response.get_json()['events'][0]
    assert event['host_name'] == host.hostname
    assert event['application_name'] is None
