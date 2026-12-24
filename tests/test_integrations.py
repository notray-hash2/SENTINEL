"""Admin-only management and one-time credential handling for integrations."""
from werkzeug.security import check_password_hash

from app.extensions import db
from app.models import AuditRecord, Integration


def create_integration(auth_client, host, name='SIEM forwarder'):
    return auth_client.post('/api/integrations', json={
        'name': name,
        'host_id': host.id,
    })


def test_create_returns_plaintext_once_and_get_omits_secrets(auth_client, host):
    created = create_integration(auth_client, host)

    assert created.status_code == 201
    result = created.get_json()
    credential = result['credential']
    integration_data = result['integration']
    assert credential.startswith(integration_data['credential_prefix'])
    assert result['warning']

    integration = Integration.query.get(integration_data['id'])
    assert integration.credential_hash != credential
    assert check_password_hash(integration.credential_hash, credential)

    listed = auth_client.get('/api/integrations')
    assert listed.status_code == 200
    serialized = listed.get_json()[0]
    assert serialized['name'] == 'SIEM forwarder'
    assert 'credential' not in serialized
    assert 'credential_hash' not in serialized
    assert credential not in listed.get_data(as_text=True)
    assert all(credential not in (record.details or '')
               for record in AuditRecord.query.all())


def test_revoke_marks_integration_inactive(auth_client, host):
    created = create_integration(auth_client, host)
    integration_id = created.get_json()['integration']['id']

    revoked = auth_client.post(f'/api/integrations/{integration_id}/revoke')

    assert revoked.status_code == 200
    assert revoked.get_json()['active'] is False
    assert auth_client.get('/api/integrations').get_json()[0]['active'] is False


def test_regenerate_replaces_credential_and_reactivates(auth_client, host):
    created = create_integration(auth_client, host)
    created_data = created.get_json()
    integration_id = created_data['integration']['id']
    old_credential = created_data['credential']

    regenerated = auth_client.post(
        f'/api/integrations/{integration_id}/regenerate'
    )

    assert regenerated.status_code == 200
    result = regenerated.get_json()
    assert result['credential'] != old_credential
    assert result['integration']['active'] is True
    integration = Integration.query.get(integration_id)
    assert not check_password_hash(integration.credential_hash, old_credential)
    assert check_password_hash(integration.credential_hash, result['credential'])
    listed = auth_client.get('/api/integrations').get_json()[0]
    assert 'credential' not in listed
    assert 'credential_hash' not in listed


def test_integration_management_is_admin_only(client, analyst, host):
    integration = Integration(
        name='Existing integration',
        host_id=host.id,
        credential_hash='not-a-usable-test-credential',
        credential_prefix='siem_test',
        active=True,
    )
    db.session.add(integration)
    db.session.commit()

    management_requests = [
        ('get', '/api/integrations', None),
        ('post', '/api/integrations', {'name': 'New', 'host_id': host.id}),
        ('post', f'/api/integrations/{integration.id}/revoke', None),
        ('post', f'/api/integrations/{integration.id}/regenerate', None),
    ]
    for method, path, payload in management_requests:
        response = getattr(client, method)(path, json=payload)
        assert response.status_code == 401

    client.post('/login', data={
        'username': 'testanalyst',
        'password': 'analyst-password-123',
    })
    for method, path, payload in management_requests:
        response = getattr(client, method)(path, json=payload)
        assert response.status_code == 403


def test_admin_configuration_includes_integration_management(auth_client):
    response = auth_client.get('/config')

    assert response.status_code == 200
    assert b'Integration Management' in response.data
    assert b'Create Integration' in response.data
    assert b'integrationsTableBody' in response.data
