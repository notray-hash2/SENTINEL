import sqlite3
import sys
from datetime import datetime
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import inspect, text

from app import create_app
from app.extensions import db
from app.legacy_sqlite import (
    adopt_legacy_sqlite_schema,
    validate_legacy_schema_matches_models,
)
from app.models import Event, User
from config import TestConfig
from scripts import adopt_legacy_sqlite as adoption_script


def _legacy_schema(
        path, *, include_integration_ids=False, duplicate_ids=False,
        duplicate_usernames=False, user_role_default=None):
    connection = sqlite3.connect(path)
    role_column = (
        f"role VARCHAR(20) NOT NULL DEFAULT '{user_role_default}',"
        if user_role_default is not None else ''
    )
    connection.executescript(f"""
        CREATE TABLE hosts (
            id INTEGER PRIMARY KEY,
            hostname VARCHAR(100) NOT NULL,
            ip_address VARCHAR(45) NOT NULL UNIQUE,
            os_type VARCHAR(20),
            description VARCHAR(255),
            created_at DATETIME
        );
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username VARCHAR(64) NOT NULL,
            password_hash VARCHAR(256),
            {role_column}
            created_at DATETIME
        );
        CREATE TABLE events (
            id INTEGER PRIMARY KEY,
            host_id INTEGER NOT NULL,
            timestamp DATETIME,
            event_type VARCHAR(50),
            source_ip VARCHAR(45),
            username VARCHAR(100),
            message TEXT,
            raw_log TEXT,
            origin VARCHAR(30),
            ingested_at DATETIME,
            FOREIGN KEY(host_id) REFERENCES hosts(id)
        );
        INSERT INTO hosts (id, hostname, ip_address, os_type)
            VALUES (1, 'Legacy Host', '192.0.2.100', 'LINUX');
        INSERT INTO users (id, username, password_hash)
            VALUES (1, 'legacy-user', 'legacy-hash');
    """)

    if include_integration_ids:
        connection.execute('ALTER TABLE events ADD COLUMN integration_id INTEGER')
        connection.execute('ALTER TABLE events ADD COLUMN client_event_id VARCHAR(36)')
    connection.execute("""
        INSERT INTO events (
            id, host_id, timestamp, event_type, source_ip, username,
            message, raw_log, origin, ingested_at
        ) VALUES (
            1, 1, ?, 'FAILED_LOGIN', '203.0.113.100', 'legacy-user',
            'Preserve this event', 'legacy raw evidence', 'COLLECTED', ?
        )
    """, (datetime(2026, 1, 1), datetime(2026, 1, 1)))
    if duplicate_usernames:
        connection.execute("""
            INSERT INTO users (id, username, password_hash)
            VALUES (2, 'legacy-user', 'another-hash')
        """)

    if duplicate_ids:
        connection.execute("""
            INSERT INTO events (
                id, host_id, timestamp, event_type, source_ip, username,
                message, raw_log, origin, ingested_at, integration_id,
                client_event_id
            ) VALUES (
                2, 1, ?, 'FAILED_LOGIN', '203.0.113.101', 'legacy-user',
                'Distinct event to preserve', 'second raw evidence',
                'EXTERNAL', ?, 7, 'same-client-id'
            )
        """, (datetime(2026, 1, 2), datetime(2026, 1, 2)))
        connection.execute("""
            UPDATE events
            SET integration_id = 7, client_event_id = 'same-client-id'
            WHERE id = 1
        """)

    connection.commit()
    connection.close()


def _upgrade_app(path):
    class LegacyDatabaseConfig(TestConfig):
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{Path(path)}"

    return create_app(LegacyDatabaseConfig)


def _replace_user_role_default(default):
    with db.engine.begin() as connection:
        operations = Operations(MigrationContext.configure(connection))
        with operations.batch_alter_table(
                'users', recreate='always') as batch:
            batch.alter_column(
                'role',
                existing_type=User.__table__.c.role.type,
                server_default=default,
            )


def test_legacy_schema_upgrade_preserves_events_and_restores_indexes(tmp_path):
    path = tmp_path / 'legacy.db'
    _legacy_schema(path)
    application = _upgrade_app(path)

    with application.app_context():
        adopt_legacy_sqlite_schema()
        validate_legacy_schema_matches_models()

        event = Event.query.one()
        assert event.id == 1
        assert event.host_id == 1
        assert event.timestamp == datetime(2026, 1, 1)
        assert event.message == 'Preserve this event'
        assert event.raw_log == 'legacy raw evidence'
        assert event.integration_id is None
        assert event.client_event_id is None
        assert event.host.hostname == 'Legacy Host'
        assert User.query.filter_by(username='legacy-user').one().role == 'ADMIN'

        inspector = inspect(db.engine)
        existing_indexes = inspector.get_indexes('events')
        existing_index_names = {index['name'] for index in existing_indexes}
        declared_index_names = {
            index.name for index in Event.__table__.indexes
        }
        assert declared_index_names <= existing_index_names
        assert 'ix_users_username' in {
            index['name'] for index in inspector.get_indexes('users')
        }
        assert any(
            tuple(index.get('column_names') or ()) == (
                'integration_id', 'client_event_id'
            ) and index.get('unique', False)
            for index in existing_indexes
        ) or any(
            tuple(constraint.get('column_names') or ()) == (
                'integration_id', 'client_event_id'
            )
            for constraint in inspector.get_unique_constraints('events')
        )
        assert any(
            tuple(foreign_key.get('constrained_columns') or ()) == (
                'integration_id',
            )
            and foreign_key.get('referred_table') == 'integrations'
            for foreign_key in inspector.get_foreign_keys('events')
        )
        db.session.remove()
        db.engine.dispose()


def test_schema_validation_accepts_matching_server_defaults(app):
    with app.app_context():
        validate_legacy_schema_matches_models()
        db.session.remove()
        db.engine.dispose()


@pytest.mark.parametrize(
    'server_default',
    [None, text("'GUEST'")],
    ids=['missing-default', 'incorrect-default'],
)
def test_schema_validation_rejects_missing_or_incorrect_server_defaults(
        app, server_default):
    with app.app_context():
        _replace_user_role_default(server_default)

        with pytest.raises(
                RuntimeError,
                match=r'modify_default.*users.*role'):
            validate_legacy_schema_matches_models()

        db.session.remove()
        db.engine.dispose()


def test_adoption_validation_failure_does_not_stamp_and_preserves_backup(
        tmp_path, monkeypatch, capsys):
    path = tmp_path / 'legacy-wrong-default.db'
    backup = tmp_path / 'legacy-wrong-default.backup.db'
    _legacy_schema(path, user_role_default='GUEST')
    stamp_calls = []
    monkeypatch.setattr(adoption_script, 'stamp', lambda **kwargs: stamp_calls.append(kwargs))
    monkeypatch.setattr(
        sys, 'argv',
        ['adopt_legacy_sqlite.py', '--database', str(path), '--backup', str(backup)],
    )

    with pytest.raises(RuntimeError, match='database schema does not match'):
        adoption_script.main()

    assert stamp_calls == []
    assert backup.is_file()
    backup_connection = sqlite3.connect(backup)
    try:
        role_default = backup_connection.execute(
            "SELECT dflt_value FROM pragma_table_info('users') "
            "WHERE name = 'role'"
        ).fetchone()
        assert role_default == ("'GUEST'",)
        assert backup_connection.execute(
            'SELECT id FROM events ORDER BY id'
        ).fetchall() == [(1,)]
    finally:
        backup_connection.close()
    assert str(backup) in capsys.readouterr().err


def test_duplicate_client_ids_block_upgrade_without_deleting_events(tmp_path):
    path = tmp_path / 'legacy-duplicates.db'
    _legacy_schema(path, include_integration_ids=True, duplicate_ids=True)
    application = _upgrade_app(path)

    with application.app_context():
        with pytest.raises(RuntimeError, match='No event rows were deleted'):
            adopt_legacy_sqlite_schema()

        preserved = Event.query.order_by(Event.id).all()
        assert [event.id for event in preserved] == [1, 2]
        assert [event.message for event in preserved] == [
            'Preserve this event',
            'Distinct event to preserve',
        ]
        db.session.remove()
        db.engine.dispose()


def test_duplicate_values_block_other_unique_index_without_data_loss(tmp_path):
    path = tmp_path / 'legacy-user-duplicates.db'
    _legacy_schema(path, duplicate_usernames=True)
    application = _upgrade_app(path)

    with application.app_context():
        with pytest.raises(RuntimeError, match='unique index ix_users_username'):
            adopt_legacy_sqlite_schema()

        assert User.query.count() == 2
        assert Event.query.count() == 1
        db.session.remove()
        db.engine.dispose()
