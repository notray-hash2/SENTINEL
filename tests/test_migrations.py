from sqlalchemy import inspect

from flask_migrate import check as migrate_check
from flask_migrate import upgrade as migrate_upgrade

from app import create_app
from app.extensions import db
from config import TestConfig


MODEL_TABLES = {
    'users',
    'hosts',
    'integrations',
    'audit_records',
    'log_sources',
    'log_archives',
    'ip_registry',
    'events',
    'alerts',
    'watched_paths',
    'file_baselines',
}


def test_fresh_sqlite_migration_creates_current_schema_without_startup_ddl(
        tmp_path):
    database = tmp_path / 'fresh.db'

    class FreshDatabaseConfig(TestConfig):
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{database}"

    application = create_app(FreshDatabaseConfig)

    with application.app_context():
        inspector = inspect(db.engine)
        assert inspector.get_table_names() == []

        migrate_upgrade(revision='head')
        inspector = inspect(db.engine)
        assert set(inspector.get_table_names()) == MODEL_TABLES | {
            'alembic_version'
        }
        assert inspector.has_table('alembic_version')

        event_foreign_keys = {
            tuple(foreign_key['constrained_columns'])
            for foreign_key in inspector.get_foreign_keys('events')
        }
        assert ('integration_id',) in event_foreign_keys
        assert ('host_id',) in event_foreign_keys

        event_unique_constraints = {
            tuple(constraint['column_names'])
            for constraint in inspector.get_unique_constraints('events')
        }
        assert ('integration_id', 'client_event_id') in event_unique_constraints

        migrate_check()
        migrate_upgrade(revision='head')
        assert MODEL_TABLES <= set(inspect(db.engine).get_table_names())

        db.session.remove()
        db.engine.dispose()
