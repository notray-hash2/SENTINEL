"""Back up and explicitly adopt a supported pre-Alembic SQLite database."""
import argparse
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from flask_migrate import stamp  # noqa: E402
from sqlalchemy.exc import SQLAlchemyError  # noqa: E402

from app import create_app  # noqa: E402
from app.extensions import db  # noqa: E402
from app.legacy_sqlite import adopt_legacy_sqlite_schema  # noqa: E402
from config import TestConfig  # noqa: E402


def _backup_database(source, destination):
    if not source.is_file():
        raise FileNotFoundError(f'SQLite database does not exist: {source}')
    if source.resolve() == destination.resolve():
        raise ValueError('Backup path must differ from the database path.')
    if destination.exists():
        raise FileExistsError(f'Refusing to overwrite backup: {destination}')
    if not destination.parent.is_dir():
        raise FileNotFoundError(
            f'Backup directory does not exist: {destination.parent}'
        )

    source_connection = sqlite3.connect(str(source))
    try:
        backup_connection = sqlite3.connect(str(destination))
        try:
            source_connection.backup(backup_connection)
        finally:
            backup_connection.close()
    finally:
        source_connection.close()


def main():
    parser = argparse.ArgumentParser(
        description=(
            'Back up and explicitly upgrade a supported legacy SQLite '
            'database, then stamp the current Alembic revision.'
        )
    )
    parser.add_argument('--database', required=True, type=Path)
    parser.add_argument('--backup', required=True, type=Path)
    args = parser.parse_args()

    database = args.database.resolve()
    backup = args.backup.resolve()
    _backup_database(database, backup)

    try:
        class LegacyConfig(TestConfig):
            SQLALCHEMY_DATABASE_URI = f"sqlite:///{database}"

        application = create_app(LegacyConfig)
        with application.app_context():
            if db.engine.dialect.name != 'sqlite':
                raise RuntimeError(
                    'Legacy database adoption supports SQLite only.'
                )
            # This call validates the complete resulting schema before it
            # returns; stamping is unreachable if validation fails.
            adopt_legacy_sqlite_schema()
            stamp(revision='head')
    except (RuntimeError, SQLAlchemyError, sqlite3.Error, OSError, ValueError) as exc:
        print(f'Legacy SQLite adoption failed: {exc}', file=sys.stderr)
        print(
            f'Backup preserved at: {backup}\n'
            'The source database may have partial schema changes. Do not '
            'retry or stamp it blindly. Inspect the database and backup; '
            'restore the backup to a separate file if recovery is needed.',
            file=sys.stderr,
        )
        raise

    print(f'Legacy SQLite database adopted. Backup created at: {backup}')


if __name__ == '__main__':
    main()
