"""Explicit adoption support for known pre-Alembic SQLite databases."""
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.autogenerate import compare_metadata
from sqlalchemy import UniqueConstraint, and_, func, inspect, text
from sqlalchemy.exc import SQLAlchemyError

from .extensions import db


_LEGACY_COLUMNS = {
    'users': {
        'role': "VARCHAR(20) NOT NULL DEFAULT 'ADMIN'",
    },
    'hosts': {
        'collection_method': 'VARCHAR(20)',
        'remote_user': 'VARCHAR(100)',
        'last_attempt': 'DATETIME',
        'last_success': 'DATETIME',
        'last_error': 'VARCHAR(500)',
        'last_latency_ms': 'INTEGER',
        'usb_audit_status': 'VARCHAR(20)',
        'polling_enabled': 'BOOLEAN NOT NULL DEFAULT 0',
        'poll_interval_seconds': 'INTEGER',
        'last_poll': 'DATETIME',
        'fim_enabled': 'BOOLEAN NOT NULL DEFAULT 0',
        'last_integrity_scan': 'DATETIME',
        'last_integrity_error': 'VARCHAR(500)',
    },
    'events': {
        'device_name': 'VARCHAR(200)',
        'file_path': 'VARCHAR(500)',
        'integrity_hash': 'VARCHAR(64)',
        'integration_id': 'INTEGER',
        'client_event_id': 'VARCHAR(36)',
        'http_method': 'VARCHAR(16)',
        'request_path': 'VARCHAR(500)',
        'http_status_code': 'INTEGER',
    },
}


def adopt_legacy_sqlite_schema():
    """Create missing model tables and upgrade supported legacy SQLite tables."""
    if db.engine.dialect.name != 'sqlite':
        raise RuntimeError('Legacy database adoption supports SQLite only.')

    inspector = inspect(db.engine)
    existing_tables = set(inspector.get_table_names())
    required_tables = {'hosts', 'users', 'events'}
    if not required_tables.issubset(existing_tables):
        raise RuntimeError(
            'Unrecognized SQLite schema. Expected the legacy hosts, users, '
            'and events tables; inspect a backup before attempting adoption.'
        )
    if 'alembic_version' in existing_tables:
        raise RuntimeError(
            'This database already has Alembic version state; use normal '
            'Flask-Migrate upgrade commands instead of legacy adoption.'
        )
    _validate_legacy_schema(inspector, existing_tables)

    db.create_all()
    inspector = inspect(db.engine)

    for table, additions in _LEGACY_COLUMNS.items():
        existing = {column['name'] for column in inspector.get_columns(table)}
        for name, definition in additions.items():
            if name in existing:
                continue
            try:
                db.session.execute(
                    text(f'ALTER TABLE {table} ADD COLUMN {name} {definition}')
                )
                db.session.commit()
            except SQLAlchemyError as exc:
                db.session.rollback()
                raise RuntimeError(
                    f'Unable to add {table}.{name} to the legacy SQLite '
                    'database. Restore the backup and inspect the schema.'
                ) from exc

    _check_event_id_duplicates()
    _normalize_legacy_tables(existing_tables)
    _ensure_model_indexes()
    _validate_model_unique_constraints()
    validate_legacy_schema_matches_models()


def validate_legacy_schema_matches_models():
    with db.engine.connect() as connection:
        differences = compare_metadata(
            MigrationContext.configure(
                connection,
                opts={
                    'compare_type': True,
                    'compare_server_default': True,
                },
            ),
            db.metadata,
        )
        inspector = inspect(connection)
        actual_tables = set(inspector.get_table_names()) - {'alembic_version'}
        expected_tables = set(db.metadata.tables)
        if actual_tables != expected_tables:
            missing = sorted(expected_tables - actual_tables)
            unexpected = sorted(actual_tables - expected_tables)
            differences.append(
                f'tables: missing={missing}, unexpected={unexpected}'
            )

        for table in db.metadata.sorted_tables:
            if not inspector.has_table(table.name):
                continue

            expected_primary_key = tuple(
                column.name for column in table.primary_key.columns
            )
            actual_primary_key = tuple(
                inspector.get_pk_constraint(table.name).get(
                    'constrained_columns'
                ) or ()
            )
            if actual_primary_key != expected_primary_key:
                differences.append(
                    f'{table.name} primary key: expected '
                    f'{expected_primary_key}, found {actual_primary_key}'
                )

            expected_foreign_keys = {
                (
                    tuple(element.parent.name for element in constraint.elements),
                    constraint.elements[0].column.table.name,
                    tuple(element.column.name for element in constraint.elements),
                    (constraint.ondelete or '').upper(),
                    (constraint.onupdate or '').upper(),
                )
                for constraint in table.foreign_key_constraints
            }
            actual_foreign_keys = {
                (
                    tuple(foreign_key.get('constrained_columns') or ()),
                    foreign_key.get('referred_table'),
                    tuple(foreign_key.get('referred_columns') or ()),
                    (foreign_key.get('options') or {}).get(
                        'ondelete'
                    ) or '',
                    (foreign_key.get('options') or {}).get(
                        'onupdate'
                    ) or '',
                )
                for foreign_key in inspector.get_foreign_keys(table.name)
            }
            actual_foreign_keys = {
                (
                    columns,
                    referred_table,
                    referred_columns,
                    ondelete.upper(),
                    onupdate.upper(),
                )
                for (
                    columns,
                    referred_table,
                    referred_columns,
                    ondelete,
                    onupdate,
                ) in actual_foreign_keys
            }
            if actual_foreign_keys != expected_foreign_keys:
                differences.append(
                    f'{table.name} foreign keys: expected '
                    f'{sorted(expected_foreign_keys)}, found '
                    f'{sorted(actual_foreign_keys)}'
                )

            expected_unique_keys = {
                tuple(column.name for column in constraint.columns)
                for constraint in table.constraints
                if isinstance(constraint, UniqueConstraint)
            }
            expected_unique_keys.update(
                tuple(column.name for column in index.columns)
                for index in table.indexes if index.unique
            )
            actual_unique_keys = {
                tuple(constraint.get('column_names') or ())
                for constraint in inspector.get_unique_constraints(table.name)
            }
            actual_unique_keys.update(
                tuple(index.get('column_names') or ())
                for index in inspector.get_indexes(table.name)
                if index.get('unique', False)
            )
            if actual_unique_keys != expected_unique_keys:
                differences.append(
                    f'{table.name} unique keys: expected '
                    f'{sorted(expected_unique_keys)}, found '
                    f'{sorted(actual_unique_keys)}'
                )

            expected_indexes = {
                (
                    index.name,
                    tuple(column.name for column in index.columns),
                    bool(index.unique),
                )
                for index in table.indexes
            }
            actual_indexes = {
                (
                    index.get('name'),
                    tuple(index.get('column_names') or ()),
                    bool(index.get('unique', False)),
                )
                for index in inspector.get_indexes(table.name)
            }
            if actual_indexes != expected_indexes:
                differences.append(
                    f'{table.name} indexes: expected '
                    f'{sorted(expected_indexes)}, found '
                    f'{sorted(actual_indexes)}'
                )

    if differences:
        details = '\n'.join(f'  - {difference!r}' for difference in differences)
        raise RuntimeError(
            'Legacy SQLite adoption blocked: the database schema does not '
            'match the current migration head. No Alembic stamp was written. '
            'Review the differences below, preserve the backup, and restore '
            'it if the source database was partially changed:\n'
            f'{details}'
        )


def _validate_legacy_schema(inspector, existing_tables):
    known_tables = set(db.metadata.tables)
    unexpected_tables = existing_tables - known_tables
    if unexpected_tables:
        raise RuntimeError(
            'Unrecognized SQLite schema contains table(s): '
            f'{", ".join(sorted(unexpected_tables))}. Inspect a backup before '
            'attempting adoption.'
        )

    for table_name in existing_tables:
        table = db.metadata.tables[table_name]
        existing_columns = {
            column['name'] for column in inspector.get_columns(table_name)
        }
        model_columns = set(table.columns.keys())
        missing_columns = model_columns - existing_columns
        supported_additions = set(_LEGACY_COLUMNS.get(table_name, ()))
        unsupported_missing = missing_columns - supported_additions
        extra_columns = existing_columns - model_columns
        if unsupported_missing or extra_columns:
            details = []
            if unsupported_missing:
                details.append(
                    f"missing {', '.join(sorted(unsupported_missing))}"
                )
            if extra_columns:
                details.append(f"unexpected {', '.join(sorted(extra_columns))}")
            raise RuntimeError(
                f"Unrecognized SQLite schema for {table_name}: "
                f"{'; '.join(details)}. "
                'Inspect a backup before attempting adoption.'
            )

        expected_foreign_keys = {
            (
                tuple(foreign_key.parent.name for foreign_key in constraint.elements),
                constraint.elements[0].column.table.name,
                tuple(foreign_key.column.name for foreign_key in constraint.elements),
                (constraint.ondelete or '').upper(),
            )
            for constraint in table.foreign_key_constraints
        }
        actual_foreign_keys = {
            (
                tuple(foreign_key.get('constrained_columns') or ()),
                foreign_key.get('referred_table'),
                tuple(foreign_key.get('referred_columns') or ()),
                (foreign_key.get('options') or {}).get('ondelete', '').upper(),
            )
            for foreign_key in inspector.get_foreign_keys(table_name)
        }
        has_integration_foreign_key = any(
            foreign_key[0] == ('integration_id',)
            for foreign_key in actual_foreign_keys
        )
        if table_name == 'events' and not has_integration_foreign_key:
            actual_foreign_keys.add((
                ('integration_id',), 'integrations', ('id',), ''
            ))
        missing_foreign_keys = expected_foreign_keys - actual_foreign_keys
        if missing_foreign_keys:
            raise RuntimeError(
                f'Unrecognized SQLite schema for {table_name}: missing '
                f'foreign key(s) {sorted(missing_foreign_keys)}. Inspect a '
                'backup before attempting adoption.'
            )


def _check_event_id_duplicates():
    inspector = inspect(db.engine)
    event_key = ('integration_id', 'client_event_id')
    indexes = inspector.get_indexes('events')
    has_unique_key = any(
        tuple(index.get('column_names') or ()) == event_key
        and index.get('unique', False)
        for index in indexes
    ) or any(
        tuple(constraint.get('column_names') or ()) == event_key
        for constraint in inspector.get_unique_constraints('events')
    )
    if not has_unique_key:
        columns = [
            db.metadata.tables['events'].c.integration_id,
            db.metadata.tables['events'].c.client_event_id,
        ]
        duplicate = (
            db.session.query(*columns, func.count())
            .filter(and_(*(column.isnot(None) for column in columns)))
            .group_by(*columns)
            .having(func.count() > 1)
            .limit(1)
            .first()
        )
        if duplicate is not None:
            db.session.rollback()
            raise RuntimeError(
                'Legacy schema adoption blocked: events contains duplicate '
                '(integration_id, client_event_id) values. No event rows were '
                'deleted or rewritten.'
            )

    orphan = db.session.execute(text(
        'SELECT events.id FROM events '
        'LEFT JOIN integrations ON integrations.id = events.integration_id '
        'WHERE events.integration_id IS NOT NULL AND integrations.id IS NULL '
        'LIMIT 1'
    )).first()
    if orphan is not None:
        db.session.rollback()
        raise RuntimeError(
            'Legacy schema adoption blocked: events contains an '
            'integration_id without a matching integrations row. No event '
            'rows were deleted or rewritten.'
        )


def _normalize_legacy_tables(existing_tables):
    inspector = inspect(db.engine)
    with db.engine.begin() as connection:
        operations = Operations(MigrationContext.configure(connection))
        for table_name in sorted(existing_tables):
            table = db.metadata.tables[table_name]
            columns = {column['name']: column for column in
                       inspector.get_columns(table_name)}
            primary_key = inspector.get_pk_constraint(table_name)
            needs_primary_key_normalization = (
                'id' in columns
                and 'id' in (primary_key.get('constrained_columns') or ())
                and columns['id'].get('nullable', True)
            )

            unique_constraints = inspector.get_unique_constraints(table_name)
            if table_name == 'hosts':
                has_ip_constraint = any(
                    tuple(item.get('column_names') or ()) == ('ip_address',)
                    for item in unique_constraints
                )
                needs_primary_key_normalization = (
                    needs_primary_key_normalization or not has_ip_constraint
                )

            foreign_keys = inspector.get_foreign_keys(table_name)
            has_integration_foreign_key = any(
                tuple(item.get('constrained_columns') or ()) == ('integration_id',)
                and item.get('referred_table') == 'integrations'
                and tuple(item.get('referred_columns') or ()) == ('id',)
                for item in foreign_keys
            )
            event_constraints = {
                tuple(item.get('column_names') or ())
                for item in unique_constraints
            }
            has_event_unique_constraint = (
                ('integration_id', 'client_event_id') in event_constraints
            )
            needs_event_normalization = table_name == 'events' and (
                needs_primary_key_normalization
                or not has_integration_foreign_key
                or not has_event_unique_constraint
            )
            if not needs_primary_key_normalization and not needs_event_normalization:
                continue

            with operations.batch_alter_table(
                    table_name, recreate='always') as batch:
                if needs_primary_key_normalization:
                    batch.alter_column(
                        'id',
                        existing_type=table.c.id.type,
                        nullable=False,
                    )
                if table_name == 'hosts' and not has_ip_constraint:
                    batch.create_unique_constraint(
                        'uq_hosts_ip_address', ['ip_address']
                    )
                if table_name == 'events':
                    for index in inspector.get_indexes('events'):
                        if (tuple(index.get('column_names') or ()) == (
                                'integration_id', 'client_event_id')
                                and index.get('unique', False)):
                            batch.drop_index(index['name'])
                    if not has_event_unique_constraint:
                        batch.create_unique_constraint(
                            'uq_event_integration_client_event',
                            ['integration_id', 'client_event_id'],
                        )
                    if not has_integration_foreign_key:
                        batch.create_foreign_key(
                            'fk_events_integration_id_integrations',
                            'integrations',
                            ['integration_id'],
                            ['id'],
                        )
            inspector = inspect(db.engine)


def _validate_model_unique_constraints():
    dialect = db.engine.dialect.identifier_preparer
    for table in db.metadata.sorted_tables:
        unique_keys = _sqlite_unique_keys(table.name, dialect)
        for constraint in table.constraints:
            if not isinstance(constraint, UniqueConstraint):
                continue

            column_names = tuple(column.name for column in constraint.columns)
            if column_names in unique_keys:
                continue
            raise RuntimeError(
                f'Legacy schema does not contain unique constraint '
                f'{constraint.name} on {table.name} for {column_names}. '
                'Inspect a backup before attempting adoption.'
            )


def _sqlite_unique_keys(table_name, dialect):
    unique_keys = set()
    quoted_table = dialect.quote(table_name)
    with db.engine.connect() as connection:
        indexes = connection.exec_driver_sql(
            f'PRAGMA index_list({quoted_table})'
        )
        for index in indexes:
            if not index[2]:
                continue
            quoted_index = dialect.quote(index[1])
            columns = connection.exec_driver_sql(
                f'PRAGMA index_info({quoted_index})'
            )
            unique_keys.add(tuple(column[2] for column in columns))
    return unique_keys


def _ensure_model_indexes():
    for table in db.metadata.sorted_tables:
        inspector = inspect(db.engine)
        if not inspector.has_table(table.name):
            continue

        present_columns = {
            column['name'] for column in inspector.get_columns(table.name)
        }
        indexes = inspector.get_indexes(table.name)
        for index in sorted(table.indexes, key=lambda item: item.name or ''):
            column_names = tuple(column.name for column in index.columns)
            missing = set(column_names) - present_columns
            if missing:
                raise RuntimeError(
                    f'Cannot adopt legacy schema: {table.name} is missing '
                    f'indexed column(s) {", ".join(sorted(missing))}.'
                )

            same_name = next(
                (item for item in indexes if item.get('name') == index.name),
                None,
            )
            if same_name is not None:
                if (tuple(same_name.get('column_names') or ()) != column_names
                        or (index.unique and not same_name.get('unique', False))):
                    raise RuntimeError(
                        f'Existing index {index.name} on {table.name} does '
                        'not match the SENTINEL model.'
                    )
                continue

            equivalent = any(
                tuple(item.get('column_names') or ()) == column_names
                and (not index.unique or item.get('unique', False))
                for item in indexes
            )
            if equivalent:
                continue

            if index.unique:
                columns = [table.c[name] for name in column_names]
                duplicate = (
                    db.session.query(*columns, func.count())
                    .filter(and_(*(column.isnot(None) for column in columns)))
                    .group_by(*columns)
                    .having(func.count() > 1)
                    .limit(1)
                    .first()
                )
                if duplicate is not None:
                    db.session.rollback()
                    raise RuntimeError(
                        f'Legacy schema adoption blocked: duplicate values '
                        f'prevent unique index {index.name} on {table.name}. '
                        'No rows were deleted or rewritten.'
                    )

            index.create(bind=db.engine, checkfirst=True)
            db.session.commit()
