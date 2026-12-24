import ssl

import pytest
from sqlalchemy.engine import URL, make_url

from app import create_app, models as _models
from app.extensions import db
from config import (
    Config,
    TestConfig,
    _database_settings_from_environment,
    _render_alembic_url,
)


def test_database_defaults_to_sqlite_without_mysql_settings():
    uri, engine_options = _database_settings_from_environment({})

    assert uri.startswith('sqlite:///')
    assert engine_options == {}


def test_production_rejects_sqlite_fallback_without_mysql_configuration(tmp_path):
    class ProductionSQLiteConfig(TestConfig):
        APP_ENV = 'production'
        ENVIRONMENT = 'production'
        TESTING = False
        SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
        SECRET_KEY = 'production-test-key-' + ('x' * 40)
        STORAGE_FOLDER = tmp_path / 'storage'
        SAMPLES_FOLDER = tmp_path / 'samples'
        SCHEDULER_ENABLED = False

    with pytest.raises(RuntimeError, match='Production requires MySQL'):
        create_app(ProductionSQLiteConfig)


def test_production_rejects_incomplete_mysql_url_without_exposing_password(
        tmp_path):
    password = 'never-log-this-test-password'

    class ProductionIncompleteMySQLConfig(TestConfig):
        APP_ENV = 'production'
        ENVIRONMENT = 'production'
        TESTING = False
        SQLALCHEMY_DATABASE_URI = (
            f'mysql+pymysql://user:{password}@db.example.test'
        )
        SECRET_KEY = 'production-test-key-' + ('x' * 40)
        STORAGE_FOLDER = tmp_path / 'storage'
        SAMPLES_FOLDER = tmp_path / 'samples'
        SCHEDULER_ENABLED = False

    with pytest.raises(RuntimeError, match='configuration is incomplete') as error:
        create_app(ProductionIncompleteMySQLConfig)

    assert password not in str(error.value)


@pytest.mark.parametrize(
    'mysql_environment',
    [
        {
            'MYSQL_URL': (
                'mysql://user:p%40ss%3Aword@db.example.test:3306/sentinel'
            ),
        },
        {
            'MYSQLHOST': 'db.example.test',
            'MYSQLPORT': '3307',
            'MYSQLUSER': 'user',
            'MYSQLPASSWORD': 'test-password',
            'MYSQLDATABASE': 'sentinel',
        },
    ],
)
def test_production_accepts_complete_mysql_configuration(
        mysql_environment, tmp_path):
    uri, engine_options = _database_settings_from_environment(mysql_environment)

    class ProductionMySQLConfig(TestConfig):
        APP_ENV = 'production'
        ENVIRONMENT = 'production'
        TESTING = False
        SQLALCHEMY_DATABASE_URI = uri
        SQLALCHEMY_ENGINE_OPTIONS = engine_options
        SECRET_KEY = 'production-test-key-' + ('x' * 40)
        STORAGE_FOLDER = tmp_path / 'storage'
        SAMPLES_FOLDER = tmp_path / 'samples'
        SCHEDULER_ENABLED = False

    application = create_app(ProductionMySQLConfig)

    with application.app_context():
        assert db.engine.url.get_backend_name() == 'mysql'
        assert application.config['SQLALCHEMY_ENGINE_OPTIONS'] == engine_options
        db.engine.dispose()


def test_mysql_url_is_preferred_and_normalized_to_pymysql():
    uri, engine_options = _database_settings_from_environment({
        'MYSQL_URL': (
            'mysql://sentinel_user:p%40ss%3Aword@db.example.test:3306/sentinel'
        ),
        'MYSQLHOST': 'ignored.example.test',
        'MYSQLUSER': 'ignored',
        'MYSQLPASSWORD': 'ignored',
        'MYSQLDATABASE': 'ignored',
    })

    parsed = make_url(uri)
    assert parsed.drivername == 'mysql+pymysql'
    assert parsed.username == 'sentinel_user'
    assert parsed.password == 'p@ss:word'
    assert parsed.host == 'db.example.test'
    assert parsed.database == 'sentinel'
    assert engine_options == {
        'pool_pre_ping': True,
        'pool_recycle': 300,
        'pool_size': 5,
        'max_overflow': 2,
        'pool_timeout': 30,
        'connect_args': {'ssl_disabled': True},
    }


def test_individual_mysql_settings_escape_special_credentials():
    password = 'p@ss:/?#%word'
    uri, engine_options = _database_settings_from_environment({
        'MYSQLHOST': 'db.example.test',
        'MYSQLPORT': '3307',
        'MYSQLUSER': 'sentinel_user',
        'MYSQLPASSWORD': password,
        'MYSQLDATABASE': 'sentinel',
    })

    parsed = make_url(uri)
    assert parsed.drivername == 'mysql+pymysql'
    assert parsed.password == password
    assert parsed.port == 3307
    assert engine_options['pool_pre_ping'] is True


def test_incomplete_mysql_settings_report_missing_names_not_credentials():
    secret = 'never-print-this-password'
    with pytest.raises(RuntimeError) as error:
        _database_settings_from_environment({
            'MYSQLHOST': 'db.example.test',
            'MYSQLPASSWORD': secret,
        })

    assert 'MYSQLUSER' in str(error.value)
    assert 'MYSQLDATABASE' in str(error.value)
    assert secret not in str(error.value)


def test_mysql_tls_options_are_explicit_and_configurable():
    _, engine_options = _database_settings_from_environment({
        'MYSQL_URL': 'mysql://user:password@db.example.test/sentinel',
        'MYSQL_SSL_MODE': 'verify_identity',
    })

    tls_context = engine_options['connect_args']['ssl']
    assert isinstance(tls_context, ssl.SSLContext)
    assert tls_context.verify_mode == ssl.CERT_REQUIRED
    assert tls_context.check_hostname is True


@pytest.mark.parametrize(
    ('mode', 'verify_mode', 'check_hostname'),
    [
        ('required', ssl.CERT_NONE, False),
        ('verify_ca', ssl.CERT_REQUIRED, False),
        ('verify_identity', ssl.CERT_REQUIRED, True),
    ],
)
def test_mysql_tls_verification_modes_require_tls(
        mode, verify_mode, check_hostname):
    _, engine_options = _database_settings_from_environment({
        'MYSQL_URL': 'mysql://user:password@db.example.test/sentinel',
        'MYSQL_SSL_MODE': mode,
    })

    tls_context = engine_options['connect_args']['ssl']
    assert isinstance(tls_context, ssl.SSLContext)
    assert tls_context.verify_mode == verify_mode
    assert tls_context.check_hostname is check_hostname
    assert 'ssl_disabled' not in engine_options['connect_args']


def test_mysql_tls_disabled_is_explicit():
    _, engine_options = _database_settings_from_environment({
        'MYSQL_URL': 'mysql://user:password@db.example.test/sentinel',
        'MYSQL_SSL_MODE': 'disabled',
    })

    assert engine_options['connect_args'] == {'ssl_disabled': True}


def test_alembic_url_masks_password_and_escapes_percent():
    url = URL.create(
        'mysql+pymysql',
        username='sentinel',
        password='private%password',
        host='db.example.test',
        database='sentinel',
        query={'option': 'value%with-percent'},
    )

    rendered = _render_alembic_url(url)

    assert 'private' not in rendered
    assert 'password' not in rendered
    assert '***' in rendered
    assert 'value%%25with-percent' in rendered


def test_imported_models_register_all_eleven_tables():
    assert _models.User.__tablename__ == 'users'
    assert {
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
    } <= set(db.metadata.tables)


def test_test_config_keeps_isolated_sqlite_and_no_mysql_pool_options():
    assert TestConfig.SQLALCHEMY_DATABASE_URI == 'sqlite:///:memory:'
    assert TestConfig.SQLALCHEMY_ENGINE_OPTIONS == {}


def test_sqlite_app_config_drops_inherited_mysql_engine_options(tmp_path):
    _, mysql_engine_options = _database_settings_from_environment({
        'MYSQL_URL': 'mysql://user:password@db.example.test/sentinel',
    })

    class SQLiteConfig(Config):
        APP_ENV = 'development'
        ENVIRONMENT = 'development'
        SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
        SQLALCHEMY_ENGINE_OPTIONS = mysql_engine_options
        SCHEDULER_ENABLED = False
        STORAGE_FOLDER = tmp_path / 'storage'
        SAMPLES_FOLDER = tmp_path / 'samples'

    application = create_app(SQLiteConfig)

    assert application.config['SQLALCHEMY_ENGINE_OPTIONS'] == {}
    with application.app_context():
        assert db.engine.url.get_backend_name() == 'sqlite'
        db.session.remove()
        db.engine.dispose()


def test_mysql_port_and_tls_configuration_errors_are_clear():
    with pytest.raises(RuntimeError, match='MYSQLPORT'):
        _database_settings_from_environment({
            'MYSQLHOST': 'db.example.test',
            'MYSQLPORT': 'invalid',
            'MYSQLUSER': 'user',
            'MYSQLPASSWORD': 'password',
            'MYSQLDATABASE': 'sentinel',
        })

    with pytest.raises(RuntimeError, match='MYSQL_SSL_CERT'):
        _database_settings_from_environment({
            'MYSQL_URL': 'mysql://user:password@db.example.test/sentinel',
            'MYSQL_SSL_MODE': 'verify_ca',
            'MYSQL_SSL_CERT': 'client.pem',
        })
