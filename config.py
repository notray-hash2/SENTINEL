import os
import ssl
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent


def _normalize_mysql_url(value, variable_name):
    try:
        url = make_url(value)
    except (ArgumentError, ValueError):
        raise RuntimeError(
            f'{variable_name} is not a valid database URL. '
            'Percent-encode reserved characters in URL credentials.'
        ) from None

    if url.get_backend_name() != 'mysql':
        raise RuntimeError(f'{variable_name} must contain a MySQL URL.')

    return url.set(drivername='mysql+pymysql').render_as_string(
        hide_password=False
    )


def _render_alembic_url(url):
    return url.render_as_string(hide_password=True).replace('%', '%%')


def validate_production_database_uri(uri):
    """Require a complete MySQL URL for production application startup."""
    try:
        url = make_url(uri)
    except (ArgumentError, TypeError, ValueError):
        raise RuntimeError(
            'Production requires a valid MySQL database configuration.'
        ) from None

    if url.get_backend_name() != 'mysql':
        raise RuntimeError(
            'Production requires MySQL; configure MYSQL_URL or the MYSQL* '
            'connection variables.'
        )

    if not all((url.host, url.username, url.password, url.database)):
        raise RuntimeError(
            'Production MySQL configuration is incomplete; provide a host, '
            'username, password, and database.'
        )


def _mysql_engine_options(environ):
    options = {
        'pool_pre_ping': True,
        'pool_recycle': 300,
        'pool_size': 5,
        'max_overflow': 2,
        'pool_timeout': 30,
    }

    ssl_mode = (environ.get('MYSQL_SSL_MODE') or 'disabled').strip().lower()
    valid_ssl_modes = {'disabled', 'required', 'verify_ca', 'verify_identity'}
    if ssl_mode not in valid_ssl_modes:
        raise RuntimeError(
            'MYSQL_SSL_MODE must be disabled, required, verify_ca, '
            'or verify_identity.'
        )

    ca = (environ.get('MYSQL_SSL_CA') or '').strip()
    cert = (environ.get('MYSQL_SSL_CERT') or '').strip()
    key = (environ.get('MYSQL_SSL_KEY') or '').strip()
    if bool(cert) != bool(key):
        raise RuntimeError(
            'MYSQL_SSL_CERT and MYSQL_SSL_KEY must be configured together.'
        )
    if ssl_mode == 'disabled' and (ca or cert or key):
        raise RuntimeError(
            'MYSQL_SSL_CA/CERT/KEY require MYSQL_SSL_MODE to enable TLS.'
        )

    if ssl_mode == 'disabled':
        options['connect_args'] = {'ssl_disabled': True}
    else:
        try:
            tls_context = ssl.create_default_context(cafile=ca or None)
            if ssl_mode == 'required':
                tls_context.check_hostname = False
                tls_context.verify_mode = ssl.CERT_NONE
            elif ssl_mode == 'verify_ca':
                tls_context.check_hostname = False
                tls_context.verify_mode = ssl.CERT_REQUIRED
            else:
                tls_context.verify_mode = ssl.CERT_REQUIRED
                tls_context.check_hostname = True
            if cert:
                tls_context.load_cert_chain(certfile=cert, keyfile=key)
        except (OSError, ssl.SSLError, ValueError):
            raise RuntimeError(
                'Unable to initialize MySQL TLS. Check the configured '
                'MYSQL_SSL_CA, MYSQL_SSL_CERT, and MYSQL_SSL_KEY files.'
            ) from None
        options['connect_args'] = {'ssl': tls_context}

    return options


def _database_settings_from_environment(environ):
    mysql_url = (environ.get('MYSQL_URL') or '').strip()
    if mysql_url:
        return (
            _normalize_mysql_url(mysql_url, 'MYSQL_URL'),
            _mysql_engine_options(environ),
        )

    mysql_variables = (
        'MYSQLHOST',
        'MYSQLPORT',
        'MYSQLUSER',
        'MYSQLPASSWORD',
        'MYSQLDATABASE',
    )
    if any((environ.get(name) or '').strip() for name in mysql_variables):
        required = ('MYSQLHOST', 'MYSQLUSER', 'MYSQLPASSWORD', 'MYSQLDATABASE')
        missing = [
            name for name in required
            if name not in environ
            or (name != 'MYSQLPASSWORD' and not environ[name].strip())
        ]
        if missing:
            raise RuntimeError(
                'Incomplete MySQL configuration; set '
                f'{", ".join(missing)} or provide MYSQL_URL.'
            )

        host = environ['MYSQLHOST'].strip()
        username = environ['MYSQLUSER'].strip()
        database = environ['MYSQLDATABASE'].strip()
        port_value = (environ.get('MYSQLPORT') or '').strip()
        try:
            port = int(port_value) if port_value else 3306
        except ValueError:
            raise RuntimeError(
                'MYSQLPORT must be an integer between 1 and 65535.'
            ) from None
        if not 1 <= port <= 65535:
            raise RuntimeError(
                'MYSQLPORT must be an integer between 1 and 65535.'
            )

        try:
            url = URL.create(
                'mysql+pymysql',
                username=username,
                password=environ['MYSQLPASSWORD'],
                host=host,
                port=port,
                database=database,
            )
            uri = url.render_as_string(hide_password=False)
        except (ArgumentError, ValueError):
            raise RuntimeError(
                'The individual MYSQL* database settings are invalid; '
                'check host, port, username, and database values.'
            ) from None
        return uri, _mysql_engine_options(environ)

    explicit_uri = (environ.get('SQLALCHEMY_DATABASE_URI') or '').strip()
    if explicit_uri:
        if explicit_uri.lower().startswith(('mysql:', 'mysql+')):
            return (
                _normalize_mysql_url(
                    explicit_uri, 'SQLALCHEMY_DATABASE_URI'
                ),
                _mysql_engine_options(environ),
            )
        return explicit_uri, {}

    sqlite_uri = f"sqlite:///{BASE_DIR / 'instance' / 'mini_siem.db'}"
    return sqlite_uri, {}


KNOWN_INSECURE_SECRETS = frozenset({
    'dev-key-change-me',
    'change-me-to-a-long-random-value',
    'change-me',
    'secret',
    'secret-key',
    'insecure',
})


def validate_production_secret_key(secret):
    """
    Apply the production SECRET_KEY minimum configuration checks.

    This checks whether a value is configured, is not a known placeholder,
    and contains at least 32 bytes in UTF-8. It does not infer whether the
    value was generated with a cryptographically secure source.
    """
    if not isinstance(secret, str) or not secret.strip():
        raise RuntimeError(
            'Unsafe SECRET_KEY: production requires a configured secret.'
        )

    normalized = secret.strip()
    if normalized.lower() in KNOWN_INSECURE_SECRETS:
        raise RuntimeError(
            'Unsafe SECRET_KEY: production rejects known development placeholders.'
        )

    secret_bytes = len(normalized.encode('utf-8'))
    if secret_bytes < 32:
        raise RuntimeError(
            'Unsafe SECRET_KEY: production requires at least 32 bytes of '
            'configured secret material.'
        )

    if len(set(normalized)) == 1:
        raise RuntimeError(
            'Unsafe SECRET_KEY: production rejects repeated-character values.'
        )


class Config:
    """Application configuration for the Mini-SIEM Flask app.

    Values are read from environment variables (see .env.example) so that
    secrets are never committed to the repository.
    """

    # The value used when nothing is configured. It is a *named* constant so
    # the application can recognise it at startup and say so, rather than
    # running on a key that is printed in a public repository.
    DEFAULT_SECRET_KEY = 'dev-key-change-me'
    SECRET_KEY = os.getenv('SECRET_KEY', DEFAULT_SECRET_KEY)
    APP_ENV = os.getenv(
        'APP_ENV',
        os.getenv('SENTINEL_ENV', os.getenv('FLASK_ENV', 'development')),
    ).strip().lower()
    ENVIRONMENT = APP_ENV

    # Database
    SQLALCHEMY_DATABASE_URI, SQLALCHEMY_ENGINE_OPTIONS = (
        _database_settings_from_environment(os.environ)
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session cookie hardening (NFR: Security)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    # Enable only when the app is served over HTTPS, otherwise login breaks.
    SESSION_COOKIE_SECURE = os.getenv('SESSION_COOKIE_SECURE', 'false').lower() == 'true'

    # SSH configuration (used for optional live Linux log collection)
    SSH_DEFAULT_HOST = os.getenv('SSH_DEFAULT_HOST', '127.0.0.1')
    SSH_DEFAULT_USER = os.getenv('SSH_DEFAULT_USER', 'siem-admin')
    SSH_DEFAULT_PORT = int(os.getenv('SSH_DEFAULT_PORT', 2222))
    SSH_KEY_FILE = os.getenv('SSH_KEY_FILE', '')
    SSH_KNOWN_HOSTS = os.getenv('SSH_KNOWN_HOSTS', '')
    SSH_PWD = os.getenv('SSH_PASSWORD', '')

    # Windows Security log collection.
    # How many raw records to pull per run before interactive-logon filtering.
    WINDOWS_MAX_EVENTS = int(os.getenv('WINDOWS_MAX_EVENTS', 200))

    # Event 4688 (process creation) fires thousands of times an hour on a
    # normal desktop and would bury the authentication events this project is
    # about, so it is off unless explicitly enabled. Command lines are never
    # collected either way — they routinely contain passwords and tokens.
    WINDOWS_COLLECT_PROCESS_EVENTS = (
        os.getenv('WINDOWS_COLLECT_PROCESS_EVENTS', 'false').lower() == 'true'
    )

    # Remote Windows collection over PowerShell remoting (WinRM).
    # The password lives here, read from .env — never in the database, where
    # it would leak into backups and exports. A per-host override can be set
    # as MINISIEM_WINRM_PASSWORD_<HOSTNAME> (uppercased, non-alphanumerics
    # replaced with underscores).
    WINRM_DEFAULT_USER = os.getenv('MINISIEM_WINRM_USER', '')
    WINRM_PASSWORD = os.getenv('MINISIEM_WINRM_PASSWORD', '')
    WINRM_PORT = int(os.getenv('MINISIEM_WINRM_PORT', 0)) or None
    WINRM_USE_SSL = os.getenv('MINISIEM_WINRM_USE_SSL', 'false').lower() == 'true'
    WINRM_AUTH = os.getenv('MINISIEM_WINRM_AUTH', 'Default')

    # Folder used to store raw collected logs (Parquet) for forensic retention
    STORAGE_FOLDER = BASE_DIR / 'storage'

    # Folder holding the sample log files shipped with the project (D-05)
    SAMPLES_FOLDER = BASE_DIR / 'samples'

    # --- Detection rule thresholds (proposal Section 10.2) ---
    # R-01: this many auth failures for the same user/IP inside the window.
    DETECTION_FAILED_LOGIN_THRESHOLD = int(os.getenv('DETECTION_FAILED_LOGIN_THRESHOLD', 5))
    DETECTION_FAILED_LOGIN_WINDOW_MINUTES = int(
        os.getenv('DETECTION_FAILED_LOGIN_WINDOW_MINUTES', 10)
    )
    # R-04: this many distinct hosts attacked by one source IP.
    DETECTION_MULTI_HOST_THRESHOLD = int(os.getenv('DETECTION_MULTI_HOST_THRESHOLD', 2))
    # R-12: HTTP requests from one source needed to raise a burst alert.
    DETECTION_HTTP_REQUEST_THRESHOLD = int(
        os.getenv('DETECTION_HTTP_REQUEST_THRESHOLD', 60)
    )
    # R-12: sliding window, in seconds.
    DETECTION_HTTP_REQUEST_WINDOW_SECONDS = int(
        os.getenv('DETECTION_HTTP_REQUEST_WINDOW_SECONDS', 60)
    )

    # Cap on uploaded sample log files (2 MB is ample for demonstration data).
    MAX_CONTENT_LENGTH = int(os.getenv('MAX_UPLOAD_BYTES', 2 * 1024 * 1024))
    MAX_INGEST_BYTES = int(os.getenv('MAX_INGEST_BYTES', 64 * 1024))
    INGEST_RATE_LIMIT = int(os.getenv('INGEST_RATE_LIMIT', 60))

    # --- Automatic collection (background scheduler) ---
    # The scheduler thread polls every host that has polling switched on. It
    # is on by default because a SIEM that only collects when a button is
    # pressed is not monitoring anything -- but note that no *host* polls
    # until it is individually enabled, so a fresh install still does nothing
    # on its own.
    SCHEDULER_ENABLED = os.getenv('SCHEDULER_ENABLED', 'true').lower() == 'true'
    # How often the scheduler wakes to ask which hosts are due. This is not
    # the collection interval -- that is set per host -- only the resolution
    # at which due times are noticed.
    # Five seconds, because that is the shortest collection interval a host
    # may be set to and a tick coarser than the interval would silently round
    # every host up to the tick.
    SCHEDULER_TICK_SECONDS = int(os.getenv('SCHEDULER_TICK_SECONDS', 5))

    # --- How times are displayed ------------------------------------------
    # Everything is *stored* in UTC. This only decides which wall clock the
    # dashboard renders it against.
    #
    # Pinned to Pakistan Standard Time (UTC+05:00) rather than left to the
    # viewing machine, because the lab, the monitored hosts and the people
    # reading the dashboard are all in Pakistan, and "whatever this browser
    # thinks" is not a defensible answer when an operator has to state when an
    # incident happened. A machine whose clock is set to the wrong region --
    # a fresh Windows install often is -- would otherwise silently relabel
    # every event on screen.
    #
    # Set MINISIEM_DISPLAY_TIMEZONE to another IANA zone name to move the
    # display, or to the literal word "local" to go back to using whatever
    # timezone the viewing machine is configured for.
    #
    # An *empty* value falls back to the default rather than meaning "use the
    # browser's zone". That matters because .env.example ships the key with no
    # value, so the usual "copy the example to .env" would otherwise switch
    # Pakistan time off for everyone who followed the instructions.
    DISPLAY_TIMEZONE = (
        os.getenv('MINISIEM_DISPLAY_TIMEZONE', '').strip() or 'Asia/Karachi'
    )
    if DISPLAY_TIMEZONE.lower() == 'local':
        DISPLAY_TIMEZONE = ''


class TestConfig(Config):
    """Configuration used by the automated test suite."""

    TESTING = True
    APP_ENV = 'test'
    ENVIRONMENT = 'test'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    SQLALCHEMY_ENGINE_OPTIONS = {}
    WTF_CSRF_ENABLED = False
    SECRET_KEY = 'test-secret-key'
    # No background thread during tests. Each test gets its own in-memory
    # database that is dropped when the fixture ends, and a scheduler tick
    # arriving mid-teardown would work against a database that no longer
    # exists. Tests that cover the scheduler drive it explicitly instead.
    SCHEDULER_ENABLED = False
