import logging

from flask import Flask, jsonify, request
from sqlalchemy.engine import make_url

from config import (
    Config,
    validate_production_database_uri,
    validate_production_secret_key,
)

from .extensions import csrf, db, login_manager, migrate

log = logging.getLogger(__name__)


def create_app(config_class=Config):
    """Application factory for the Mini-SIEM Flask app."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    database_uri = app.config.get('SQLALCHEMY_DATABASE_URI')
    if _is_production(app):
        validate_production_database_uri(database_uri)

    if database_uri and make_url(database_uri).get_backend_name() == 'sqlite':
        app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {}

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)
    login_manager.init_app(app)

    # LoginManager configuration
    login_manager.login_view = 'auth.login'
    login_manager.login_message = 'Please log in to access this page.'
    login_manager.login_message_category = 'warning'

    from .models import User

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    @login_manager.unauthorized_handler
    def unauthorized():
        """
        Answer unauthenticated API calls with 401 JSON instead of an HTML
        redirect, so the front end can report the problem properly (FR-02).
        """
        if request.path.startswith('/api/'):
            return jsonify({'error': 'Authentication required'}), 401
        from flask import flash, redirect, url_for

        flash(login_manager.login_message, login_manager.login_message_category)
        return redirect(url_for('auth.login', next=request.path))

    # Register blueprints
    from .blueprints.api import api_bp
    from .blueprints.auth import auth_bp
    from .blueprints.ui import ui_bp

    app.register_blueprint(ui_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp, url_prefix='/api')

    _warn_about_insecure_settings(app)
    _register_error_handlers(app)

    # Ensure the application data folders exist before use.
    _ensure_folders(app)

    # Automatic collection starts after deployment has prepared the schema.
    from .services.scheduler import init_scheduler

    init_scheduler(app)

    return app


def _warn_about_insecure_settings(app):
    """
    Say so at startup when the application is running on unsafe defaults.

    Neither of these is worth refusing to start over -- a student following
    the README for the first time should get a working application, not an
    error -- but both are worth being told about rather than discovering
    later. Silence is what turns a development default into a deployed one.

    The session cookie is signed with SECRET_KEY. If that key is the one
    published in this repository, anyone who knows it can mint a cookie for
    the administrator account, and every other control in the application is
    downstream of that.
    """
    if _is_production(app):
        if app.config.get('TESTING'):
            raise RuntimeError(
                'Unsafe startup: production configuration cannot run with TESTING enabled.'
            )
        validate_production_secret_key(app.config.get('SECRET_KEY'))

    if app.config.get('TESTING'):
        return

    if app.config.get('SECRET_KEY') == getattr(
        Config, 'DEFAULT_SECRET_KEY', 'dev-key-change-me'
    ):
        log.warning(
            'SECRET_KEY is still the built-in default, which is published in '
            'this repository. Session cookies signed with it can be forged. '
            'Set SECRET_KEY in .env to a long random value and restart.'
        )

    if app.debug:
        log.warning(
            'Flask is running in debug mode. An unhandled exception exposes '
            'an interactive Python console in the browser. Do not use this '
            'with the server reachable from anything but localhost.'
        )


def _is_production(app):
    app_environment = str(
        app.config.get('APP_ENV', app.config.get('ENVIRONMENT', 'development'))
    ).strip().lower()
    legacy_environment = str(
        app.config.get('ENVIRONMENT', app_environment)
    ).strip().lower()
    return app_environment in ('production', 'prod') or legacy_environment in (
        'production',
        'prod',
    )


def _ensure_folders(app):
    """Create the instance, storage and samples folders if they are missing."""
    from pathlib import Path

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    for key in ('STORAGE_FOLDER', 'SAMPLES_FOLDER'):
        folder = app.config.get(key)
        if folder:
            Path(folder).mkdir(parents=True, exist_ok=True)


def _register_error_handlers(app):
    """Return JSON for API errors and HTML pages for everything else."""

    def wants_json():
        return request.path.startswith('/api/')

    @app.errorhandler(404)
    def not_found(error):
        if wants_json():
            return jsonify({'error': 'Not found'}), 404
        from flask import render_template

        return render_template('error.html', code=404,
                               message='Page not found.'), 404

    @app.errorhandler(413)
    def too_large(error):
        limit = app.config.get('MAX_CONTENT_LENGTH', 0) // (1024 * 1024)
        return jsonify({'error': f"Uploaded file is too large (limit {limit} MB)"}), 413

    @app.errorhandler(500)
    def server_error(error):
        db.session.rollback()
        if wants_json():
            return jsonify({'error': 'Internal server error'}), 500
        from flask import render_template

        return render_template('error.html', code=500,
                               message='Something went wrong on the server.'), 500
