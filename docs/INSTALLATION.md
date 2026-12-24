# Installation Guide

Mini-SIEM — FYCP/2K26/109
IMCS, University of Sindh, Jamshoro

This guide covers installing and running Mini-SIEM on a local Windows or
Linux machine, satisfying the project's non-functional requirement for
portability.

## 1. Prerequisites

- Python 3.10 or newer
- pip
- Git

Check your Python version:

```bash
python --version
```

## 2. Get the project

```bash
git clone https://github.com/<your-username>/mini-siem.git
cd mini-siem
```

## 3. Create a virtual environment

```bash
python -m venv venv
```

Activate it:

```bash
venv\Scripts\activate
```

On Linux/macOS use `source venv/bin/activate` instead. Your prompt should
now be prefixed with `(venv)`.

## 4. Install dependencies

```bash
pip install -r requirements.txt
```

## 5. Configure environment variables

Copy the example file:

```bash
copy .env.example .env
```

On Linux/macOS use `cp .env.example .env`.

Open `.env` and set `APP_ENV` and `SECRET_KEY`.

For production, set:

```bash
APP_ENV=production
SECRET_KEY=<generated-secret>
```

Generate the secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Production startup requires at least 32 bytes of configured secret material.
The length and placeholder checks are configuration safeguards; they do not
prove that a supplied value has cryptographic entropy. Generate secrets with
Python's `secrets` module and store them outside source control.

`.env` is git-ignored, but it must never be committed. Never print `SECRET_KEY`
in logs or CI output. Keep it in the deployment secret manager or protected
environment configuration. `TESTING=true` cannot override an explicit
`APP_ENV=production` setting.

Every
other setting has a working default:

| Setting | Purpose | Default |
|---|---|---|
| `SQLALCHEMY_DATABASE_URI` | Database location | `instance/mini_siem.db` |
| `DETECTION_FAILED_LOGIN_THRESHOLD` | Failures needed to trigger R-01 | `5` |
| `DETECTION_FAILED_LOGIN_WINDOW_MINUTES` | R-01 time window | `10` |
| `DETECTION_MULTI_HOST_THRESHOLD` | Hosts needed to trigger R-04 | `2` |
| `SESSION_COOKIE_SECURE` | HTTPS-only session cookie | `false` |
| `MAX_UPLOAD_BYTES` | Sample log upload limit | `2097152` (2 MB) |

The `SSH_*` variables are only needed for live log collection from a real
Linux host. Leave them alone to demonstrate the system using sample data.

## 6. Initialize the database

Initialize the schema before starting the application:

```bash
flask --app app:create_app db upgrade
```

This creates the SQLite database in `instance/` and applies the committed
Alembic revisions. Application startup does not create or upgrade tables.
Run `flask --app app:create_app db upgrade` again after installing an update
that includes new migrations.

For a pre-Alembic SQLite database, stop SENTINEL and make sure the file is
closed by any other process. Adopt only a schema supported by the upgrade
tool; it creates a separate backup and refuses to overwrite an existing one:

```bash
python scripts/adopt_legacy_sqlite.py \
  --database instance/mini_siem.db \
  --backup instance/mini_siem.before-alembic.db
```

The tool updates the legacy schema and stamps it at the current revision only
after the upgrade succeeds. Keep the backup until the upgraded database has
been verified. Unknown schemas and databases that already have Alembic
versioning must be handled through a separately reviewed migration.

## 7. Create an administrator account

```bash
python scripts/create_admin.py
```

You will be prompted for a username and password. The password prompt is
hidden as you type, and the value is hashed with `werkzeug.security` before
storage — nothing is ever saved in plain text. Minimum length is 8
characters.

To list existing accounts:

```bash
python scripts/create_admin.py --list
```

## 8. (Optional) Load the demonstration dataset

This creates two monitored hosts, adds the suspicious test address
`203.0.113.50` to the registry, imports the bundled Linux sample log against
both hosts, and runs the detection engine:

```bash
python scripts/seed_sample_data.py --ban
```

| Flag | Effect |
|---|---|
| *(none)* | Seeds data, leaving `203.0.113.50` as `UNKNOWN` so you can demonstrate R-03 escalation manually. |
| `--ban` | Also marks `203.0.113.50` as `BANNED`, so rule R-03 fires immediately. |
| `--reset` | Deletes existing events and alerts before seeding. The Threat Intelligence registry is kept, since it holds your decisions rather than collected data. |
| `--reset-registry` | Also clears the registry, for a genuinely clean starting state. Use this to reproduce the figures quoted in the reports. |

Importing against two hosts is what makes rule R-04 (Multiple Host Attempt)
fire, since one source IP is then seen attacking two machines.

## 9. Run the application

```bash
flask run
```

Open `http://127.0.0.1:5000` and log in with the account from step 7.

`FLASK_APP` and `FLASK_DEBUG` are already set in `.flaskenv`, so no extra
environment configuration is needed.

## 10. Run the tests

```bash
python -m pytest
```

The suite uses a temporary in-memory database, so it never touches your
`instance/mini_siem.db`.

## 11. Resetting

To clear events and alerts but keep hosts and accounts, use the **Clear
events** button on the Events page, or:

```bash
python scripts/seed_sample_data.py --reset
```

To start completely fresh, stop the server, delete `instance/mini_siem.db`
and the `storage/` folder, then repeat from step 7.

## Notes

- **No internet required.** Bootstrap 5.3.2 and Chart.js 4.4.1 are bundled in
  `app/static/vendor/` and served locally, so the interface and charts work
  on a machine with no internet connection. The application makes no external
  network requests at all.
- **Live Linux collection** requires an authorized host reachable over SSH
  with a user permitted to run `journalctl`. Only ever point this at a
  machine you own or have written permission to monitor.
- **Live Windows collection** reads the Security event log of the machine
  running Mini-SIEM, and needs an elevated (Administrator) shell to see
  Event ID 4625 records.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `flask: command not found` | The virtual environment is not active. Re-run the activate command from step 3. |
| Login form returns "The CSRF token is missing" | `SECRET_KEY` is unset or changed between restarts. Set it in `.env`. |
| Login succeeds but immediately redirects back | `SESSION_COOKIE_SECURE=true` while serving over plain HTTP. Set it to `false` for local use. |
| Dashboard charts are blank | No events yet. Import a sample log from the Events page, then reload. |
| `No module named 'app'` when running a script | Run scripts from the project root, e.g. `python scripts/create_admin.py`. |
