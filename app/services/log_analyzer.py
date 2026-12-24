"""
Log Analysis Module (proposal Section 11).

Takes normalized log events from any source — SSH collection, Windows Event
Log collection, an imported sample file, or generated synthetic data — and
runs them through the standard pipeline:

    archive to Parquet  ->  store as Event rows  ->  apply detection rules

Keeping the pipeline in one place means every log source behaves identically,
so an imported sample file produces exactly the same alerts as a live
collection would.
"""
from datetime import datetime, timezone

import pandas as pd

from app.extensions import db
from app.models import Event, LogArchive, utcnow
from app.services.data_manager import DataManager
from app.services.detection import DetectionEngine

# Columns every normalized event dict is expected to carry.
EVENT_FIELDS = ('timestamp', 'alert_type', 'source_ip', 'user', 'message', 'raw_log')


class ClientEventConflict(ValueError):
    """A client reused an event UUID for a different normalized event."""


class LogAnalyzer:

    @staticmethod
    def ingest(events, host_id, origin='COLLECTED', archive=True, integration_id=None):
        """
        Run a batch of normalized event dicts through the full pipeline.

        Args:
            events:  list of dicts with the EVENT_FIELDS keys.
            host_id: the monitored host these events belong to.
            origin:  COLLECTED, IMPORTED or SYNTHETIC — recorded on each event
                     so the dashboard can distinguish demo data from live data.
            archive: write a Parquet copy for forensic retention.
            integration_id: authenticated external integration, if applicable.

        Returns a summary dict describing what was stored and detected.
        """
        if not events:
            return {
                'events_received': 0,
                'events_stored': 0,
                'duplicates_skipped': 0,
                'archive_file': None,
                'alerts': {
                    'R-01': 0, 'R-02': 0, 'R-03': 0, 'R-04': 0, 'R-05': 0,
                    'R-06': 0, 'R-07': 0, 'R-08': 0, 'R-09': 0, 'R-10': 0,
                    'R-11': 0, 'R-12': 0, 'R-13': 0, 'total': 0,
                },
            }

        archive_file = None
        if archive:
            archive_file, record_count = DataManager.save_logs_to_parquet(events, host_id)
            if archive_file:
                db.session.add(
                    LogArchive(
                        host_id=host_id,
                        filename=archive_file,
                        record_count=record_count,
                        origin=origin,
                    )
                )

        stored, skipped = LogAnalyzer.store_events(
            events, host_id, origin=origin, integration_id=integration_id
        )
        alerts = DetectionEngine.run()
        db.session.commit()

        return {
            'events_received': len(events),
            'events_stored': stored,
            'duplicates_skipped': skipped,
            'archive_file': archive_file,
            'alerts': alerts,
        }

    @staticmethod
    def store_events(events, host_id, origin='COLLECTED', integration_id=None):
        """
        Persist normalized event dicts as Event rows.

        Collectors fetch by time window, so identical evidence can arrive
        twice. External integrations should provide a stable client event ID,
        unique within that integration. Reusing an ID for different normalized
        evidence is a conflict. Legacy sources without IDs use a natural key
        containing all persisted evidence fields so distinct findings are not
        collapsed merely because their timestamps and sources match. Ingestion
        origin is intentionally excluded so identical collector/import records
        retain the prior cross-origin deduplication behavior.

        Returns (stored_count, duplicates_skipped).
        """
        existing = set()
        existing_client_events = {}
        for event in Event.query.filter_by(host_id=host_id).all():
            key = _event_record_key(event)
            existing.add(key)
            if event.integration_id is not None and event.client_event_id:
                existing_client_events[
                    (event.integration_id, event.client_event_id)
                ] = (event, key)

        stored = 0
        skipped = 0

        for raw in events:
            timestamp = _normalize_timestamp(raw.get('timestamp'))
            event_type = raw.get('alert_type')
            source_ip = _clean(raw.get('source_ip'))
            username = _clean(raw.get('user'))
            file_path = _clean(raw.get('file_path'))
            client_event_id = _clean(raw.get('client_event_id'))
            key = _event_input_key(
                raw, host_id, integration_id, timestamp=timestamp,
                event_type=event_type, source_ip=source_ip, username=username,
            )
            external_id = (integration_id, client_event_id)
            if client_event_id and external_id in existing_client_events:
                _, previous_key = existing_client_events[external_id]
                if previous_key != key:
                    raise ClientEventConflict(
                        'client_event_id was already used for different event data'
                    )
                skipped += 1
                continue
            if not client_event_id and key in existing:
                skipped += 1
                continue

            event = Event(
                    host_id=host_id,
                    timestamp=timestamp,
                    event_type=event_type,
                    source_ip=source_ip,
                    username=username,
                    message=_clean(raw.get('message')),
                    raw_log=_clean(raw.get('raw_log')),
                    # Only removable-media events supply this; every other
                    # source leaves the column NULL.
                    device_name=_clean(raw.get('device_name')),
                    # Only file-integrity findings supply this.
                    file_path=file_path,
                    integration_id=integration_id,
                    client_event_id=client_event_id,
                    http_method=_clean(raw.get('http_method')),
                    request_path=_clean(raw.get('request_path')),
                    http_status_code=raw.get('http_status_code'),
                    origin=origin,
                    ingested_at=utcnow(),
                )
            db.session.add(event)
            db.session.flush()
            event.integrity_hash = event.compute_integrity_hash()
            existing.add(key)
            if client_event_id:
                existing_client_events[external_id] = (event, key)
            stored += 1

        return stored, skipped

    @staticmethod
    def client_event_matches(existing, raw, host_id, integration_id):
        """Whether a stored UUID event is an exact normalized retry."""
        return _event_record_key(existing) == _event_input_key(
            raw, host_id, integration_id
        )

    @staticmethod
    def analyze_parquet(filename, host_id, origin='COLLECTED'):
        """
        Re-process an archived Parquet file through the pipeline.

        Used to replay retained evidence without contacting the host again.
        Returns the number of alerts created.
        """
        df = DataManager.load_logs(filename)
        if df.empty:
            return 0

        events = df.to_dict(orient='records')
        result = LogAnalyzer.ingest(events, host_id, origin=origin, archive=False)
        return result['alerts']['total']


def _normalize_timestamp(value):
    """
    Coerce whatever a log source produced into a naive UTC datetime.

    Parquet round-trips give pandas Timestamps, importers give strings, and
    collectors give datetimes — all three land here.
    """
    # pandas NaT subclasses datetime, so it has to be rejected before the
    # isinstance checks below would happily accept it.
    if value is None or value is pd.NaT:
        return utcnow()

    if isinstance(value, pd.Timestamp):
        value = value.to_pydatetime()
    elif isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return utcnow()

    if not isinstance(value, datetime):
        return utcnow()

    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)

    # Drop sub-second precision so de-duplication keys compare reliably
    # across a Parquet round-trip.
    return value.replace(microsecond=0)


def _clean(value):
    """Turn pandas NaN/NaT and empty values into None, otherwise stringify."""
    if value is None:
        return None

    if not isinstance(value, (str, bytes)):
        try:
            if pd.isna(value):
                return None
        except (TypeError, ValueError):
            pass  # arrays and other odd types aren't missing values

    text = str(value).strip()
    return text or None


def _event_input_key(
        raw, host_id, integration_id, *, timestamp=None, event_type=None,
        source_ip=None, username=None):
    """Canonical evidence key shared by replay IDs and legacy deduplication."""
    return (
        host_id,
        integration_id,
        timestamp if timestamp is not None else _normalize_timestamp(raw.get('timestamp')),
        event_type if event_type is not None else _clean(raw.get('alert_type')),
        source_ip if source_ip is not None else _clean(raw.get('source_ip')),
        username if username is not None else _clean(raw.get('user')),
        _clean(raw.get('message')),
        _clean(raw.get('raw_log')),
        _clean(raw.get('device_name')),
        _clean(raw.get('file_path')),
        _clean(raw.get('http_method')),
        _clean(raw.get('request_path')),
        raw.get('http_status_code'),
    )


def _event_record_key(event):
    return (
        event.host_id,
        event.integration_id,
        event.timestamp,
        event.event_type,
        event.source_ip,
        event.username,
        event.message,
        event.raw_log,
        event.device_name,
        event.file_path,
        event.http_method,
        event.request_path,
        event.http_status_code,
    )
