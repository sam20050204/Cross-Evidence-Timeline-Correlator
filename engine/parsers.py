"""
engine/parsers.py
Multi-format artifact parser for DFIR forensics tool.
Handles: SQLite (Chromium/Firefox), XML (Windows Event Log),
         JSON/JSONL, CSV log, and syslog text formats.
"""

import hashlib
import csv
import json
import re
import io
import sqlite3
import tempfile
import os
import time
import random
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone

from forensics_types.forensics import EvidenceSource, TimelineEvent
from engine.normalizer import normalize_timestamp


# --- Result container ---

@dataclass
class ParsedArtifactResult:
    source: EvidenceSource
    events: List[TimelineEvent]
    skipped_count: int
    detected_formats: List[str]


# --- Utility helpers ---

def compute_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_uid(prefix: str, idx: int) -> str:
    ts = int(time.time() * 1000)
    rnd = random.randint(0, 9999)
    return f"{prefix}-{ts:x}-{idx}-{rnd:04x}"


def _parse_severity(raw: str, text: str = '') -> str:
    """Map raw severity strings to 'critical', 'warning', or 'info'."""
    s = (raw or '').lower().strip()
    combined = s + ' ' + text.lower()

    critical_words = {'critical', 'crit', 'high', 'alert', 'error', 'fatal', 'err'}
    critical_patterns = ['1102', 'wevtutil', 'encodedcommand', 'c2', 'timestomp', 'malware', 'trojan']
    if s in critical_words:
        return 'critical'
    for pat in critical_patterns:
        if re.search(rf'\b{pat}\b', combined):
            return 'critical'

    warning_words = {'warning', 'warn', 'medium', 'suspicious'}
    warning_patterns = ['cleared', 'suspicious', 'download', 'bypass', 'probe', 'blocked']
    if s in warning_words:
        return 'warning'
    for pat in warning_patterns:
        if pat in combined:
            return 'warning'

    return 'info'


def _safe_int(val, default=0):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


# --- Format detection & dispatch ---

def parse_uploaded_artifact(filename, file_bytes, default_timezone='UTC', forced_type='auto'):
    """Try the format-specific parser; fall back to the generic one so no file is rejected."""
    from engine.generic import parse_generic
    try:
        result = _parse_known(filename, file_bytes, default_timezone, forced_type)
        if result.events and result.skipped_count <= len(result.events):
            return result
    except Exception:
        result = None
    source, events, skipped, fmt = parse_generic(
        file_bytes, filename, _make_uid('src', 0), compute_sha256_hex(file_bytes))
    if result and len(result.events) >= len(events):
        return result
    return ParsedArtifactResult(source, events, skipped, [fmt])


def _parse_known(filename, file_bytes, default_timezone, forced_type):
    """
    Top-level dispatcher. Detects format and routes to the right parser.
    Order: SQLite → XML → JSON → CSV → Syslog
    """
    sha256 = compute_sha256_hex(file_bytes)
    lower_name = filename.lower()
    source_id = _make_uid('src', 0)

    # 1. SQLite
    if file_bytes[:16] == b'SQLite format 3\x00' or lower_name.endswith(('.sqlite', '.db')) or forced_type == 'sqlite':
        return parse_browser_sqlite(file_bytes, filename, source_id, sha256, default_timezone)

    from engine import log_parsers
    kind = log_parsers.detect(file_bytes, file_bytes[:20000].decode('utf-8', 'replace'))
    if kind == 'evtx':
        xml, bad = log_parsers.evtx_to_xml(file_bytes)
        result = parse_system_xml(xml, filename, source_id, sha256, default_timezone)
        result.skipped_count += bad
        result.detected_formats = ['evtx_binary']
        result.source.file_size_bytes = len(file_bytes)
        return result
    if kind:
        source = EvidenceSource(id=source_id, filename=filename, artifact_type='csv_log',
            sha256_hash=sha256, record_count=0, detected_timezone='UTC',
            ingested_at_utc=datetime.now(timezone.utc).isoformat(), file_size_bytes=len(file_bytes))
        events, skipped = log_parsers.parse_web(kind, file_bytes.decode('utf-8', 'replace'), source)
        source.record_count = len(events)
        return ParsedArtifactResult(source, events, skipped, [kind])

    # Decode text
    try:
        text = file_bytes.decode('utf-8', errors='replace')
    except Exception:
        text = ''

    stripped = text.lstrip()

    # 2. XML
    if lower_name.endswith(('.xml', '.evtx')) or stripped.startswith('<?xml') or stripped.startswith('<Event') or forced_type == 'xml':
        return parse_system_xml(text, filename, source_id, sha256, default_timezone)

    # 3. JSON / JSONL
    if lower_name.endswith(('.json', '.jsonl')) or stripped.startswith('[') or stripped.startswith('{') or forced_type in ('json', 'jsonl'):
        return parse_json_artifact(text, filename, source_id, sha256, default_timezone, forced_type)

    # 4. CSV
    if lower_name.endswith('.csv') or forced_type == 'csv_log' or ',' in text[:2048]:
        return parse_csv_log(text, filename, source_id, sha256, default_timezone)

    # 5. Syslog
    return parse_syslog_text(text, filename, source_id, sha256, default_timezone)


# --- SQLite parser (Chromium / Firefox) ---

def _open_sqlite_from_bytes(file_bytes):
    try:
        conn = sqlite3.connect(':memory:')
        conn.deserialize(file_bytes)
        return conn, None
    except AttributeError:
        with tempfile.NamedTemporaryFile(delete=False, suffix='.db') as f:
            f.write(file_bytes)
            tmppath = f.name
        return sqlite3.connect(tmppath), tmppath


def parse_browser_sqlite(file_bytes, filename, source_id, sha256, default_tz):
    """Parse Chromium (urls table) or Firefox (moz_places table) SQLite history."""
    events = []
    skipped = 0
    detected_formats = []
    tmppath = None

    try:
        conn, tmppath = _open_sqlite_from_bytes(file_bytes)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {row[0] for row in cursor.fetchall()}

        source = EvidenceSource(
            id=source_id, filename=filename, artifact_type='browser_artifact',
            sha256_hash=sha256, record_count=0, detected_timezone='UTC',
            ingested_at_utc=datetime.now(timezone.utc).isoformat(), file_size_bytes=len(file_bytes),
        )

        if 'urls' in tables:
            detected_formats.append('chromium_sqlite')
            try:
                cursor.execute("""
                    SELECT u.id, u.url, u.title, u.visit_count, u.last_visit_time,
                           v.visit_time, v.id as visit_id
                    FROM urls u LEFT JOIN visits v ON v.url = u.id
                    ORDER BY COALESCE(v.visit_time, u.last_visit_time) ASC""")
                rows = cursor.fetchall()
            except sqlite3.OperationalError:
                cursor.execute("SELECT id, url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time ASC")
                rows = [(r[0], r[1], r[2], r[3], r[4], r[4], r[0]) for r in cursor.fetchall()]

            for idx, row in enumerate(rows):
                url_id, url, title, visit_count, _, visit_time, visit_id = row
                norm = normalize_timestamp(str(visit_time or 0), 'UTC')
                if not norm.valid:
                    skipped += 1
                    continue
                events.append(TimelineEvent(
                    id=_make_uid('chr', idx), source_id=source_id,
                    timestamp_utc=norm.timestamp_utc, epoch_ms=norm.epoch_ms,
                    raw_timestamp=str(visit_time or 0), timestamp_format=norm.format_label,
                    conversion_formula=norm.conversion_formula, source_timezone='UTC',
                    artifact_type='browser_artifact', source_name=filename,
                    event_type='URL Visit', event_id=f"CHR-{visit_id or url_id or idx}",
                    actor='', host='', summary=title or url or '(unknown)',
                    severity=_parse_severity('', url or ''),
                    details={'url': url, 'title': title, 'visit_count': visit_count},
                ))

        elif 'moz_places' in tables:
            detected_formats.append('firefox_sqlite')
            try:
                cursor.execute("""
                    SELECT p.id, p.url, p.title, p.visit_count, p.last_visit_date,
                           h.visit_date, h.id as hist_id
                    FROM moz_places p LEFT JOIN moz_historyvisits h ON h.place_id = p.id
                    ORDER BY COALESCE(h.visit_date, p.last_visit_date) ASC""")
                rows = cursor.fetchall()
            except sqlite3.OperationalError:
                cursor.execute("SELECT id, url, title, visit_count, last_visit_date FROM moz_places ORDER BY last_visit_date ASC")
                rows = [(r[0], r[1], r[2], r[3], r[4], r[4], r[0]) for r in cursor.fetchall()]

            for idx, row in enumerate(rows):
                place_id, url, title, visit_count, _, visit_date, hist_id = row
                norm = normalize_timestamp(str(visit_date or 0), 'UTC')
                if not norm.valid:
                    skipped += 1
                    continue
                events.append(TimelineEvent(
                    id=_make_uid('ff', idx), source_id=source_id,
                    timestamp_utc=norm.timestamp_utc, epoch_ms=norm.epoch_ms,
                    raw_timestamp=str(visit_date or 0), timestamp_format=norm.format_label,
                    conversion_formula=norm.conversion_formula, source_timezone='UTC',
                    artifact_type='browser_artifact', source_name=filename,
                    event_type='URL Visit', event_id=f"FF-{hist_id or place_id or idx}",
                    actor='', host='', summary=title or url or '(unknown)',
                    severity=_parse_severity('', url or ''),
                    details={'url': url, 'title': title, 'visit_count': visit_count},
                ))
        else:
            detected_formats.append('sqlite_unknown')
            source.artifact_type = 'csv_log'

        conn.close()
        if tmppath:
            try:
                os.unlink(tmppath)
            except OSError:
                pass

    except Exception:
        detected_formats.append('sqlite_error')
        source = EvidenceSource(
            id=source_id, filename=filename, artifact_type='csv_log',
            sha256_hash=sha256, record_count=0, detected_timezone=default_tz,
            ingested_at_utc=datetime.now(timezone.utc).isoformat(), file_size_bytes=len(file_bytes),
        )
        skipped += 1

    source.record_count = len(events)
    return ParsedArtifactResult(source=source, events=events,
                                 skipped_count=skipped, detected_formats=detected_formats)


# --- CSV parser ---

_TS_COLUMNS = {'timestamp', 'time', 'datetime', 'date', 'utc', 'last_visit_time',
               'created', 'created_at', 'event_time', 'log_time', 'visit_time'}

_HEADER_MAP = {
    'event_id':   {'event_id', 'eventid', 'event id', 'id'},
    'severity':   {'severity', 'level', 'sev', 'priority'},
    'actor':      {'actor', 'user', 'username', 'account', 'subject'},
    'host':       {'host', 'hostname', 'computer', 'workstation', 'src_host'},
    'event_type': {'event_type', 'eventtype', 'type', 'action', 'category'},
    'summary':    {'summary', 'message', 'description', 'msg', 'detail'},
    'sequence':   {'sequence', 'seq', 'record_id', 'recordid', 'eventrecordid'},
    'url':        {'url', 'uri', 'link'},
}


def _map_headers(headers):
    h_lower = [h.lower().strip() for h in headers]
    mapping = {}

    for i, h in enumerate(h_lower):
        if h in _TS_COLUMNS:
            mapping['timestamp'] = i
            break
    if 'timestamp' not in mapping:
        for i, h in enumerate(h_lower):
            if any(ts in h for ts in _TS_COLUMNS):
                mapping['timestamp'] = i
                break

    for field_name, candidates in _HEADER_MAP.items():
        for i, h in enumerate(h_lower):
            if h in candidates or any(c in h for c in candidates):
                mapping[field_name] = i
                break
    return mapping


def parse_csv_log(text, filename, source_id, sha256, default_tz):
    """Parse a CSV log file. Auto-detects timestamp and other columns."""
    events = []
    skipped = 0

    try:
        rows = list(csv.reader(io.StringIO(text)))
    except Exception:
        rows = []

    if not rows:
        source = EvidenceSource(id=source_id, filename=filename, artifact_type='csv_log',
            sha256_hash=sha256, record_count=0, detected_timezone=default_tz,
            ingested_at_utc=datetime.now(timezone.utc).isoformat(), file_size_bytes=len(text.encode()))
        return ParsedArtifactResult(source=source, events=[], skipped_count=0, detected_formats=['csv_log'])

    headers = rows[0]
    h_lower = [h.lower().strip() for h in headers]
    col = _map_headers(headers)
    has_url = any('url' in h or 'visit' in h for h in h_lower)
    artifact_type = 'browser_artifact' if has_url else 'csv_log'

    source = EvidenceSource(id=source_id, filename=filename, artifact_type=artifact_type,
        sha256_hash=sha256, record_count=0, detected_timezone=default_tz,
        ingested_at_utc=datetime.now(timezone.utc).isoformat(), file_size_bytes=len(text.encode()))

    for idx, row in enumerate(rows[1:], start=1):
        if not row or all(c.strip() == '' for c in row):
            continue
        try:
            def _get(name, default='', _r=row, _c=col):
                ci = _c.get(name)
                return _r[ci].strip() if ci is not None and ci < len(_r) else default

            raw_ts = _get('timestamp')
            if not raw_ts:
                skipped += 1
                continue
            norm = normalize_timestamp(raw_ts, default_tz)
            if not norm.valid:
                skipped += 1
                continue

            summary = _get('summary') or _get('event_type') or '(no summary)'
            details = {}
            used = set(col.values())
            for i, h in enumerate(headers):
                if i < len(row) and i not in used:
                    details[h.strip()] = row[i].strip()

            events.append(TimelineEvent(
                id=_make_uid('csv', idx), source_id=source_id,
                timestamp_utc=norm.timestamp_utc, epoch_ms=norm.epoch_ms,
                raw_timestamp=raw_ts, timestamp_format=norm.format_label,
                conversion_formula=norm.conversion_formula,
                source_timezone=norm.source_timezone or default_tz,
                artifact_type=artifact_type, source_name=filename,
                event_type=_get('event_type') or 'Log Entry',
                event_id=_get('event_id') or f'CSV-{idx}',
                sequence_number=_safe_int(_get('sequence'), 0) or None,
                actor=_get('actor'), host=_get('host'), summary=summary,
                details=details, severity=_parse_severity(_get('severity'), summary),
            ))
        except Exception:
            skipped += 1

    source.record_count = len(events)
    return ParsedArtifactResult(source=source, events=events,
                                 skipped_count=skipped, detected_formats=['csv_log'])


# --- JSON / JSONL parser ---

_JSON_TS_KEYS = ['timestamp', 'timestamp_utc', 'time', 'last_visit_time',
                 'time_usec', 'TimeCreated', 'date', 'datetime', 'created_at', 'visit_time', 'event_time']
_JSON_SUMMARY_KEYS = ['summary', 'message', 'CommandLine', 'msg', 'description', 'title', 'url']


def parse_json_artifact(text, filename, source_id, sha256, default_tz, forced_type='auto'):
    """Parse JSON or JSONL artifacts."""
    events = []
    skipped = 0
    detected_formats = ['json']
    records = []

    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            records = [r for r in parsed if isinstance(r, dict)]
        elif isinstance(parsed, dict):
            if 'events' in parsed:
                records = [r for r in parsed['events'] if isinstance(r, dict)]
            elif 'BrowserHistory' in parsed:
                records = [r for r in parsed['BrowserHistory'] if isinstance(r, dict)]
                detected_formats = ['json_browser_history']
            else:
                records = [parsed]
    except json.JSONDecodeError:
        detected_formats = ['jsonl']
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                skipped += 1

    # Infer artifact type
    if records:
        first_keys = set(records[0].keys()) if isinstance(records[0], dict) else set()
        artifact_type = 'browser_artifact' if first_keys & {'url', 'last_visit_time', 'time_usec', 'title'} else 'system_event'
    else:
        artifact_type = 'system_event'
    if forced_type in ('browser_artifact', 'system_event', 'csv_log'):
        artifact_type = forced_type

    source = EvidenceSource(id=source_id, filename=filename, artifact_type=artifact_type,
        sha256_hash=sha256, record_count=0, detected_timezone=default_tz,
        ingested_at_utc=datetime.now(timezone.utc).isoformat(), file_size_bytes=len(text.encode()))

    for idx, rec in enumerate(records):
        try:
            # Find timestamp
            raw_ts = ''
            for k in _JSON_TS_KEYS:
                if k in rec:
                    raw_ts = str(rec[k])
                    break
            if not raw_ts:
                skipped += 1
                continue

            norm = normalize_timestamp(raw_ts, default_tz)
            if not norm.valid:
                skipped += 1
                continue

            # Find summary
            summary = ''
            for k in _JSON_SUMMARY_KEYS:
                if k in rec and isinstance(rec[k], str) and rec[k].strip():
                    summary = rec[k].strip()
                    break
            if not summary:
                t, u = rec.get('title', ''), rec.get('url', '')
                summary = f"{t} - {u}" if t and u else str(rec.get('id', '(no summary)'))

            raw_sev = str(rec.get('severity', rec.get('level', rec.get('Level', ''))))
            details = {k: v for k, v in rec.items() if k not in _JSON_TS_KEYS and k not in _JSON_SUMMARY_KEYS}

            events.append(TimelineEvent(
                id=_make_uid('json', idx), source_id=source_id,
                timestamp_utc=norm.timestamp_utc, epoch_ms=norm.epoch_ms,
                raw_timestamp=raw_ts, timestamp_format=norm.format_label,
                conversion_formula=norm.conversion_formula,
                source_timezone=norm.source_timezone or default_tz,
                artifact_type=artifact_type, source_name=filename,
                event_type=str(rec.get('event_type', rec.get('EventType', 'JSON Event'))),
                event_id=str(rec.get('event_id', rec.get('EventID', rec.get('id', f'JSON-{idx}')))),
                sequence_number=_safe_int(rec.get('sequence_number', rec.get('EventRecordID')), 0) or None,
                actor=str(rec.get('actor', rec.get('user', rec.get('User', '')))),
                host=str(rec.get('host', rec.get('computer', rec.get('Computer', '')))),
                summary=summary, details=details, severity=_parse_severity(raw_sev, summary),
            ))
        except Exception:
            skipped += 1

    source.record_count = len(events)
    return ParsedArtifactResult(source=source, events=events,
                                 skipped_count=skipped, detected_formats=detected_formats)


# --- Windows XML Event Log parser ---

_XML_NS = 'http://schemas.microsoft.com/win/2004/08/events/event'


def _strip_ns(tag):
    return tag.split('}', 1)[1] if tag.startswith('{') else tag


def parse_system_xml(text, filename, source_id, sha256, default_tz):
    """Parse Windows Event Log XML (EVTX exported to XML)."""
    events = []
    skipped = 0

    source = EvidenceSource(id=source_id, filename=filename, artifact_type='system_event',
        sha256_hash=sha256, record_count=0, detected_timezone='UTC',
        ingested_at_utc=datetime.now(timezone.utc).isoformat(), file_size_bytes=len(text.encode()))

    try:
        wrapped = text.strip()
        if not wrapped.startswith('<?xml') and not wrapped.startswith('<Events'):
            wrapped = f'<Events>{wrapped}</Events>'
        root = ET.fromstring(wrapped)
    except ET.ParseError:
        try:
            root = ET.fromstring(text.strip())
        except ET.ParseError:
            return ParsedArtifactResult(source=source, events=[], skipped_count=1,
                                         detected_formats=['windows_xml_evtx'])

    def find_el(parent, name):
        el = parent.find('{%s}%s' % (_XML_NS, name))
        return el if el is not None else parent.find(name)

    event_elements = root.findall('.//{%s}Event' % _XML_NS)
    if not event_elements:
        event_elements = root.findall('.//Event')
    if not event_elements and _strip_ns(root.tag) == 'Event':
        event_elements = [root]

    for idx, event_el in enumerate(event_elements):
        try:
            system_el = find_el(event_el, 'System')
            if system_el is None:
                skipped += 1
                continue

            tc_el = find_el(system_el, 'TimeCreated')
            raw_ts = tc_el.get('SystemTime', tc_el.text or '') if tc_el is not None else ''
            if not raw_ts:
                skipped += 1
                continue

            norm = normalize_timestamp(raw_ts, 'UTC')
            if not norm.valid:
                skipped += 1
                continue

            def find_text(parent, name, default=''):
                el = find_el(parent, name)
                return (el.text or default) if el is not None else default

            event_id_str = find_text(system_el, 'EventID')
            computer = find_text(system_el, 'Computer')
            channel = find_text(system_el, 'Channel')
            level = find_text(system_el, 'Level')
            record_id = find_text(system_el, 'EventRecordID')
            provider_el = find_el(system_el, 'Provider')
            provider = provider_el.get('Name', '') if provider_el is not None else ''
            security_el = find_el(system_el, 'Security')
            user_id = security_el.get('UserID', '') if security_el is not None else ''

            details = {'channel': channel, 'provider': provider, 'user_id': user_id}
            summary_parts = []
            event_data_el = find_el(event_el, 'EventData')
            if event_data_el is not None:
                for data_el in event_data_el:
                    if _strip_ns(data_el.tag) == 'Data':
                        name = data_el.get('Name', 'Data')
                        val = data_el.text or ''
                        details[name] = val
                        if name in ('CommandLine', 'TargetFilename', 'TargetObject',
                                    'DestinationHostname', 'QueryName', 'Image'):
                            summary_parts.append(val)

            summary = '; '.join(filter(None, summary_parts)) or f"Event {event_id_str} from {provider or computer}"
            level_map = {'1': 'critical', '2': 'critical', '3': 'warning', '4': 'info', '5': 'info'}
            severity = level_map.get(level, _parse_severity('', summary))

            events.append(TimelineEvent(
                id=_make_uid('xml', idx), source_id=source_id,
                timestamp_utc=norm.timestamp_utc, epoch_ms=norm.epoch_ms,
                raw_timestamp=raw_ts, timestamp_format=norm.format_label,
                conversion_formula=norm.conversion_formula, source_timezone='UTC',
                artifact_type='system_event', source_name=filename,
                event_type=channel or 'System Event', event_id=event_id_str,
                sequence_number=_safe_int(record_id, 0) or None,
                actor=user_id or details.get('SubjectUserName', ''),
                host=computer, summary=summary, details=details, severity=severity,
            ))
        except Exception:
            skipped += 1

    source.record_count = len(events)
    return ParsedArtifactResult(source=source, events=events,
                                 skipped_count=skipped, detected_formats=['windows_xml_evtx'])


# --- Syslog text parser ---

_BSD_SYSLOG_RE = re.compile(
    r'^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})'
    r'\s+(?P<host>\S+)\s+(?P<proc>[^:\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$')

_ISO_SYSLOG_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)'
    r'\s+(?P<host>\S+)\s+(?P<msg>.+)$')

_MONTH_MAP = {'jan': 1, 'feb': 2, 'mar': 3, 'apr': 4, 'may': 5, 'jun': 6,
              'jul': 7, 'aug': 8, 'sep': 9, 'oct': 10, 'nov': 11, 'dec': 12}


def parse_syslog_text(text, filename, source_id, sha256, default_tz):
    """Parse BSD syslog and ISO-timestamp syslog lines."""
    events = []
    skipped = 0
    detected_formats = ['syslog_text']
    current_year = datetime.now(timezone.utc).year

    source = EvidenceSource(id=source_id, filename=filename, artifact_type='system_event',
        sha256_hash=sha256, record_count=0, detected_timezone=default_tz,
        ingested_at_utc=datetime.now(timezone.utc).isoformat(), file_size_bytes=len(text.encode()))

    for idx, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue

        raw_ts = host = process = msg = None

        m = _ISO_SYSLOG_RE.match(line)
        if m:
            raw_ts, host, msg = m.group('ts'), m.group('host'), m.group('msg')
        else:
            m2 = _BSD_SYSLOG_RE.match(line)
            if m2:
                month_num = _MONTH_MAP.get(m2.group('month').lower(), 1)
                raw_ts = f"{current_year}-{month_num:02d}-{int(m2.group('day')):02d}T{m2.group('time')}Z"
                host, process, msg = m2.group('host'), m2.group('proc').strip(), m2.group('msg')

        if not raw_ts:
            skipped += 1
            continue

        norm = normalize_timestamp(raw_ts, 'UTC')
        if not norm.valid:
            skipped += 1
            continue

        if process is not None:  # BSD syslog lines carry no zone or year
            norm.timestamp_format = 'Syslog (no zone, assumed UTC)'

        summary = msg or line
        events.append(TimelineEvent(
            id=_make_uid('syslog', idx), source_id=source_id,
            timestamp_utc=norm.timestamp_utc, epoch_ms=norm.epoch_ms,
            raw_timestamp=raw_ts, timestamp_format=norm.format_label,
            conversion_formula=norm.conversion_formula, source_timezone='UTC',
            artifact_type='system_event', source_name=filename,
            event_type='Syslog', event_id=f'SYS-{idx}',
            actor=process or '', host=host or '', summary=summary,
            details={'process': process or '', 'raw_line': line},
            severity=_parse_severity('', summary),
        ))

    source.record_count = len(events)
    return ParsedArtifactResult(source=source, events=events,
                                 skipped_count=skipped, detected_formats=detected_formats)
