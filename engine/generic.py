"""Fallback for any file: one event per line (or per readable string in binary files). Also unpacks ZIP/GZ."""
import gzip
import io
import re
import zipfile
from datetime import datetime, timezone

from forensics_types.forensics import EvidenceSource, TimelineEvent
from engine.normalizer import normalize_timestamp

MAX_BYTES = 200 * 1024 * 1024
MAX_LINES = 100_000
STAMP = re.compile(
    r'\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z| ?[+-]\d{2}:?\d{2}| (?:UTC|GMT|IST))?'
    r'|\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?'
    r'|\d{1,2}[/-]\d{1,2}[/-]\d{4} \d{1,2}:\d{2}:\d{2}(?: ?[AP]M)?'
    r'|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d \d{2}:\d{2}:\d{2}'
    r'|(?<![\d.])1[5-9]\d{8}(?:\.\d+|\d{3})?(?!\d)')
EVENT_ID = re.compile(r'\bevent[ _-]?(?:id|code)["\']?\s*[=: ]\s*["\']?(\d{1,5})', re.I)


def expand(name, data, depth=0):
    """Yield (name, bytes) for a file, unpacking gzip and zip up to a size limit."""
    if data[:2] == b'\x1f\x8b':
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
            out = g.read(MAX_BYTES + 1)
        if len(out) > MAX_BYTES:
            raise ValueError('unpacked file is too large')
        yield name[:-3] if name.lower().endswith('.gz') else name, out
    elif data[:4] == b'PK\x03\x04' and depth < 2:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            items = [i for i in z.infolist() if not i.is_dir()]
            if sum(i.file_size for i in items) > MAX_BYTES:
                raise ValueError('unpacked archive is too large')
            for i in items:
                yield from expand(f'{name}/{i.filename}', z.read(i), depth + 1)
    else:
        yield name, data


def _lines(data):
    if data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return data.decode('utf-16', 'replace').splitlines(), False
    if b'\x00' in data[:8000]:
        found = re.findall(rb'[\x20-\x7e]{6,}|(?:[\x20-\x7e]\x00){6,}', data)
        return [f.decode('utf-16-le' if b'\x00' in f else 'ascii', 'replace') for f in found], True
    return data.decode('utf-8', 'replace').splitlines(), False


def _stamp(text):
    raw = text.strip()
    if re.match(r'\d{2}/[A-Za-z]{3}/\d{4}:', raw):
        raw = raw.replace(':', ' ', 1)
    raw = re.sub(r'^(\d{4})/(\d{2})/(\d{2})', r'\1-\2-\3', raw)
    norm = normalize_timestamp(raw, 'UTC')
    if norm.valid and not re.search(r'Z|[+-]\d{2}:?\d{2}$|UTC|GMT|IST|^\d{10}', raw) and 'no zone' not in norm.format_label:
        norm.format_label += ' (no zone, assumed UTC)'
    return norm if norm.valid else None


def parse_generic(data, filename, source_id, sha256):
    lines, binary = _lines(data)
    events, last = [], None
    for n, line in enumerate(lines[:MAX_LINES], 1):
        line = line.strip()
        if not line:
            continue
        m = STAMP.search(line)
        norm = _stamp(m.group(0)) if m else None
        if norm:
            last = norm
            when, ms, label, raw = norm.timestamp_utc, norm.epoch_ms, norm.format_label, m.group(0)
        elif last:
            when, ms, label, raw = last.timestamp_utc, last.epoch_ms, 'Time taken from an earlier line', ''
        else:
            when, ms, label, raw = '1970-01-01T00:00:00.000Z', 0, 'No timestamp', ''
        eid = EVENT_ID.search(line)
        details = {'line_number': n, 'raw_line': line[:4000]}
        if re.search(r'\b(GET|POST|PUT|DELETE|HEAD) /', line):
            details['uri'] = line[:4000]
        events.append(TimelineEvent(
            id=f'{source_id}-{n}', source_id=source_id, timestamp_utc=when, epoch_ms=ms,
            raw_timestamp=raw, timestamp_format=label, conversion_formula='generic line parser',
            source_timezone='UTC', artifact_type='system_event', source_name=filename,
            event_type='Binary string' if binary else 'Log line',
            event_id=eid.group(1) if eid else f'LINE-{n}', actor='', host='', summary=line[:500],
            severity='info', details=details))
    source = EvidenceSource(id=source_id, filename=filename, artifact_type='system_event',
        sha256_hash=sha256, record_count=len(events), detected_timezone='UTC',
        ingested_at_utc=datetime.now(timezone.utc).isoformat(), file_size_bytes=len(data))
    return source, events, max(0, len(lines) - MAX_LINES), 'binary_strings' if binary else 'generic_text'
