"""Parsers for binary EVTX, Apache/Nginx, IIS (W3C) and ModSecurity audit logs."""
import re
from datetime import datetime, timezone
from forensics_types.forensics import EvidenceSource, TimelineEvent

APACHE_RE = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\S+)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')
MODSEC_RE = re.compile(r'^--([0-9a-fA-F]+)-([A-Z])--\s*$')


def detect(data, text):
    if data[:7] == b'ElfFile':
        return 'evtx'
    head = text[:20000].splitlines()
    if any(MODSEC_RE.match(l) for l in head[:50]):
        return 'modsecurity'
    if any(l.startswith('#Fields:') for l in head[:20]):
        return 'iis'
    if any(APACHE_RE.match(l) for l in head[:20]):
        return 'apache'
    return None


def evtx_to_xml(data):
    """Return (xml_text, unreadable_record_count)."""
    import io, tempfile, os
    from Evtx.Evtx import Evtx
    fd, path = tempfile.mkstemp(suffix='.evtx')
    os.write(fd, data)
    os.close(fd)
    out, bad = io.StringIO(), 0
    try:
        with Evtx(path) as log:
            for record in log.records():
                try:
                    xml = record.xml()
                    xml = re.sub(r'<\?xml[^>]*\?>', '', xml)
                    out.write(re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', xml))
                except Exception:
                    bad += 1
    finally:
        os.unlink(path)
    return f'<Events>{out.getvalue()}</Events>', bad


def _event(n, source, when, client, method, uri, status, extra):
    when = when.astimezone(timezone.utc)
    code = int(status) if str(status).isdigit() else 0
    return TimelineEvent(
        id=f'{source.id}-{n}', source_id=source.id,
        timestamp_utc=when.strftime('%Y-%m-%dT%H:%M:%S.000Z'),
        epoch_ms=int(when.timestamp() * 1000), raw_timestamp=extra.pop('raw_ts'),
        timestamp_format=extra.pop('fmt'), conversion_formula='convert log offset to UTC',
        source_timezone='UTC', artifact_type='csv_log', source_name=source.filename,
        event_type='Web Request', event_id=str(code or 'WEB'), actor=client, host=extra.get('server', ''),
        summary=f'{method} {uri} -> {status}',
        severity='warning' if code >= 500 or code in (401, 403) else 'info',
        details={'client_ip': client, 'method': method, 'uri': uri, 'status': code, **extra})


def parse_web(kind, text, source):
    events, skipped = [], 0
    if kind == 'apache':
        for line in text.splitlines():
            m = APACHE_RE.match(line)
            try:
                ip, user, ts, req, status, size, ref, agent = m.groups()
                when = datetime.strptime(ts, '%d/%b/%Y:%H:%M:%S %z')
            except (AttributeError, ValueError):
                skipped += bool(line.strip())
                continue
            parts = req.split(' ')
            method, uri = (parts[0], ' '.join(parts[1:-1]) or parts[-1]) if len(parts) > 1 else ('', req)
            events.append(_event(len(events), source, when, ip, method, uri, status,
                dict(raw_ts=ts, fmt='Apache CLF', user=user, referer=ref or '', user_agent=agent or '')))
    elif kind == 'iis':
        fields = []
        for line in text.splitlines():
            if line.startswith('#Fields:'):
                fields = line.split()[1:]
                continue
            if line.startswith('#') or not line.strip():
                continue
            row = dict(zip(fields, line.split()))
            try:
                ts = f"{row['date']} {row['time']}"
                when = datetime.strptime(ts, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
            except (KeyError, ValueError):
                skipped += 1
                continue
            query = row.get('cs-uri-query', '-')
            uri = row.get('cs-uri-stem', '') + ('' if query == '-' else '?' + query)
            events.append(_event(len(events), source, when, row.get('c-ip', ''), row.get('cs-method', ''), uri,
                row.get('sc-status', ''), dict(raw_ts=ts, fmt='IIS W3C', server=row.get('s-ip', ''),
                user=row.get('cs-username', ''), user_agent=row.get('cs(User-Agent)', ''), referer=row.get('cs(Referer)', ''))))
    else:  # modsecurity: one transaction = sections A..Z sharing an id
        txns, order, current = {}, [], None
        for line in text.splitlines():
            m = MODSEC_RE.match(line)
            if m:
                key, part = m.groups()
                if part == 'A' or not order:
                    txns = {}
                    order.append(txns)
                current = txns.setdefault(part, [])
            elif current is not None:
                current.append(line)
        for t in order:
            try:
                a = next(l for l in t['A'] if l.startswith('['))
                ts = a[1:a.index(']')]
                when = datetime.strptime(ts.replace(' --', ' -').replace(' ++', ' +'), '%d/%b/%Y:%H:%M:%S %z')
                client = a[a.index(']') + 1:].split()[1]
            except (KeyError, StopIteration, ValueError, IndexError):
                skipped += 1
                continue
            req = [l for l in t.get('B', []) if l.strip()]
            parts = req[0].split() if req else []
            method, uri = (parts[0], parts[1]) if len(parts) > 1 else ('', '')
            status = next((l.split()[1] for l in t.get('F', []) if l.startswith('HTTP/')), '')
            agent = next((l.split(':', 1)[1].strip() for l in req if l.lower().startswith('user-agent:')), '')
            events.append(_event(len(events), source, when, client, method, uri, status,
                dict(raw_ts=ts, fmt='ModSecurity audit', user_agent=agent,
                     body='\n'.join(t.get('C', []))[:2000], modsec='\n'.join(t.get('H', []))[:2000])))
    return events, skipped
