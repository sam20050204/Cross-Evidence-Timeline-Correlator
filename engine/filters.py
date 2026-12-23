"""Shared filtering for the dashboard, report and CSV export."""
from engine.timezones import to_utc_minute


def parse_ids(raw):
    """'4625, 4720 4728-4732' -> set of ID strings."""
    ids = set()
    for token in (raw or '').replace(',', ' ').split():
        a, dash, b = token.partition('-')
        if dash and a.isdigit() and b.isdigit() and 0 <= int(b) - int(a) <= 10000:
            ids.update(str(i) for i in range(int(a), int(b) + 1))
        else:
            ids.add(token.upper())
    return ids


def flag_map(findings):
    """event id -> worst severity and the titles of its findings."""
    flags = {}
    for f in findings:
        flag = flags.setdefault(f.event_id, {"severity": "warning", "titles": []})
        if f.severity == "critical":
            flag["severity"] = "critical"
        if f.title not in flag["titles"]:
            flag["titles"].append(f.title)
    return flags


def apply_filters(events, findings, args):
    ids = parse_ids(args.get('event_ids'))
    q = args.get('q', '').strip().lower()
    sev, src = args.get('severity', ''), args.get('source', '')
    start = to_utc_minute(args.get('start', ''), args.get('tz'))
    end = to_utc_minute(args.get('end', ''), args.get('tz'))
    flagged = {f.event_id for f in findings}

    def keep(e):
        return ((not ids or e.event_id.upper() in ids)
                and (not sev or e.severity == sev)
                and (not src or e.source_name == src)
                and (not start or e.timestamp_utc[:16] >= start)
                and (not end or e.timestamp_utc[:16] <= end)
                and (not args.get('alerts_only') or e.id in flagged)
                and (not args.get('bookmarked') or e.is_bookmarked)
                and (not q or q in f'{e.summary} {e.actor} {e.host} {e.details}'.lower()))

    events = [e for e in events if keep(e)]
    if any(args.get(k) for k in ('event_ids', 'q', 'severity', 'source', 'start', 'end', 'alerts_only', 'bookmarked')):
        shown = {e.id for e in events}
        findings = [f for f in findings if f.event_id in shown]
    return events, findings
