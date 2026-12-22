"""Threat alerts: suspicious Windows Event IDs, web attack signatures, brute force."""
import re
import uuid
from collections import defaultdict
from urllib.parse import unquote_plus
from forensics_types.forensics import TamperingFinding

# id: (severity, title)
EVENT_IDS = {
    '4625': ('warning', 'Failed logon'), '4648': ('warning', 'Logon with explicit credentials'),
    '4672': ('info', 'Special privileges assigned'), '4688': ('info', 'Process created'),
    '4697': ('critical', 'Service installed'), '7045': ('critical', 'New service installed'),
    '4698': ('critical', 'Scheduled task created'), '4702': ('warning', 'Scheduled task updated'),
    '4719': ('critical', 'Audit policy changed'), '4720': ('critical', 'User account created'),
    '4724': ('warning', 'Password reset attempt'), '4726': ('warning', 'User account deleted'),
    '4728': ('critical', 'Member added to global group'), '4732': ('critical', 'Member added to local group'),
    '4756': ('critical', 'Member added to universal group'), '4740': ('warning', 'Account locked out'),
    '4771': ('warning', 'Kerberos pre-authentication failed'), '4776': ('info', 'NTLM credential validation'),
    '1102': ('critical', 'Security log cleared'), '104': ('critical', 'System log cleared'),
    '4104': ('warning', 'PowerShell script block'), '5001': ('critical', 'Defender real-time protection off'),
    '1116': ('critical', 'Defender detected malware'),
}
SYSMON_IDS = {'1': ('info', 'Sysmon process created'), '8': ('critical', 'Remote thread injection'),
              '10': ('warning', 'Process memory access')}

WEB_RULES = [
    ('WEB-SQLI', 'SQL injection', r"union\s+(all\s+)?select|\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d|sleep\(\d|information_schema|'\s*(or|and)\s+'"),
    ('WEB-XSS', 'Cross-site scripting', r"<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*(img|svg|iframe)\b[^>]*="),
    ('WEB-TRAV', 'Directory traversal', r"\.\./|\.\.\\|/etc/passwd|boot\.ini|win\.ini|file=/(etc|var)/"),
    ('WEB-CMDI', 'Command injection', r"(;|\||&&|`|\$\()\s*(cat|ls|id|whoami|uname|wget|curl|nc|ping|bash|cmd)\b"),
    ('WEB-XXE', 'XML external entity', r"<!entity|<!doctype[^>]*\[|/xxe/"),
]
WEB_RULES = [(c, t, re.compile(p, re.I)) for c, t, p in WEB_RULES]


def _finding(code, severity, title, event, why, advice):
    return TamperingFinding(id=str(uuid.uuid4()), rule_code=code, category='threat', severity=severity,
        title=title, explanation=why, event_id=event.id, timestamp_utc=event.timestamp_utc,
        evidence_excerpt=f'[{event.source_name}] {event.actor} {event.summary}'[:300], recommendation=advice)


def detect_threats(events):
    out, attempts = [], defaultdict(list)
    for e in events:
        d = e.details or {}
        if 'uri' in d:
            blob = unquote_plus(unquote_plus(f"{d['uri']} {d.get('body', '')}"))
            for code, title, rx in WEB_RULES:
                if rx.search(blob):
                    out.append(_finding(code, 'critical', f'{title} attempt', e, 'Request matches an attack signature.',
                        'Check the response status and size, then review other requests from this IP.'))
            if d.get('method') == 'POST' and re.search(r'login|signin|auth', d['uri'], re.I):
                attempts[(e.source_id, e.actor)].append(e)
        elif e.artifact_type != 'csv_log' or e.source_name.lower().endswith('.csv'):
            eid = str(e.event_id)
            table = SYSMON_IDS if 'sysmon' in e.event_type.lower() else EVENT_IDS
            if eid in table and table[eid][0] != 'info':
                sev, title = table[eid]
                out.append(_finding(f'EID-{eid}', sev, title, e, f'Event ID {eid} is commonly seen in attacks.',
                    'Confirm the account and host were expected to do this.'))
            if eid in ('4625', '4771'):
                who = d.get('TargetUserName') or d.get('IpAddress') or e.actor
                attempts[(e.source_id, who)].append(e)
    for (_, who), group in attempts.items():
        group.sort(key=lambda e: e.epoch_ms)
        start = 0
        for i, e in enumerate(group):
            while e.epoch_ms - group[start].epoch_ms > 300_000:
                start += 1
            if i - start + 1 >= 5:
                out.append(_finding('BRUTE-FORCE', 'critical', f'Possible brute force: {who}', e,
                    f'At least 5 login attempts within 5 minutes ({len(group)} in total).',
                    'Look for a successful login after these attempts.'))
                break
    return out
