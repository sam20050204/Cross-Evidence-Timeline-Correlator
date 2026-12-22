"""Display timezones. Events are stored in UTC and converted only when shown."""
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

ZONES = {'UTC': 'UTC', 'Asia/Kolkata': 'India (IST)', 'America/New_York': 'US Eastern',
         'America/Los_Angeles': 'US Pacific', 'Europe/London': 'UK', 'Europe/Berlin': 'Central Europe',
         'Asia/Dubai': 'Gulf', 'Asia/Singapore': 'Singapore', 'Asia/Tokyo': 'Japan', 'Australia/Sydney': 'Sydney'}


def pick(name):
    return name if name in ZONES else 'UTC'


def to_zone(utc_text, name):
    """'2026-01-01T00:00:00.000Z' -> '2026-01-01 05:30:00 +0530'."""
    if not utc_text:
        return 'N/A'
    if utc_text.startswith('1970-01-01T00:00:00'):
        return 'No timestamp'
    when = datetime.fromisoformat(utc_text.replace('Z', '+00:00'))
    return when.astimezone(ZoneInfo(pick(name))).strftime('%Y-%m-%d %H:%M:%S %z')


def to_utc_minute(local_text, name):
    """Filter box value in the chosen zone -> 'YYYY-MM-DDTHH:MM' in UTC."""
    try:
        when = datetime.fromisoformat(local_text).replace(tzinfo=ZoneInfo(pick(name)))
    except ValueError:
        return ''
    return when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M')
