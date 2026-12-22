"""
engine/normalizer.py
Timestamp normalizer — handles all forensic timestamp formats
and converts them to UTC ISO-8601 + epoch milliseconds.

Supported formats:
  1. Windows FILETIME (18-digit)
  2. Chrome WebKit    (17-digit)
  3. Firefox PRTime   (16-digit)
  4. Unix milliseconds (13-digit)
  5. Unix seconds      (9–10-digit)
  6. ISO-8601 with Z or offset
  7. Named timezone suffix (IST, EST, etc.)
  8. US-slash date (MM/DD/YYYY)
  9. Naive ISO (no timezone)
  10. Syslog (Nov 18 09:14:22)
  11. dateutil fallback
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Optional

from dateutil import parser as dateutil_parser


# --- Result dataclass ---

@dataclass
class NormalizedTimestamp:
    timestamp_utc: str       # e.g. "2024-05-01T12:00:00.000Z"
    epoch_ms: int
    format_label: str
    conversion_formula: str
    source_timezone: str
    valid: bool


# --- Constants ---

_NAMED_TZ_OFFSETS = {
    "IST": 330, "EST": -300, "EDT": -240,
    "PST": -480, "PDT": -420, "CET": 60,
    "BST": 60, "UTC": 0, "GMT": 0, "Z": 0,
}

_SYSLOG_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


# --- Helpers ---

def _epoch_ms_to_utc_iso(epoch_ms: int) -> str:
    dt = datetime.fromtimestamp(epoch_ms / 1000.0, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _dt_to_result(dt, format_label, conversion_formula, source_timezone):
    utc_dt = dt.astimezone(timezone.utc)
    epoch_ms = int(utc_dt.timestamp() * 1000)
    ts_str = utc_dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc_dt.microsecond // 1000:03d}Z"
    return NormalizedTimestamp(ts_str, epoch_ms, format_label, conversion_formula, source_timezone, True)


def _invalid(raw, reason=""):
    return NormalizedTimestamp("", 0, "unknown", reason or f"Could not parse: {raw!r}", "UTC", False)


def _offset_tz(offset_minutes):
    return timezone(timedelta(minutes=offset_minutes))


# --- Main function ---

def normalize_timestamp(raw: str, default_timezone: str = "UTC") -> NormalizedTimestamp:
    """Parse a raw timestamp string into a NormalizedTimestamp."""
    if not isinstance(raw, str):
        raw = str(raw)
    s = raw.strip()
    if not s:
        return _invalid(raw, "Empty timestamp string")

    # --- Numeric timestamps ---
    if re.match(r"^-?\d+(\.\d+)?$", s):
        try:
            digit_count = len(s.lstrip("-").split(".")[0])

            if digit_count == 18:  # Windows FILETIME
                epoch_ms = int(int(s) / 10_000) - 11_644_473_600_000
                return NormalizedTimestamp(_epoch_ms_to_utc_iso(epoch_ms), epoch_ms,
                    "Windows FILETIME", "int(num)/10000 - epoch_diff", "UTC", True)

            if digit_count == 17:  # Chrome WebKit
                epoch_ms = int(int(s) / 1000) - 11_644_473_600_000
                return NormalizedTimestamp(_epoch_ms_to_utc_iso(epoch_ms), epoch_ms,
                    "Chrome WebKit Timestamp", "int(num)/1000 - epoch_diff", "UTC", True)

            if digit_count == 16:  # Firefox PRTime
                epoch_ms = int(int(s) / 1000)
                return NormalizedTimestamp(_epoch_ms_to_utc_iso(epoch_ms), epoch_ms,
                    "Firefox PRTime", "int(num)/1000", "UTC", True)

            if digit_count == 13:  # Unix ms
                epoch_ms = int(s)
                return NormalizedTimestamp(_epoch_ms_to_utc_iso(epoch_ms), epoch_ms,
                    "Unix Epoch (ms)", "int(num)", "UTC", True)

            if 9 <= digit_count <= 10:  # Unix seconds
                epoch_ms = int(float(s) * 1000)
                return NormalizedTimestamp(_epoch_ms_to_utc_iso(epoch_ms), epoch_ms,
                    "Unix Epoch (s)", "int(float(num)*1000)", "UTC", True)

        except (ValueError, OverflowError, OSError):
            pass

    # --- ISO-8601 with Z or offset ---
    if re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$", s, re.I):
        try:
            dt = dateutil_parser.parse(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return _dt_to_result(dt, "ISO-8601 (UTC/offset)", "dateutil.parser.parse(raw)", str(dt.tzinfo))
        except (ValueError, OverflowError):
            pass

    # --- Named timezone suffix ---
    m = re.match(r"^(.+?)\s+(IST|EST|EDT|PST|PDT|CET|BST|UTC|GMT|Z)\s*$", s, re.I)
    if m:
        offset = _NAMED_TZ_OFFSETS.get(m.group(2).upper(), 0)
        try:
            dt = dateutil_parser.parse(m.group(1).strip())
            dt = dt.replace(tzinfo=_offset_tz(offset))
            return _dt_to_result(dt, f"Named TZ ({m.group(2).upper()})",
                f"Apply {m.group(2).upper()} offset ({offset:+d} min)", m.group(2).upper())
        except (ValueError, OverflowError):
            pass

    # --- US-slash date ---
    m = re.match(
        r"^(\d{1,2})/(\d{1,2})/(\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})"
        r"(?:\s*(AM|PM))?(?:\s*(IST|EST|EDT|PST|PDT|CET|BST|UTC|GMT|Z))?$", s, re.I)
    if m:
        month, day, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
        hour, minute, second = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ampm = (m.group(7) or "").upper()
        tz_name = (m.group(8) or "UTC").upper()
        if ampm == "PM" and hour != 12:
            hour += 12
        elif ampm == "AM" and hour == 12:
            hour = 0
        offset = _NAMED_TZ_OFFSETS.get(tz_name, 0)
        try:
            dt = datetime(year, month, day, hour, minute, second, tzinfo=_offset_tz(offset))
            return _dt_to_result(dt, "US Slash Date" if m.group(8) else "US Slash Date (no zone, assumed UTC)",
                f"MM/DD/YYYY with {tz_name} ({offset:+d} min)", tz_name)
        except (ValueError, OverflowError):
            pass

    # --- Naive ISO ---
    if re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?$", s):
        offset = _NAMED_TZ_OFFSETS.get(default_timezone.upper(), 0)
        try:
            dt = dateutil_parser.parse(s)
            dt = dt.replace(tzinfo=_offset_tz(offset))
            return _dt_to_result(dt, "Naive ISO (no zone, assumed UTC)",
                f"Parse as ISO, apply {default_timezone} ({offset:+d} min)", default_timezone)
        except (ValueError, OverflowError):
            pass

    # --- Syslog ---
    m = re.match(r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", s)
    if m:
        month_num = _SYSLOG_MONTHS.get(m.group(1).capitalize())
        if month_num:
            year = datetime.now(tz=timezone.utc).year
            try:
                dt = datetime(year, month_num, int(m.group(2)),
                    int(m.group(3)), int(m.group(4)), int(m.group(5)), tzinfo=timezone.utc)
                return _dt_to_result(dt, "Syslog (no zone, assumed UTC)", f"Syslog with year {year}, UTC", "UTC")
            except (ValueError, OverflowError):
                pass

    # --- dateutil fallback ---
    try:
        offset = _NAMED_TZ_OFFSETS.get(default_timezone.upper(), 0)
        dt = dateutil_parser.parse(s)
        label = "dateutil fallback"
        if dt.tzinfo is None:
            label += " (no zone, assumed UTC)"
            dt = dt.replace(tzinfo=_offset_tz(offset))
        return _dt_to_result(dt, label, "dateutil.parser.parse(raw) [fallback]", str(dt.tzinfo))
    except (ValueError, OverflowError, dateutil_parser.ParserError):
        pass

    return _invalid(raw)
