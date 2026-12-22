"""
engine/detector.py
Anti-forensic detection engine — detects tampering in forensic timelines.

Rules:
  AF-001: Timestomping ($SI vs $FN drift, keyword match, future-dated)
  AF-002: Log clearing (Event ID 1102/104, wevtutil, etc.)
  AF-003: Sequence inversion (time goes backward despite rising sequence)
  AF-004: Browser wipe / telemetry gap after log clear
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Optional

from forensics_types.forensics import (
    TimelineEvent,
    TamperingFinding,
    DetectionOutput,
    Severity,
    TamperingCategory,
)


# --- Helpers ---

def _parse_utc_ms(ts: str) -> Optional[float]:
    """Parse an ISO-8601 UTC string to milliseconds since epoch."""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.timestamp() * 1000.0
    except Exception:
        return None


def _make_finding(rule_code, category, severity, title, explanation,
                  event, evidence_excerpt, recommendation):
    """Create a TamperingFinding from the given parameters."""
    return TamperingFinding(
        id=str(uuid.uuid4()), rule_code=rule_code, category=category,
        severity=severity, title=title, explanation=explanation,
        event_id=event.id, timestamp_utc=event.timestamp_utc,
        evidence_excerpt=evidence_excerpt, recommendation=recommendation,
    )


# --- Detection Rules ---

def _af001_timestomping(events):
    """AF-001: Detect timestamp manipulation."""
    findings = []
    for event in events:
        text = (event.summary + " " + event.event_type).lower()
        details = event.details or {}

        # Check $SI vs $FN drift
        fn_raw = details.get("fn_timestamp_utc")
        si_raw = details.get("si_timestamp_utc")
        if isinstance(fn_raw, str) and isinstance(si_raw, str):
            fn_ms = _parse_utc_ms(fn_raw)
            si_ms = _parse_utc_ms(si_raw)
            if fn_ms is not None and si_ms is not None and abs(fn_ms - si_ms) > 60_000:
                diff_s = abs(fn_ms - si_ms) / 1000
                findings.append(_make_finding(
                    "AF-001", "timestomping", "critical",
                    "NTFS Timestomping Detected ($SI vs $FN Drift)",
                    f"$SI and $FN timestamps differ by {diff_s:.1f}s — likely Timestomp tool used.",
                    event, f"$SI={si_raw} | $FN={fn_raw} | diff={diff_s:.1f}s",
                    "Cross-reference with $FN timestamps in MFT. Check for Timestomp in process history.",
                ))

        # Keyword / zeroed-subsecond check
        subsecond_zeroed = details.get("subsecond_zeroed") is True
        if "timestomp" in text or "setfiletime" in text or (subsecond_zeroed and "modified" in text):
            findings.append(_make_finding(
                "AF-001", "timestomping", "critical",
                "Timestamp Manipulation Activity",
                "Event references timestamp-manipulation or has zeroed sub-seconds.",
                event, f"summary={event.summary!r}",
                "Inspect process tree for anti-forensic utilities.",
            ))

        # Future-dated check
        future_threshold = time.time() * 1000 + 30 * 86400 * 1000
        if event.epoch_ms > future_threshold:
            findings.append(_make_finding(
                "AF-001", "timestomping", "warning",
                "Future-Dated Timestamp Anomaly",
                "Timestamp is more than 30 days in the future.",
                event, f"epoch_ms={event.epoch_ms}",
                "Verify system clock and NTP sync logs.",
            ))
    return findings


def _af002_log_clearing(events):
    """AF-002: Detect event log clearing."""
    findings = []
    for event in events:
        text = (event.summary + " " + event.event_type).lower()
        eid = str(event.event_id).strip()
        if (eid in ("1102", "104")
            or ("wevtutil" in text and ("cl" in text.split() or "clear-log" in text))
            or "clear-eventlog" in text
            or "audit log was cleared" in text):
            findings.append(_make_finding(
                "AF-002", "log_clearing", "critical",
                "Security/System Event Log Cleared",
                "Windows event log was explicitly cleared — evidence destruction.",
                event, f"event_id={event.event_id} summary={event.summary!r}",
                "Preserve remaining logs. Identify the actor and correlate with logon sessions.",
            ))
    return findings


def _af003_sequence_inversion(events):
    """AF-003: Detect log record sequence inversions."""
    findings = []
    groups: Dict[str, list] = {}
    for event in events:
        if event.sequence_number is not None:
            groups.setdefault(event.source_id, []).append(event)

    for source_id, group in groups.items():
        sorted_group = sorted(group, key=lambda e: e.sequence_number)
        for i in range(1, len(sorted_group)):
            prev, curr = sorted_group[i - 1], sorted_group[i]
            if curr.epoch_ms < prev.epoch_ms - 5000:
                findings.append(_make_finding(
                    "AF-003", "log_clearing", "warning",
                    "Log Record Sequence Inversion",
                    f"Record #{curr.sequence_number} is earlier than #{prev.sequence_number} by >5s.",
                    curr, f"source={source_id} delta={curr.epoch_ms - prev.epoch_ms}ms",
                    "Validate record order in raw log file.",
                ))
    return findings


def _af004_browser_wipe_gap(events, af002_event_ids):
    """AF-004: Detect browser wipes and telemetry gaps after log clears."""
    findings = []
    EPOCH_2026 = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp() * 1000
    sorted_events = sorted(events, key=lambda e: e.epoch_ms)
    wipe_keywords = ("history cleared", "history deleted", "wipe", "vacuum")
    last_clear_event = None

    for event in sorted_events:
        text = (event.summary + " " + event.event_type).lower()

        # Browser wipe
        if event.artifact_type == "browser_artifact" and any(kw in text for kw in wipe_keywords):
            findings.append(_make_finding(
                "AF-004", "telemetry_gap", "warning",
                "Browser History Deletion",
                "Browser history was deleted or database vacuumed.",
                event, f"summary={event.summary!r}",
                "Try SQLite WAL/journal recovery. Check LNK, Prefetch, Volume Shadow Copies.",
            ))

        # Track last log-clear event
        if event.id in af002_event_ids:
            last_clear_event = event
            continue

        # Telemetry gap after log clear
        if (event.artifact_type == "system_event"
            and event.epoch_ms > EPOCH_2026
            and last_clear_event is not None):
            gap_min = (event.epoch_ms - last_clear_event.epoch_ms) / 60_000
            if 20 <= gap_min <= 240:
                findings.append(_make_finding(
                    "AF-004", "telemetry_gap", "warning",
                    f"{int(gap_min)}-Minute Telemetry Blackout After Log Clear",
                    f"{int(gap_min)}-minute gap after log clear — possible audit disabling.",
                    event,
                    f"clear_at={last_clear_event.timestamp_utc} next_at={event.timestamp_utc}",
                    "Review EDR telemetry and network flow logs for the gap window.",
                ))
                last_clear_event = None
    return findings


# --- Main entry point ---

def run_anti_forensic_detection(events: List[TimelineEvent]) -> DetectionOutput:
    """Run all four anti-forensic detection rules."""
    findings = []
    findings.extend(_af001_timestomping(events))

    af002 = _af002_log_clearing(events)
    findings.extend(af002)
    af002_ids = {f.event_id for f in af002}

    findings.extend(_af003_sequence_inversion(events))
    findings.extend(_af004_browser_wipe_gap(events, af002_ids))

    from engine.threats import detect_threats
    findings.extend(detect_threats(events))

    # Sort: critical first, then by time
    sev_order = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: (sev_order.get(f.severity, 9), f.timestamp_utc))

    # Build tampered_event_rules map
    tampered = {}
    for f in findings:
        if f.category != 'threat' and f.event_id not in tampered:
            tampered[f.event_id] = f.rule_code

    return DetectionOutput(findings=findings, tampered_event_rules=tampered)
