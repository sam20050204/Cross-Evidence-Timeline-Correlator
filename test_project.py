"""
test_project.py — Basic tests for the DFIR Forensics Tool.
Run with:  python -m pytest test_project.py -v
"""

import sys
import os
import json

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from forensics_types.forensics import (
    EvidenceSource, TimelineEvent, TamperingFinding,
    DetectionOutput, TimelineFilter, DatabaseStats, QueryResult,
)
from engine.normalizer import normalize_timestamp
from engine.detector import run_anti_forensic_detection
from engine.parsers import parse_uploaded_artifact, compute_sha256_hex
from engine.sqlite_engine import ForensicSqliteEngine


# ===========================
# Test 1: Dataclasses exist
# ===========================

def test_dataclasses_can_be_created():
    """Check that all dataclasses can be instantiated."""
    source = EvidenceSource(
        id="s1", filename="test.csv", artifact_type="csv_log",
        sha256_hash="abc123", record_count=10, detected_timezone="UTC",
        ingested_at_utc="2024-01-01T00:00:00Z", file_size_bytes=100,
    )
    assert source.filename == "test.csv"

    output = DetectionOutput()
    assert output.findings == []
    assert output.tampered_event_rules == {}

    result = QueryResult()
    assert result.total_matching == 0

    stats = DatabaseStats()
    assert stats.total_events == 0
    print("PASS: All dataclasses created successfully")


# ================================
# Test 2: Timestamp normalization
# ================================

def test_normalize_unix_seconds():
    """Test parsing a Unix epoch timestamp (seconds)."""
    result = normalize_timestamp("1714564800")
    assert result.valid is True
    assert result.format_label == "Unix Epoch (s)"
    assert "2024" in result.timestamp_utc
    print(f"PASS: Unix seconds -> {result.timestamp_utc}")


def test_normalize_unix_milliseconds():
    """Test parsing a Unix epoch timestamp (milliseconds)."""
    result = normalize_timestamp("1714564800000")
    assert result.valid is True
    assert result.format_label == "Unix Epoch (ms)"
    print(f"PASS: Unix ms -> {result.timestamp_utc}")


def test_normalize_iso8601():
    """Test parsing an ISO-8601 timestamp."""
    result = normalize_timestamp("2024-05-01T12:00:00Z")
    assert result.valid is True
    assert "2024-05-01" in result.timestamp_utc
    print(f"PASS: ISO-8601 -> {result.timestamp_utc}")


def test_normalize_named_tz():
    """Test parsing a timestamp with named timezone."""
    result = normalize_timestamp("2024-05-01 17:30:00 IST")
    assert result.valid is True
    assert result.source_timezone == "IST"
    print(f"PASS: Named TZ (IST) -> {result.timestamp_utc}")


def test_normalize_syslog():
    """Test parsing a syslog-format timestamp."""
    result = normalize_timestamp("Nov 18 09:14:22")
    assert result.valid is True
    assert result.format_label == "Syslog (no zone, assumed UTC)"
    print(f"PASS: Syslog -> {result.timestamp_utc}")


def test_normalize_invalid():
    """Test that garbage input returns valid=False."""
    result = normalize_timestamp("not-a-timestamp-xyz")
    assert result.valid is False
    print("PASS: Invalid timestamp correctly rejected")


# ===========================
# Test 3: CSV parsing
# ===========================

def test_parse_csv():
    """Test parsing a simple CSV file."""
    csv_text = (
        "timestamp,event_type,severity,summary\n"
        "2024-05-01T12:00:00Z,Login,info,User logged in\n"
        "2024-05-01T13:00:00Z,Logout,info,User logged out\n"
    )
    result = parse_uploaded_artifact("test.csv", csv_text.encode())
    assert len(result.events) == 2
    assert result.events[0].event_type == "Login"
    assert result.events[1].summary == "User logged out"
    print(f"PASS: CSV parsed {len(result.events)} events")


# ===========================
# Test 4: JSON parsing
# ===========================

def test_parse_json():
    """Test parsing a JSON file with events."""
    data = [
        {"timestamp": "2024-05-01T10:00:00Z", "summary": "Process started", "severity": "info"},
        {"timestamp": "2024-05-01T11:00:00Z", "summary": "File deleted", "severity": "warning"},
    ]
    result = parse_uploaded_artifact("events.json", json.dumps(data).encode())
    assert len(result.events) == 2
    assert result.events[1].summary == "File deleted"
    print(f"PASS: JSON parsed {len(result.events)} events")


# ===========================
# Test 5: Anti-forensic detection
# ===========================

def test_detect_log_clearing():
    """Test that Event ID 1102 triggers AF-002 (log clearing)."""
    event = TimelineEvent(
        id="e1", source_id="s1", timestamp_utc="2024-05-01T12:00:00Z",
        epoch_ms=1714564800000, raw_timestamp="2024-05-01T12:00:00Z",
        timestamp_format="ISO-8601", conversion_formula="direct",
        source_timezone="UTC", artifact_type="system_event",
        source_name="test.xml", event_type="Security",
        event_id="1102", actor="admin", host="PC-01",
        summary="The audit log was cleared", severity="critical",
    )
    output = run_anti_forensic_detection([event])
    assert len(output.findings) > 0
    assert output.findings[0].rule_code == "AF-002"
    print(f"PASS: AF-002 detected ({output.findings[0].title})")


def test_no_false_positives():
    """Test that normal events don't trigger false positives."""
    event = TimelineEvent(
        id="e2", source_id="s1", timestamp_utc="2024-05-01T12:00:00Z",
        epoch_ms=1714564800000, raw_timestamp="2024-05-01T12:00:00Z",
        timestamp_format="ISO-8601", conversion_formula="direct",
        source_timezone="UTC", artifact_type="system_event",
        source_name="test.xml", event_type="Application",
        event_id="1000", actor="system", host="PC-01",
        summary="Application started successfully", severity="info",
    )
    output = run_anti_forensic_detection([event])
    assert len(output.findings) == 0
    print("PASS: No false positives on normal event")


# ===========================
# Test 6: SQLite engine
# ===========================

def test_sqlite_engine():
    """Test the full pipeline: insert events, query, get stats."""
    engine = ForensicSqliteEngine()
    engine.init()

    source = EvidenceSource(
        id="s1", filename="test.csv", artifact_type="csv_log",
        sha256_hash="abc", record_count=2, detected_timezone="UTC",
        ingested_at_utc="2024-05-01T00:00:00Z", file_size_bytes=100,
    )
    events = [
        TimelineEvent(
            id="e1", source_id="s1", timestamp_utc="2024-05-01T10:00:00Z",
            epoch_ms=1714557600000, raw_timestamp="2024-05-01T10:00:00Z",
            timestamp_format="ISO", conversion_formula="direct",
            source_timezone="UTC", artifact_type="csv_log",
            source_name="test.csv", event_type="Login", event_id="1",
            actor="alice", host="PC-01", summary="User login", severity="info",
        ),
        TimelineEvent(
            id="e2", source_id="s1", timestamp_utc="2024-05-01T11:00:00Z",
            epoch_ms=1714561200000, raw_timestamp="2024-05-01T11:00:00Z",
            timestamp_format="ISO", conversion_formula="direct",
            source_timezone="UTC", artifact_type="csv_log",
            source_name="test.csv", event_type="Logout", event_id="2",
            actor="alice", host="PC-01", summary="User logout", severity="info",
        ),
    ]

    engine.insert_sources_and_events([source], events)

    # Test stats
    stats = engine.get_stats()
    assert stats.total_events == 2
    assert stats.total_sources == 1

    # Test query
    result = engine.query_timeline(TimelineFilter())
    assert result.total_matching == 2

    # Test filtered query
    result2 = engine.query_timeline(TimelineFilter(search="login"))
    assert result2.total_matching == 1

    # Test bookmark
    engine.toggle_bookmark("e1")
    ev = engine.get_event_by_id("e1")
    assert ev.is_bookmarked is True

    # Test analyst note
    engine.update_analyst_note("e1", "Suspicious activity")
    ev = engine.get_event_by_id("e1")
    assert ev.analyst_note == "Suspicious activity"

    print("PASS: SQLite engine — insert, query, bookmark, notes all working")


# ===========================
# Test 7: SHA-256 hashing
# ===========================

def test_sha256():
    """Test SHA-256 hash computation."""
    h = compute_sha256_hex(b"hello world")
    assert len(h) == 64
    assert h.startswith("b94d27")
    print(f"PASS: SHA-256 = {h[:16]}...")


# ===========================
# Run all tests
# ===========================

if __name__ == "__main__":
    print("=" * 50)
    print("Running DFIR Forensics Tool Tests")
    print("=" * 50)
    print()

    tests = [
        test_dataclasses_can_be_created,
        test_normalize_unix_seconds,
        test_normalize_unix_milliseconds,
        test_normalize_iso8601,
        test_normalize_named_tz,
        test_normalize_syslog,
        test_normalize_invalid,
        test_parse_csv,
        test_parse_json,
        test_detect_log_clearing,
        test_no_false_positives,
        test_sqlite_engine,
        test_sha256,
    ]

    passed = 0
    failed = 0
    for test_fn in tests:
        try:
            test_fn()
            passed += 1
        except Exception as e:
            print(f"FAIL: {test_fn.__name__} — {e}")
            failed += 1

    print()
    print("=" * 50)
    print(f"Results: {passed} passed, {failed} failed, {passed + failed} total")
    print("=" * 50)

