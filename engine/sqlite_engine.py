"""
engine/sqlite_engine.py
In-memory SQLite forensic database engine.
Stores evidence sources, timeline events, and tampering findings.
"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone as _tz
from typing import Any, Dict, List, Optional

from forensics_types.forensics import (
    DatabaseStats, EvidenceSource, HistogramBucket,
    QueryResult, TamperingFinding, TimelineEvent, TimelineFilter,
)
from engine.detector import run_anti_forensic_detection


# --- SQL Schema ---

_SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence_sources (
    id TEXT PRIMARY KEY, filename TEXT NOT NULL, artifact_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL, record_count INTEGER DEFAULT 0,
    detected_timezone TEXT DEFAULT 'UTC', ingested_at_utc TEXT NOT NULL,
    file_size_bytes INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id TEXT PRIMARY KEY, source_id TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL, epoch_ms REAL NOT NULL,
    raw_timestamp TEXT NOT NULL, timestamp_format TEXT NOT NULL,
    conversion_formula TEXT NOT NULL, source_timezone TEXT NOT NULL,
    artifact_type TEXT NOT NULL, source_name TEXT NOT NULL,
    event_type TEXT NOT NULL, event_id TEXT NOT NULL,
    sequence_number INTEGER, actor TEXT NOT NULL, host TEXT NOT NULL,
    summary TEXT NOT NULL, details_json TEXT DEFAULT '{}',
    severity TEXT DEFAULT 'info', is_tampered INTEGER DEFAULT 0,
    tampering_rule TEXT, is_bookmarked INTEGER DEFAULT 0,
    analyst_note TEXT DEFAULT '',
    FOREIGN KEY (source_id) REFERENCES evidence_sources(id)
);

CREATE TABLE IF NOT EXISTS tampering_findings (
    id TEXT PRIMARY KEY, rule_code TEXT NOT NULL, category TEXT NOT NULL,
    severity TEXT NOT NULL, title TEXT NOT NULL, explanation TEXT NOT NULL,
    event_id TEXT NOT NULL, timestamp_utc TEXT NOT NULL,
    evidence_excerpt TEXT NOT NULL, recommendation TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_epoch   ON timeline_events (epoch_ms);
CREATE INDEX IF NOT EXISTS idx_source  ON timeline_events (source_id);
CREATE INDEX IF NOT EXISTS idx_type    ON timeline_events (artifact_type);
CREATE INDEX IF NOT EXISTS idx_sev     ON timeline_events (severity);
CREATE INDEX IF NOT EXISTS idx_tamper  ON timeline_events (is_tampered);
CREATE INDEX IF NOT EXISTS idx_bmark   ON timeline_events (is_bookmarked);
"""


class ForensicSqliteEngine:
    """In-memory SQLite forensic database engine."""

    def __init__(self):
        self._conn: Optional[sqlite3.Connection] = None

    def init(self, path=":memory:"):
        """Create the database and tables."""
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def _ensure(self):
        if self._conn is None:
            self.init()
        return self._conn

    # --- Bulk operations ---

    def clear_all(self):
        conn = self._ensure()
        conn.execute("DELETE FROM tampering_findings;")
        conn.execute("DELETE FROM timeline_events;")
        conn.execute("DELETE FROM evidence_sources;")
        conn.commit()

    def insert_sources_and_events(self, sources, events):
        """Insert sources and events, then recompute findings. Returns finding count."""
        conn = self._ensure()
        for src in sources:
            conn.execute(
                "INSERT OR REPLACE INTO evidence_sources VALUES (?,?,?,?,?,?,?,?)",
                (src.id, src.filename, src.artifact_type, src.sha256_hash,
                 src.record_count, src.detected_timezone, src.ingested_at_utc, src.file_size_bytes))
        for ev in events:
            conn.execute(
                "INSERT OR REPLACE INTO timeline_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ev.id, ev.source_id, ev.timestamp_utc, ev.epoch_ms,
                 ev.raw_timestamp, ev.timestamp_format, ev.conversion_formula,
                 ev.source_timezone, ev.artifact_type, ev.source_name,
                 ev.event_type, ev.event_id, ev.sequence_number,
                 ev.actor, ev.host, ev.summary, json.dumps(ev.details),
                 ev.severity, int(ev.is_tampered), ev.tampering_rule,
                 int(ev.is_bookmarked), ev.analyst_note))
        conn.commit()
        return self.recompute_findings()

    # --- Detection ---

    def recompute_findings(self):
        """Clear findings, re-run detection on all events. Returns finding count."""
        conn = self._ensure()
        conn.execute("UPDATE timeline_events SET is_tampered=0, tampering_rule=NULL;")
        conn.execute("DELETE FROM tampering_findings;")

        rows = conn.execute("SELECT * FROM timeline_events ORDER BY epoch_ms ASC;").fetchall()
        events = [self._row_to_event(r) for r in rows]
        output = run_anti_forensic_detection(events)

        for eid, rule in output.tampered_event_rules.items():
            conn.execute("UPDATE timeline_events SET is_tampered=1, tampering_rule=? WHERE id=?;", (rule, eid))
        for f in output.findings:
            conn.execute("INSERT INTO tampering_findings VALUES (?,?,?,?,?,?,?,?,?,?)",
                (f.id, f.rule_code, f.category, f.severity, f.title,
                 f.explanation, f.event_id, f.timestamp_utc, f.evidence_excerpt, f.recommendation))
        conn.commit()
        return len(output.findings)

    # --- Query ---

    def query_timeline(self, filt: TimelineFilter) -> QueryResult:
        conn = self._ensure()
        t0 = time.perf_counter()
        where, params = [], []

        if filt.search:
            term = f"%{filt.search}%"
            where.append("(summary LIKE ? OR actor LIKE ? OR host LIKE ? OR event_id LIKE ?)")
            params.extend([term] * 4)
        if filt.artifact_type and filt.artifact_type != "all":
            where.append("artifact_type = ?"); params.append(filt.artifact_type)
        if filt.severity and filt.severity != "all":
            where.append("severity = ?"); params.append(filt.severity)
        if filt.only_tampered:
            where.append("is_tampered = 1")
        if filt.only_bookmarked:
            where.append("is_bookmarked = 1")
        if filt.start_epoch_ms is not None:
            where.append("epoch_ms >= ?"); params.append(filt.start_epoch_ms)
        if filt.end_epoch_ms is not None:
            where.append("epoch_ms <= ?"); params.append(filt.end_epoch_ms)

        w = ("WHERE " + " AND ".join(where)) if where else ""
        d = "DESC" if filt.sort_order == "desc" else "ASC"
        sql = f"SELECT * FROM timeline_events {w} ORDER BY epoch_ms {d};"

        total = conn.execute(f"SELECT COUNT(*) AS cnt FROM timeline_events {w};", params).fetchone()["cnt"]
        events = [self._row_to_event(r) for r in conn.execute(sql, params).fetchall()]

        return QueryResult(events=events, total_matching=total,
                           query_time_ms=(time.perf_counter() - t0) * 1000, sql_preview=sql)

    # --- Single-event helpers ---

    def get_event_by_id(self, id):
        row = self._ensure().execute("SELECT * FROM timeline_events WHERE id = ?;", (id,)).fetchone()
        return self._row_to_event(row) if row else None

    def toggle_bookmark(self, event_id):
        conn = self._ensure()
        row = conn.execute("SELECT is_bookmarked FROM timeline_events WHERE id = ?;", (event_id,)).fetchone()
        if not row:
            return False
        new = 0 if row["is_bookmarked"] else 1
        conn.execute("UPDATE timeline_events SET is_bookmarked = ? WHERE id = ?;", (new, event_id))
        conn.commit()
        return bool(new)

    def update_analyst_note(self, event_id, note):
        conn = self._ensure()
        conn.execute("UPDATE timeline_events SET analyst_note = ? WHERE id = ?;", (note, event_id))
        conn.commit()

    def delete_source(self, source_id):
        conn = self._ensure()
        conn.execute("DELETE FROM timeline_events WHERE source_id = ?;", (source_id,))
        conn.execute("DELETE FROM evidence_sources WHERE id = ?;", (source_id,))
        conn.commit()
        self.recompute_findings()

    # --- List helpers ---

    def get_sources(self):
        rows = self._ensure().execute("SELECT * FROM evidence_sources ORDER BY ingested_at_utc DESC;").fetchall()
        return [EvidenceSource(id=r["id"], filename=r["filename"], artifact_type=r["artifact_type"],
            sha256_hash=r["sha256_hash"], record_count=r["record_count"],
            detected_timezone=r["detected_timezone"], ingested_at_utc=r["ingested_at_utc"],
            file_size_bytes=r["file_size_bytes"]) for r in rows]

    def get_findings(self):
        rows = self._ensure().execute(
            "SELECT * FROM tampering_findings ORDER BY "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, timestamp_utc ASC;"
        ).fetchall()
        return [TamperingFinding(id=r["id"], rule_code=r["rule_code"], category=r["category"],
            severity=r["severity"], title=r["title"], explanation=r["explanation"],
            event_id=r["event_id"], timestamp_utc=r["timestamp_utc"],
            evidence_excerpt=r["evidence_excerpt"], recommendation=r["recommendation"]) for r in rows]

    # --- Statistics ---

    def get_stats(self):
        conn = self._ensure()
        def _c(sql):
            return conn.execute(sql).fetchone()[0]

        def _ts_at(agg):
            val = conn.execute(f"SELECT {agg}(epoch_ms) FROM timeline_events WHERE epoch_ms > 0;").fetchone()[0]
            if val is None:
                return None
            r = conn.execute("SELECT timestamp_utc FROM timeline_events WHERE epoch_ms = ?;", (val,)).fetchone()
            return r[0] if r else None

        return DatabaseStats(
            total_events=_c("SELECT COUNT(*) FROM timeline_events;"),
            total_sources=_c("SELECT COUNT(*) FROM evidence_sources;"),
            total_findings=_c("SELECT COUNT(*) FROM tampering_findings;"),
            tampered_events=_c("SELECT COUNT(*) FROM timeline_events WHERE is_tampered=1;"),
            bookmarked_events=_c("SELECT COUNT(*) FROM timeline_events WHERE is_bookmarked=1;"),
            critical_events=_c("SELECT COUNT(*) FROM timeline_events WHERE severity='critical';"),
            csv_log_count=_c("SELECT COUNT(*) FROM timeline_events WHERE artifact_type='csv_log';"),
            browser_count=_c("SELECT COUNT(*) FROM timeline_events WHERE artifact_type='browser_artifact';"),
            system_count=_c("SELECT COUNT(*) FROM timeline_events WHERE artifact_type='system_event';"),
            earliest_event_utc=_ts_at("MIN"),
            latest_event_utc=_ts_at("MAX"),
            critical_findings=_c("SELECT COUNT(*) FROM tampering_findings WHERE severity='critical';"),
            warning_findings=_c("SELECT COUNT(*) FROM tampering_findings WHERE severity='warning';"),
        )

    # --- Histogram ---

    def get_histogram_buckets(self, bucket_count=24):
        conn = self._ensure()
        row = conn.execute("SELECT MIN(epoch_ms) AS mn, MAX(epoch_ms) AS mx FROM timeline_events WHERE epoch_ms > 0;").fetchone()
        if not row or row["mn"] is None:
            return []

        mn, mx = row["mn"], row["mx"]
        if mx == mn:
            mx = mn + 1
        width = (mx - mn) / bucket_count

        buckets = []
        for i in range(bucket_count):
            s = mn + i * width
            e = mn + (i + 1) * width
            label = datetime.fromtimestamp(s / 1000, tz=_tz.utc).strftime("%Y-%m-%d %H:%M")
            buckets.append(HistogramBucket(start_ms=int(s), end_ms=int(e), label=label))

        for ev_row in conn.execute("SELECT epoch_ms, artifact_type, severity, is_tampered FROM timeline_events WHERE epoch_ms > 0;"):
            idx = int((ev_row["epoch_ms"] - mn) / width)
            if idx >= bucket_count:
                idx = bucket_count - 1
            b = buckets[idx]
            b.total += 1
            at = ev_row["artifact_type"]
            if at == "csv_log": b.csv_count += 1
            elif at == "browser_artifact": b.browser_count += 1
            elif at == "system_event": b.system_count += 1
            if ev_row["is_tampered"]: b.tampered_count += 1
            if ev_row["severity"] == "critical": b.critical_count += 1
        return buckets

    # --- Row mapping ---

    def _row_to_event(self, row):
        try:
            details = json.loads(row["details_json"] or "{}")
        except (json.JSONDecodeError, TypeError):
            details = {}
        return TimelineEvent(
            id=row["id"], source_id=row["source_id"],
            timestamp_utc=row["timestamp_utc"], epoch_ms=float(row["epoch_ms"]),
            raw_timestamp=row["raw_timestamp"], timestamp_format=row["timestamp_format"],
            conversion_formula=row["conversion_formula"], source_timezone=row["source_timezone"],
            artifact_type=row["artifact_type"], source_name=row["source_name"],
            event_type=row["event_type"], event_id=row["event_id"],
            sequence_number=row["sequence_number"], actor=row["actor"],
            host=row["host"], summary=row["summary"], details=details,
            severity=row["severity"], is_tampered=bool(row["is_tampered"]),
            tampering_rule=row["tampering_rule"],
            is_bookmarked=bool(row["is_bookmarked"]), analyst_note=row["analyst_note"] or "",
        )


# Module-level singleton (ready to use)
forensic_engine = ForensicSqliteEngine()
