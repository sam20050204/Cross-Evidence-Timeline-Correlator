"""
forensics.py – Dataclasses for the DFIR forensics tool.
These define every data structure used across the project.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional


# --- Type aliases ---

ArtifactType = Literal["csv_log", "browser_artifact", "system_event"]
Severity = Literal["info", "warning", "critical"]
TamperingCategory = Literal["timestomping", "log_clearing", "clock_skew", "telemetry_gap"]


# --- Core dataclasses ---


@dataclass
class EvidenceSource:
    """One ingested forensic artifact file."""
    id: str
    filename: str
    artifact_type: ArtifactType
    sha256_hash: str
    record_count: int
    detected_timezone: str
    ingested_at_utc: str
    file_size_bytes: int


@dataclass
class TimelineEvent:
    """A single normalised event on the forensic timeline."""
    id: str
    source_id: str
    timestamp_utc: str
    epoch_ms: int
    raw_timestamp: str
    timestamp_format: str
    conversion_formula: str
    source_timezone: str
    artifact_type: ArtifactType
    source_name: str
    event_type: str
    event_id: str
    actor: str
    host: str
    summary: str
    severity: Severity
    sequence_number: Optional[int] = None
    details: Dict[str, Any] = field(default_factory=dict)
    is_tampered: bool = False
    tampering_rule: Optional[str] = None
    is_bookmarked: bool = False
    analyst_note: str = ""


@dataclass
class TamperingFinding:
    """A detected tampering indicator linked to timeline events."""
    id: str
    rule_code: str
    category: TamperingCategory
    severity: Severity
    title: str
    explanation: str
    event_id: str
    timestamp_utc: str
    evidence_excerpt: str
    recommendation: str


@dataclass
class DetectionOutput:
    """Result returned by the anti-forensic detection engine."""
    findings: List[TamperingFinding] = field(default_factory=list)
    tampered_event_rules: Dict[str, str] = field(default_factory=dict)


@dataclass
class TimelineFilter:
    """Filter / sort state for timeline queries."""
    search: str = ""
    artifact_type: str = "all"
    severity: str = "all"
    only_tampered: bool = False
    only_bookmarked: bool = False
    start_epoch_ms: Optional[int] = None
    end_epoch_ms: Optional[int] = None
    sort_order: Literal["asc", "desc"] = "asc"


@dataclass
class HistogramBucket:
    """One time-bucket in the event-density histogram."""
    start_ms: int
    end_ms: int
    label: str
    total: int = 0
    csv_count: int = 0
    browser_count: int = 0
    system_count: int = 0
    tampered_count: int = 0
    critical_count: int = 0


@dataclass
class DatabaseStats:
    """Aggregate statistics for the forensic database."""
    total_events: int = 0
    total_sources: int = 0
    total_findings: int = 0
    tampered_events: int = 0
    bookmarked_events: int = 0
    critical_events: int = 0
    csv_log_count: int = 0
    browser_count: int = 0
    system_count: int = 0
    earliest_event_utc: Optional[str] = None
    latest_event_utc: Optional[str] = None
    critical_findings: int = 0
    warning_findings: int = 0


@dataclass
class QueryResult:
    """Result returned by a timeline query."""
    events: List[TimelineEvent] = field(default_factory=list)
    total_matching: int = 0
    query_time_ms: float = 0.0
    sql_preview: str = ""


@dataclass
class IngestionSummary:
    """Summary returned after ingesting a forensic artifact file."""
    source: EvidenceSource = None  # type: ignore
    ingested_count: int = 0
    skipped_count: int = 0
    new_findings_count: int = 0
    detected_formats: List[str] = field(default_factory=list)


@dataclass
class ProjectMetadata:
    """Metadata describing the academic/case context."""
    project_title: str = ""
    domain: str = ""
    student_count: int = 0
    module_lead: str = ""
    case_id: str = ""
    case_name: str = ""
    student_names: List[str] = field(default_factory=list)
