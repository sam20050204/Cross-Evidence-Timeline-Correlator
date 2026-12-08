"""
main.py – Simple CLI entry point for the DFIR Forensics Tool.

Usage:
    python main.py <file1> [file2] [file3] ...

Example:
    python main.py evidence.csv browser_history.json events.xml
"""

import sys
import os

# Add project root to path so imports work
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine.parsers import parse_uploaded_artifact
from engine.sqlite_engine import ForensicSqliteEngine


def print_divider():
    print("=" * 60)


def main():
    # Check if user gave any files
    if len(sys.argv) < 2:
        print("DFIR Forensics Tool — Forensic Timeline Analyzer")
        print()
        print("Usage:  python main.py <file1> [file2] [file3] ...")
        print()
        print("Supported formats:")
        print("  - CSV log files (.csv)")
        print("  - JSON / JSONL files (.json, .jsonl)")
        print("  - Windows Event Log XML (.xml, .evtx)")
        print("  - Browser SQLite databases (.sqlite, .db)")
        print("  - Syslog text files (.log, .txt)")
        print()
        print("Example:")
        print("  python main.py evidence.csv browser.json events.xml")
        return

    # Create the forensic database engine
    engine = ForensicSqliteEngine()
    engine.init()
    print("DFIR Forensics Tool")
    print_divider()

    # Step 1: Parse each file
    all_sources = []
    all_events = []

    for filepath in sys.argv[1:]:
        if not os.path.isfile(filepath):
            print(f"[ERROR] File not found: {filepath}")
            continue

        filename = os.path.basename(filepath)
        print(f"\nParsing: {filename}")

        # Read the file
        with open(filepath, "rb") as f:
            file_bytes = f.read()

        # Parse it
        result = parse_uploaded_artifact(filename, file_bytes)

        print(f"  Format detected : {', '.join(result.detected_formats)}")
        print(f"  Events parsed   : {len(result.events)}")
        print(f"  Skipped records : {result.skipped_count}")
        print(f"  SHA-256         : {result.source.sha256_hash[:16]}...")

        all_sources.append(result.source)
        all_events.extend(result.events)

    if not all_events:
        print("\n[WARNING] No events were parsed from any file.")
        return

    # Step 2: Insert into database and run detection
    print_divider()
    print(f"\nTotal events loaded: {len(all_events)}")
    print("Running anti-forensic detection...")

    finding_count = engine.insert_sources_and_events(all_sources, all_events)
    print(f"Tampering findings : {finding_count}")

    # Step 3: Show statistics
    print_divider()
    stats = engine.get_stats()
    print("\n--- DATABASE STATISTICS ---")
    print(f"  Total events      : {stats.total_events}")
    print(f"  Total sources     : {stats.total_sources}")
    print(f"  CSV log events    : {stats.csv_log_count}")
    print(f"  Browser events    : {stats.browser_count}")
    print(f"  System events     : {stats.system_count}")
    print(f"  Critical events   : {stats.critical_events}")
    print(f"  Tampered events   : {stats.tampered_events}")
    print(f"  Earliest event    : {stats.earliest_event_utc or 'N/A'}")
    print(f"  Latest event      : {stats.latest_event_utc or 'N/A'}")

    # Step 4: Show findings
    findings = engine.get_findings()
    if findings:
        print_divider()
        print(f"\n--- TAMPERING FINDINGS ({len(findings)}) ---\n")
        for i, f in enumerate(findings, 1):
            icon = "🔴" if f.severity == "critical" else "🟡"
            print(f"  {i}. {icon} [{f.rule_code}] {f.title}")
            print(f"     Severity : {f.severity}")
            print(f"     Category : {f.category}")
            print(f"     Time     : {f.timestamp_utc}")
            print(f"     Evidence : {f.evidence_excerpt}")
            print(f"     Action   : {f.recommendation}")
            print()
    else:
        print("\n  No tampering detected — all events look clean.")

    print_divider()
    print("Analysis complete.")


if __name__ == "__main__":
    main()

