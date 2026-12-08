# DFIR Forensics Tool — Python

A simple **Digital Forensics & Incident Response (DFIR)** tool that:
1. **Parses** forensic artifact files (CSV, JSON, XML, SQLite, Syslog)
2. **Normalizes** timestamps from 11 different formats to UTC
3. **Detects** anti-forensic tampering (timestomping, log clearing, etc.)
4. **Stores** everything in an in-memory SQLite database
5. **Reports** findings with severity and recommendations

---

## Project Structure

```
forensics_python/
├── main.py                  # Entry point — run this file
├── requirements.txt         # Python dependencies
├── README.md                # This file
├── test_project.py          # Unit tests
├── forensics_types/         # Data models (dataclasses)
│   ├── __init__.py
│   └── forensics.py         # All dataclass definitions
└── engine/                  # Core engine modules
    ├── __init__.py
    ├── normalizer.py         # Timestamp normalization
    ├── parsers.py            # File format parsers
    ├── detector.py           # Anti-forensic detection rules
    └── sqlite_engine.py      # In-memory SQLite database
```

---

## Setup (3 steps)

```bash
# 1. Make sure you have Python 3.9+
python --version

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the tool
python main.py <your_file.csv>
```

---

## Usage Examples

```bash
# Analyze a single CSV log file
python main.py evidence.csv

# Analyze multiple files at once
python main.py logs.csv browser.json events.xml

# Analyze a browser SQLite database
python main.py History.sqlite
```

---

## Supported File Formats

| Format | Extensions | What It Parses |
|--------|-----------|----------------|
| CSV | `.csv` | Log files with timestamp columns |
| JSON/JSONL | `.json`, `.jsonl` | Structured event data |
| Windows XML | `.xml`, `.evtx` | Windows Event Log exports |
| SQLite | `.sqlite`, `.db` | Chrome/Firefox browser history |
| Syslog | `.log`, `.txt` | BSD and ISO syslog lines |

---

## Timestamp Formats Supported

The normalizer can handle these forensic timestamp formats:

1. Windows FILETIME (18-digit)
2. Chrome WebKit timestamp (17-digit)
3. Firefox PRTime (16-digit)
4. Unix milliseconds (13-digit)
5. Unix seconds (9–10-digit)
6. ISO-8601 with timezone
7. Named timezone suffix (IST, EST, PST, etc.)
8. US-slash date (MM/DD/YYYY)
9. Naive ISO (no timezone)
10. Syslog format (Nov 18 09:14:22)
11. dateutil fallback

---

## Detection Rules

| Rule | Name | What It Detects |
|------|------|-----------------|
| AF-001 | Timestomping | $SI vs $FN drift, SetFileTime, future-dated events |
| AF-002 | Log Clearing | Event ID 1102/104, wevtutil, Clear-EventLog |
| AF-003 | Sequence Inversion | Log records out of time order |
| AF-004 | Telemetry Gap | Browser wipes, gaps after log clears |

---

## Running Tests

```bash
python -m pytest test_project.py -v
```

---

## For Students

This project is a good example of:
- **Python dataclasses** for structured data
- **SQLite** for in-memory databases
- **Regular expressions** for parsing
- **Modular design** with separate engine components
- **CLI tool** development with `sys.argv`

