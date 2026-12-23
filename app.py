"""
app.py — Flask Web Dashboard for the DFIR Forensics Tool.

Run:   python app.py
Open:  http://localhost:5000
"""

import sys
import os
import json
import csv
import io
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import Flask, Response, abort, render_template, request, redirect, url_for, send_file, flash
from engine.filters import apply_filters, flag_map
from engine.threats import EVENT_IDS
from engine.generic import expand
from engine.timezones import ZONES, pick, to_zone
from engine.parsers import parse_uploaded_artifact
from engine.sqlite_engine import ForensicSqliteEngine
from forensics_types.forensics import TimelineFilter

app = Flask(__name__)
app.secret_key = os.environ.get("DFIR_SECRET") or os.urandom(32)

# Global engine instance (single-user tool)
engine = ForensicSqliteEngine()
engine.init(os.environ.get("DFIR_DB", "case.db"))

# Track uploaded file info
upload_history = []


@app.before_request
def block_cross_site_posts():
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin and origin.split("//")[-1] != request.host:
        abort(403)


@app.route("/event/<event_id>", methods=["GET", "POST"])
def event_detail(event_id):
    """Every field of one event, with bookmark and analyst note."""
    event = engine.get_event_by_id(event_id)
    if not event:
        abort(404)
    if request.method == "POST":
        if request.form.get("action") == "bookmark":
            engine.toggle_bookmark(event_id)
        else:
            engine.update_analyst_note(event_id, request.form.get("note", "").strip())
            flash("Note saved.", "success")
        return redirect(url_for("event_detail", event_id=event_id))
    findings = [f for f in engine.get_findings() if f.event_id == event_id]
    return render_template("event.html", e=event, findings=findings)


@app.context_processor
def timezone_helpers():
    tz = pick(request.args.get("tz"))
    return {"tz": tz, "zones": ZONES, "local": lambda value: to_zone(value, tz)}


@app.route("/")
def index():
    """Upload page — user drops files here."""
    return render_template("upload.html")


@app.route("/upload", methods=["POST"])
def upload_files():
    """Handle file uploads, parse them, and redirect to dashboard."""
    files = request.files.getlist("files")
    if not files or all(f.filename == "" for f in files):
        flash("Please select at least one file.", "error")
        return redirect(url_for("index"))

    timezone_setting = "UTC"  # used only when a timestamp states no zone

    for f in files:
        if f.filename == "":
            continue
        try:
            for name, file_bytes in expand(f.filename, f.read()):
                result = parse_uploaded_artifact(name, file_bytes, timezone_setting)
                engine.insert_sources_and_events([result.source], result.events)
                upload_history.append({
                    "filename": name,
                    "events": len(result.events),
                    "skipped": result.skipped_count,
                    "formats": ", ".join(result.detected_formats),
                    "sha256": result.source.sha256_hash[:16] + "...",
                    "time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                })
                if result.skipped_count:
                    flash(f"{name}: {result.skipped_count} records or lines were not read.", "error")
        except Exception as error:
            flash(f"Could not open {f.filename}: {error}", "error")

    flash(f"Successfully uploaded and analyzed {len([f for f in files if f.filename])} file(s).", "success")
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    """Main dashboard — stats, charts, findings, timeline."""
    stats = engine.get_stats()
    zone = pick(request.args.get("tz"))
    findings = engine.get_findings()
    sources = engine.get_sources()
    histogram = engine.get_histogram_buckets(24)

    # Get recent events for the timeline table
    result = engine.query_timeline(TimelineFilter(sort_order="desc"))
    matched, findings = apply_filters(result.events, findings, request.args)
    pages = max(1, (len(matched) + 199) // 200)
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    events = matched[(page - 1) * 200:page * 200]
    alerts = {}
    for x in findings:
        a = alerts.setdefault((x.rule_code, x.title), {"code": x.rule_code, "title": x.title, "severity": x.severity, "count": 0})
        a["count"] += 1

    # Prepare chart data
    histogram_labels = [to_zone(datetime.fromtimestamp(b.start_ms / 1000, timezone.utc).isoformat(), zone)[:16] for b in histogram]
    histogram_data = [b.total for b in histogram]
    histogram_tampered = [b.tampered_count for b in histogram]
    histogram_critical = [b.critical_count for b in histogram]

    return render_template("dashboard.html",
        stats=stats, findings=findings, sources=sources,
        events=events, upload_history=upload_history, matched=len(matched), flags=flag_map(findings), assumed=sum("no zone" in e.timestamp_format for e in result.events), page=page, pages=pages,
        args={k: v for k, v in request.args.items() if k != "page"},
        alerts=sorted(alerts.values(), key=lambda a: (a["severity"] != "critical", -a["count"])), known_ids=EVENT_IDS,
        hist_labels=json.dumps(histogram_labels),
        hist_data=json.dumps(histogram_data),
        hist_tampered=json.dumps(histogram_tampered),
        hist_critical=json.dumps(histogram_critical),
        type_labels=json.dumps(["CSV Logs", "Browser", "System"]),
        type_data=json.dumps([stats.csv_log_count, stats.browser_count, stats.system_count]),
        sev_labels=json.dumps(["Critical", "Warning", "Info"]),
        sev_data=json.dumps([
            stats.critical_events,
            stats.tampered_events,
            max(0, stats.total_events - stats.critical_events - stats.tampered_events)
        ]),
    )


@app.route("/download-report")
def download_report():
    """Generate and download a professional HTML report."""
    stats = engine.get_stats()
    findings = engine.get_findings()
    sources = engine.get_sources()
    result = engine.query_timeline(TimelineFilter(sort_order="asc"))
    events, findings = apply_filters(result.events, findings, request.args)

    report_html = render_template("report.html",
        stats=stats, findings=findings, sources=sources,
        events=events, filters={k: v for k, v in request.args.items() if v and k != "page"}, generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )

    import tempfile
    report_path = os.path.join(tempfile.gettempdir(), "DFIR_Forensic_Report.html")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report_html)

    return send_file(report_path, as_attachment=True, download_name="DFIR_Forensic_Report.html")


@app.route("/export.csv")
def export_csv():
    """Export the filtered timeline, with spreadsheet formula injection neutralised."""
    events, findings = apply_filters(engine.query_timeline(TimelineFilter()).events, engine.get_findings(), request.args)
    out = io.StringIO()
    writer = csv.writer(out)
    zone = pick(request.args.get("tz"))
    writer.writerow([f"time ({zone})", "timestamp_utc", "source", "event_id", "severity", "actor", "host", "summary", "flagged", "finding_severity", "findings"])
    flags = flag_map(findings)
    for e in events:
        row = [to_zone(e.timestamp_utc, zone), e.timestamp_utc, e.source_name, e.event_id, e.severity, e.actor, e.host, e.summary,
               "YES" if e.id in flags else "", flags.get(e.id, {}).get("severity", ""),
               "; ".join(flags.get(e.id, {}).get("titles", []))]
        writer.writerow(["'" + v if str(v).startswith(("=", "+", "-", "@")) else v for v in row])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=timeline.csv"})


@app.route("/clear", methods=["POST"])
def clear_data():
    """Clear all data and start fresh."""
    engine.clear_all()
    upload_history.clear()
    flash("All data cleared.", "success")
    return redirect(url_for("index"))


if __name__ == "__main__":
    print("=" * 50)
    print("  DFIR Forensics Tool — Web Dashboard")
    print("  Open: http://localhost:5000")
    print("=" * 50)
    app.run(debug=os.environ.get("DFIR_DEBUG") == "1", port=5000)

