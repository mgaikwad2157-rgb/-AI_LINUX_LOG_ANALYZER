
import argparse
import json
import re
import urllib.request
import urllib.error

from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime, timedelta


# =========================================================
# CONFIGURATION
# =========================================================

PROJECT_DIR = Path(__file__).resolve().parent

LOG_FILE = PROJECT_DIR / "logs" / "application.log"
REPORT_FILE = PROJECT_DIR / "reports" / "log_analysis_report.txt"
JSON_REPORT_FILE = PROJECT_DIR / "reports" / "incident_report.json"

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "qwen2.5:3b"

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
ANOMALY_THRESHOLD = 3
AI_TIMEOUT = 600

SEVERITIES = ("CRITICAL", "ERROR", "WARNING", "INFO")


# =========================================================
# INCIDENT CLASSIFICATION RULES
# =========================================================

INCIDENT_RULES = [
    {
        "regex": r"service.*(unavailable|down)|application.*unavailable",
        "name": "Application service unavailable",
        "priority": "P1",
        "recommendation": "Check application process, service health and dependencies.",
        "causes": [
            "Application process may have stopped.",
            "Application server may be overloaded.",
            "A dependent service may be unavailable.",
            "Application startup or configuration issue."
        ],
        "commands": [
            "ps -ef | grep java",
            "systemctl status <service-name>",
            "ss -lntp",
            "journalctl -u <service-name> -n 100"
        ]
    },
    {
        "regex": r"database.*(connection|timeout)|connection.*database|database connection",
        "name": "Database connectivity issue",
        "priority": "P2",
        "recommendation": "Check database connectivity, listener, network and connection pool.",
        "causes": [
            "Database server may be unavailable.",
            "Network connectivity or latency issue.",
            "Database listener or connection pool issue.",
            "Database resource exhaustion."
        ],
        "commands": [
            "ping <database-host>",
            "nc -vz <database-host> <port>",
            "ss -tan",
            "top"
        ]
    },
    {
        "regex": r"http\s*500|internal server error",
        "name": "HTTP 500 application error",
        "priority": "P2",
        "recommendation": "Check application logs, Tomcat logs and application exceptions.",
        "causes": [
            "Application exception or unhandled error.",
            "Database dependency failure.",
            "Application resource exhaustion.",
            "Configuration or deployment issue."
        ],
        "commands": [
            "tail -n 100 <application-log-file>",
            "tail -n 100 <tomcat-log-file>",
            "ps -ef | grep java",
            "top"
        ]
    },
    {
        "regex": r"ssl|tls|handshake|certificate",
        "name": "SSL/TLS security issue",
        "priority": "P2",
        "recommendation": "Check certificate validity, trust chain, TLS configuration and remote endpoint connectivity.",
        "causes": [
            "Certificate may be expired or invalid.",
            "TLS protocol or cipher mismatch.",
            "Remote endpoint may have closed the handshake.",
            "Trust store or certificate-chain issue."
        ],
        "commands": [
            "openssl s_client -connect <host>:443 -servername <host>",
            "date",
            "curl -Iv https://<host>"
        ]
    },
    {
        "regex": r"memory|out of memory|\boom\b",
        "name": "Memory utilization issue",
        "priority": "P3",
        "recommendation": "Check memory usage and identify processes consuming high memory.",
        "causes": [
            "High memory consumption by one or more processes.",
            "Possible application memory leak.",
            "Insufficient available system memory."
        ],
        "commands": [
            "free -h",
            "top",
            "ps aux --sort=-%mem | head"
        ]
    },
    {
        "regex": r"disk|filesystem|no space left",
        "name": "Disk utilization issue",
        "priority": "P3",
        "recommendation": "Check filesystem usage and identify large directories.",
        "causes": [
            "Filesystem capacity approaching its limit.",
            "Large log files or temporary files.",
            "Application-generated files accumulating."
        ],
        "commands": [
            "df -h",
            "df -i",
            "du -xhd1 <directory>"
        ]
    }
]


# =========================================================
# HELPER FUNCTIONS
# =========================================================

def classify_message(message):
    """Return the incident rule matching a log message."""

    for rule in INCIDENT_RULES:
        if re.search(rule["regex"], message, re.IGNORECASE):
            return rule

    return None


def atomic_write_json(path, data):
    """Write JSON safely using a temporary file."""

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_suffix(path.suffix + ".tmp")

    with temporary_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, ensure_ascii=False)

    temporary_path.replace(path)


def write_text_report(report_lines):
    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with REPORT_FILE.open("w", encoding="utf-8") as file:
        file.write("\n".join(report_lines))


# =========================================================
# AI ANALYSIS - BACKGROUND MODE
# =========================================================

def run_ai_analysis():
    """Read the deterministic JSON report and update its AI section."""

    if not JSON_REPORT_FILE.exists():
        print("ERROR: JSON report not found. Run normal analysis first.")
        return 1

    with JSON_REPORT_FILE.open("r", encoding="utf-8") as file:
        report_data = json.load(file)

    print("Starting Ollama AI analysis...", flush=True)

    prompt_data = {
        "severity_summary": report_data.get("severity_summary", {}),
        "error_summary": report_data.get("error_summary", {}),
        "error_patterns": report_data.get("error_patterns", {}),
        "frequency_anomalies": report_data.get("frequency_anomalies", []),
        "time_anomalies": report_data.get("time_anomalies", []),
        "incident_summary": report_data.get("incident_summary", {}),
        "incidents": [
            {
                "description": item["description"],
                "priority": item["priority"],
                "occurrences": item["occurrences"],
                "evidence": item["evidence"][:10],
                "possible_root_causes": item["possible_root_causes"]
            }
            for item in report_data.get("incidents", [])
        ],
        "unknown_errors": report_data.get("unknown_errors", {})
    }

    prompt = f"""
You are a Linux production support and RCA assistant.

Analyze the supplied structured log evidence.

DATA:
{json.dumps(prompt_data, indent=2)}

RULES:
1. Python-generated counts and priorities are authoritative.
2. Do not recalculate or invent incident counts.
3. Separate observed facts from possible causes.
4. Root causes are NOT CONFIRMED unless evidence proves them.
5. Do not claim separate errors are correlated without evidence.
6. Do not assume an issue was resolved.
7. Explain time trends using supplied counts.
8. Recommend safe, read-only diagnostic commands only.
9. Never recommend destructive commands.
10. Never execute commands.

OUTPUT:
1. Executive summary
2. P1/P2/P3 incident observations
3. Evidence and possible causes
4. Time-based trends
5. Possible correlations (clearly label uncertainty)
6. Recommended troubleshooting
7. Investigation priority

Keep the response practical and concise.
"""

    request_data = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.1,
            "num_predict": 1200
        }
    }

    try:
        request = urllib.request.Request(
            OLLAMA_URL,
            data=json.dumps(request_data).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )

        with urllib.request.urlopen(
            request,
            timeout=AI_TIMEOUT
        ) as response:
            result = json.loads(response.read().decode("utf-8"))

        ai_analysis = result.get(
            "response",
            "No AI response received."
        )

        report_data["ai_analysis"] = ai_analysis
        report_data["ai_analysis_status"] = "COMPLETED"
        report_data["ai_analysis_generated_at"] = datetime.now().isoformat(
            timespec="seconds"
        )

        report_data["ai_note"] = (
            "AI output contains suggestions only. "
            "Verify all observations against the original logs."
        )

        atomic_write_json(JSON_REPORT_FILE, report_data)

        # Replace the previous AI section in the text report.
        if REPORT_FILE.exists():
            old_text = REPORT_FILE.read_text(encoding="utf-8")
            marker = "===== AI-BASED INCIDENT ANALYSIS ====="

            if marker in old_text:
                old_text = old_text.split(marker, 1)[0].rstrip()

            with REPORT_FILE.open("w", encoding="utf-8") as file:
                file.write(
                    old_text
                    + "\n\n"
                    + marker
                    + "\nAI-generated suggestions (not verified root cause):\n\n"
                    + ai_analysis
                    + "\n"
                )

        print("Ollama AI analysis completed.", flush=True)
        return 0

    except urllib.error.URLError as error:
        message = f"Ollama connection error: {error}"
    except Exception as error:
        message = f"AI analysis unavailable: {error}"

    report_data["ai_analysis"] = message
    report_data["ai_analysis_status"] = "FAILED"

    atomic_write_json(JSON_REPORT_FILE, report_data)
    print(message, flush=True)
    return 1


# =========================================================
# MAIN RULE-BASED ANALYSIS
# =========================================================

def run_rule_analysis():

    if not LOG_FILE.exists():
        print("ERROR: Log file not found:", LOG_FILE)
        return 1

    severity_count = Counter()
    error_messages = Counter()
    log_messages = Counter()
    message_severities = defaultdict(Counter)

    all_records = []
    timestamped_errors = []

    # -----------------------------------------------------
    # READ LOG FILE
    # -----------------------------------------------------

    with LOG_FILE.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        for line_number, line in enumerate(file, start=1):

            match = re.search(
                r"\b(INFO|WARNING|ERROR|CRITICAL)\b",
                line
            )

            if not match:
                continue

            severity = match.group(1)

            message = line.strip().split(
                severity, 1
            )[-1].strip()

            if not message:
                continue

            severity_count[severity] += 1
            log_messages[message] += 1
            message_severities[message][severity] += 1

            timestamp = None

            try:
                timestamp = datetime.strptime(
                    line[:19],
                    TIMESTAMP_FORMAT
                )
            except ValueError:
                pass

            record = {
                "timestamp": (
                    timestamp.strftime(TIMESTAMP_FORMAT)
                    if timestamp else None
                ),
                "severity": severity,
                "message": message,
                "line_number": line_number
            }

            all_records.append(record)

            if severity in ("ERROR", "CRITICAL"):
                error_messages[message] += 1

                if timestamp:
                    timestamped_errors.append(timestamp)

    # -----------------------------------------------------
    # ERROR PATTERN RECOGNITION
    # -----------------------------------------------------

    error_patterns = Counter()
    pattern_variants = defaultdict(set)
    unknown_errors = {}

    for message, count in error_messages.items():

        rule = classify_message(message)

        if rule:
            pattern_name = rule["name"]
        else:
            normalized = re.sub(
                r"\b\d+\b",
                "<NUMBER>",
                message
            )
            pattern_name = "Other: " + normalized
            unknown_errors[message] = count

        error_patterns[pattern_name] += count
        pattern_variants[pattern_name].add(message)

    # -----------------------------------------------------
    # FREQUENCY-BASED ANOMALIES
    # -----------------------------------------------------

    detected_anomalies = []

    for pattern, count in error_patterns.items():

        if count >= ANOMALY_THRESHOLD:

            detected_anomalies.append({
                "pattern": pattern,
                "count": count,
                "severity": "HIGH" if count >= 5 else "MEDIUM"
            })

    # -----------------------------------------------------
    # TIME-BASED ANOMALIES
    # -----------------------------------------------------

    time_window_errors = Counter()

    for timestamp in timestamped_errors:

        window = timestamp.replace(
            minute=(timestamp.minute // 5) * 5,
            second=0,
            microsecond=0
        )

        time_window_errors[window] += 1

    time_anomalies = []

    if time_window_errors:

        dates = sorted({
            window.date()
            for window in time_window_errors
        })

        for current_date in dates:

            daily_windows = sorted(
                window for window in time_window_errors
                if window.date() == current_date
            )

            current_time = daily_windows[0]
            end_time = daily_windows[-1]
            previous_count = None

            while current_time <= end_time:

                current_count = time_window_errors[current_time]

                if (
                    previous_count is not None
                    and current_count >= 3
                    and current_count >= previous_count * 2
                ):
                    time_anomalies.append({
                        "time": current_time.strftime("%Y-%m-%d %H:%M"),
                        "previous_count": previous_count,
                        "current_count": current_count,
                        "severity": "HIGH"
                    })

                previous_count = current_count
                current_time += timedelta(minutes=5)

    # -----------------------------------------------------
    # BUILD INCIDENTS
    # -----------------------------------------------------

    incidents = []

    for rule in INCIDENT_RULES:

        matching_records = [
            record for record in all_records
            if re.search(
                rule["regex"],
                record["message"],
                re.IGNORECASE
            )
        ]

        if not matching_records:
            continue

        message_counts = Counter(
            record["message"] for record in matching_records
        )

        severity_details = Counter(
            record["severity"] for record in matching_records
        )

        if severity_details["CRITICAL"]:
            log_severity = "CRITICAL"
        elif severity_details["ERROR"]:
            log_severity = "ERROR"
        elif severity_details["WARNING"]:
            log_severity = "WARNING"
        else:
            log_severity = "INFO"

        incidents.append({
            "incident_id": f"INC-{len(incidents) + 1:03d}",
            "description": rule["name"],
            "priority": rule["priority"],
            "log_severity": log_severity,
            "occurrences": len(matching_records),
            "message_variants": dict(message_counts),
            "evidence": matching_records[:100],
            "possible_root_causes": rule["causes"],
            "root_cause_status": "NOT CONFIRMED",
            "rca_confidence": "LOW",
            "recommended_action": rule["recommendation"],
            "diagnostic_commands": rule["commands"]
        })

    # -----------------------------------------------------
    # INCIDENT SUMMARY
    # -----------------------------------------------------

    p1_count = sum(
        item["occurrences"]
        for item in incidents
        if item["priority"] == "P1"
    )

    p2_count = sum(
        item["occurrences"]
        for item in incidents
        if item["priority"] == "P2"
    )

    p3_count = sum(
        item["occurrences"]
        for item in incidents
        if item["priority"] == "P3"
    )

    total_incidents = p1_count + p2_count + p3_count

    if p1_count:
        overall_status = "CRITICAL"
    elif p2_count:
        overall_status = "WARNING"
    else:
        overall_status = "NORMAL"

    # -----------------------------------------------------
    # BUILD TEXT REPORT
    # -----------------------------------------------------

    report = [
        "===== LINUX LOG ANALYSIS REPORT =====",
        "",
        f"Log file: {LOG_FILE}",
        f"Analysis time: {datetime.now().strftime(TIMESTAMP_FORMAT)}",
        ""
    ]

    for severity in SEVERITIES:
        report.append(
            f"{severity}: {severity_count[severity]}"
        )

    report.extend(["", "===== REPEATED ERRORS ====="])

    repeated_found = False

    for message, count in error_messages.most_common():

        if count > 1:
            repeated_found = True
            report.append(f"{message}: {count} occurrences")

    if not repeated_found:
        report.append("No repeated errors detected.")

    report.extend(["", "===== ERROR PATTERN ANALYSIS ====="])

    for pattern, count in error_patterns.most_common():

        report.append(f"Pattern: {pattern}")
        report.append(f"Total occurrences: {count}")
        report.append(
            f"Different error messages: {len(pattern_variants[pattern])}"
        )
        report.append("")

    report.extend([
        "===== FREQUENCY-BASED ANOMALY DETECTION ====="
    ])

    if detected_anomalies:
        for anomaly in detected_anomalies:
            report.append(
                f"{anomaly['pattern']}: {anomaly['count']} occurrences "
                f"({anomaly['severity']})"
            )
    else:
        report.append("No anomalies detected.")

    report.extend(["", "===== TIME-BASED ANOMALY DETECTION ====="])

    for window, count in sorted(time_window_errors.items()):
        report.append(
            f"{window.strftime('%Y-%m-%d %H:%M')} - Errors: {count}"
        )

    if time_anomalies:
        for anomaly in time_anomalies:
            report.append(f"Anomaly: {anomaly}")
    else:
        report.append("No sudden increase in errors detected.")

    report.extend(["", "===== INCIDENT PRIORITY CLASSIFICATION ====="])

    for incident in incidents:
        report.append(
            f"{incident['priority']}: {incident['description']} "
            f"({incident['occurrences']} occurrences)"
        )

    report.extend([
        "",
        "===== INCIDENT SUMMARY =====",
        f"Total incidents detected: {total_incidents}",
        f"P1 incidents: {p1_count}",
        f"P2 incidents: {p2_count}",
        f"P3 incidents: {p3_count}",
        f"Overall status: {overall_status}",
        "",
        "===== UNKNOWN ERROR DETECTION ====="
    ])

    if unknown_errors:
        for message, count in unknown_errors.items():
            report.append(
                f"UNKNOWN ERROR: {message} ({count} occurrences)"
            )
    else:
        report.append("No unknown errors detected.")

    report.extend(["", "===== AUTOMATED INCIDENT RCA ====="])

    for incident in incidents:

        report.extend([
            "",
            f"Incident ID: {incident['incident_id']}",
            f"Description: {incident['description']}",
            f"Priority: {incident['priority']}",
            f"Occurrences: {incident['occurrences']}",
            f"Log severity: {incident['log_severity']}",
            f"Root cause status: {incident['root_cause_status']}",
            f"RCA confidence: {incident['rca_confidence']}",
            "Possible causes:"
        ])

        for cause in incident["possible_root_causes"]:
            report.append(f"- {cause}")

        report.append("Recommended action:")
        report.append(incident["recommended_action"])
        report.append("Diagnostic commands:")

        for command in incident["diagnostic_commands"]:
            report.append(f"- {command}")

    report.extend([
        "",
        "===== AI-BASED INCIDENT ANALYSIS =====",
        "AI analysis runs separately in the background.",
        "Python-generated counts and priorities are authoritative.",
        "",
        "Analysis completed."
    ])

    # -----------------------------------------------------
    # BUILD JSON REPORT
    # -----------------------------------------------------

    json_report = {
        "report_generated_at": datetime.now().isoformat(timespec="seconds"),
        "source_log_file": str(LOG_FILE),
        "analysis_status": "COMPLETED",
        "severity_summary": {
            severity: severity_count[severity]
            for severity in SEVERITIES
        },
        "error_summary": dict(error_messages),
        "error_patterns": {
            pattern: {
                "occurrences": count,
                "different_messages": len(pattern_variants[pattern])
            }
            for pattern, count in error_patterns.items()
        },
        "frequency_anomalies": detected_anomalies,
        "time_window_errors": [
            {
                "time": window.strftime("%Y-%m-%d %H:%M"),
                "errors": count
            }
            for window, count in sorted(time_window_errors.items())
        ],
        "time_anomalies": time_anomalies,
        "incident_summary": {
            "total_incidents": total_incidents,
            "P1": p1_count,
            "P2": p2_count,
            "P3": p3_count,
            "overall_status": overall_status
        },
        "incidents": incidents,
        "unknown_errors": unknown_errors,
        "ai_analysis": "AI analysis pending.",
        "ai_analysis_status": "PENDING",
        "important_note": (
            "Possible root causes are hypotheses. "
            "They must be verified by an engineer. "
            "No diagnostic commands were executed."
        )
    }

    # -----------------------------------------------------
    # SAVE REPORTS
    # -----------------------------------------------------

    write_text_report(report)
    atomic_write_json(JSON_REPORT_FILE, json_report)

    print("\n".join(report), flush=True)
    print("\n===== JSON REPORT GENERATED =====", flush=True)
    print("Text report:", REPORT_FILE, flush=True)
    print("JSON report:", JSON_REPORT_FILE, flush=True)
    print("\nRule-based analysis completed successfully.", flush=True)

    return 0


# =========================================================
# PROGRAM ENTRY POINT
# =========================================================

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="AI Linux Log Analyzer"
    )

    parser.add_argument(
        "--ai-only",
        action="store_true",
        help="Run only background Ollama AI analysis."
    )

    args = parser.parse_args()

    if args.ai_only:
        raise SystemExit(run_ai_analysis())

    raise SystemExit(run_rule_analysis())
