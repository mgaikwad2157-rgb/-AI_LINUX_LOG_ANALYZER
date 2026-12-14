
import re
from pathlib import Path
from collections import Counter

# Step 1: Define file paths
log_file = Path("C:\\Users\\bsaks\\AI_LINUX_LOG_ANALYZER\\logs\\application.log")
report_file = Path("C:\\Users\\bsaks\\AI_LINUX_LOG_ANALYZER\\reports\\log_analysis_report.txt")

# Step 2: Check whether log file exists
if not log_file.exists():
    print("ERROR: Log file not found")
    raise SystemExit(1)

# Step 3: Create counters
severity_count = Counter()
error_messages = Counter()
log_messages = Counter()

# Step 4: Read and analyze logs
with log_file.open("r", encoding="utf-8") as file:

    for line in file:

        match = re.search(
            r"\b(INFO|WARNING|ERROR|CRITICAL)\b",
            line
        )

        if match:
    severity = match.group(1)
    severity_count[severity] += 1

    # Extract the message
    message = line.strip().split(
        severity, 1
    )[-1].strip()

    # Count all messages
    log_messages[message] += 1

    # Count ERROR and CRITICAL messages separately
    if severity in ("ERROR", "CRITICAL"):
        error_messages[message] += 1

# Step 5: Build report
report = []

report.append("===== LINUX LOG ANALYSIS REPORT =====")
report.append("")

for severity in ("CRITICAL", "ERROR", "WARNING", "INFO"):
    report.append(
        f"{severity}: {severity_count[severity]}"
    )

report.append("")
report.append("===== REPEATED ERRORS =====")

for message, count in error_messages.most_common():
    if count > 1:
        report.append(
            f"{message}: {count} occurrences"
        )

# Step 6: Generate troubleshooting recommendations
report.append("")
report.append("===== TROUBLESHOOTING RECOMMENDATIONS =====")

recommendations = {
    "Database connection timeout":
        "Check database connectivity, listener and network.",

    "HTTP 500 Internal Server Error":
        "Check application logs, Tomcat logs and application exceptions.",

    "High memory utilization detected":
        "Check memory usage using free -h and identify processes using top.",

    "Disk utilization above threshold":
        "Check filesystem utilization using df -h and identify large directories."
}

for message, count in log_messages.items():
    if message in recommendations:
        report.append(f"{message}: {recommendations[message]}")

report.append("")
report.append("Analysis completed.")

# Step 6: Create reports folder
report_file.parent.mkdir(parents=True, exist_ok=True)

# Step 7: Save report
with report_file.open("w", encoding="utf-8") as file:
    file.write("\n".join(report))

# Step 8: Display report
print("\n".join(report))

print(f"\nReport saved successfully: {report_file}")
