
import subprocess
import sys
import time

from pathlib import Path
from datetime import datetime


# =========================================================
# CONFIGURATION
# =========================================================

PROJECT_DIR = Path(__file__).resolve().parent

LOG_FILE = PROJECT_DIR / "logs" / "application.log"
ANALYZER_FILE = PROJECT_DIR / "log_analyzer_fixed.py"

REPORT_FILE = PROJECT_DIR / "reports" / "log_analysis_report.txt"
JSON_REPORT_FILE = PROJECT_DIR / "reports" / "incident_report.json"

CHECK_INTERVAL = 3
QUIET_SECONDS = 10
MAX_BATCH_SECONDS = 30
ANALYZER_TIMEOUT = 300


# =========================================================
# DISPLAY
# =========================================================

def display_message(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}", flush=True)


# =========================================================
# INITIALIZATION
# =========================================================

print("=" * 65)
print("AI LINUX LOG ANALYZER - CONTINUOUS LIVE MONITOR")
print("=" * 65)

if not LOG_FILE.exists():
    print("ERROR: Log file not found:", LOG_FILE)
    sys.exit(1)

if not ANALYZER_FILE.exists():
    print("ERROR: Analyzer file not found:", ANALYZER_FILE)
    sys.exit(1)

last_modified = LOG_FILE.stat().st_mtime_ns
last_size = LOG_FILE.stat().st_size

last_change_time = None
last_analysis_time = time.monotonic()

ai_process = None
ai_needs_refresh = False

print("Monitoring file:", LOG_FILE)
print("Check interval:", CHECK_INTERVAL, "seconds")
print("Quiet period:", QUIET_SECONDS, "seconds")
print("Maximum analysis interval:", MAX_BATCH_SECONDS, "seconds")
print("Press CTRL+C to stop.")
print("=" * 65)


# =========================================================
# FAST PYTHON ANALYSIS
# =========================================================

def run_fast_analysis():

    display_message("Starting Python rule-based analysis...")

    try:
        result = subprocess.run(
            [
                sys.executable,
                "-u",
                str(ANALYZER_FILE)
            ],
            cwd=str(PROJECT_DIR),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=ANALYZER_TIMEOUT
        )

        if result.stdout:
            print("\n===== ANALYZER OUTPUT =====")
            print(result.stdout, flush=True)

        if result.returncode == 0:

            display_message("Rule-based analysis completed.")

            if REPORT_FILE.exists():
                display_message("Text report updated.")

            if JSON_REPORT_FILE.exists():
                display_message("JSON report updated.")

            return True

        display_message(
            f"Analyzer failed with exit code {result.returncode}"
        )

        if result.stderr:
            print(result.stderr, flush=True)

    except subprocess.TimeoutExpired:
        display_message("Rule-based analysis timed out.")

    except Exception as error:
        display_message(f"Analyzer error: {error}")

    return False


# =========================================================
# BACKGROUND AI ANALYSIS
# =========================================================

def start_ai_analysis():

    global ai_process
    global ai_needs_refresh

    if ai_process is not None and ai_process.poll() is None:

        ai_needs_refresh = True

        display_message(
            "AI analysis already running. Latest report will be "
            "analysed after the current AI task finishes."
        )

        return

    display_message("Starting background Ollama analysis...")

    try:
        ai_log_file = PROJECT_DIR / "reports" / "ai_analysis.log"

        ai_log_file.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        with ai_log_file.open(
            "a",
            encoding="utf-8"
        ) as output_file:

            ai_process = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    str(ANALYZER_FILE),
                    "--ai-only"
                ],
                cwd=str(PROJECT_DIR),
                stdout=output_file,
                stderr=subprocess.STDOUT
            )

        ai_needs_refresh = False

        display_message(
            f"AI process started. PID: {ai_process.pid}"
        )

        display_message(
            f"AI output: {ai_log_file}"
        )

    except Exception as error:

        display_message(
            f"Unable to start AI analysis: {error}"
        )

        ai_process = None


# =========================================================
# CHECK AI PROCESS
# =========================================================

def check_ai_process():

    global ai_process
    global ai_needs_refresh

    if ai_process is None:
        return

    return_code = ai_process.poll()

    if return_code is None:
        return

    if return_code == 0:
        display_message("Background AI analysis completed.")
    else:
        display_message(
            f"AI analysis exited with code {return_code}. "
            "Check reports/ai_analysis.log."
        )

    ai_process = None

    if ai_needs_refresh:
        display_message(
            "Starting AI analysis for the latest report."
        )
        start_ai_analysis()


# =========================================================
# LIVE MONITORING
# =========================================================

try:

    display_message("Live monitoring started.")

    while True:

        time.sleep(CHECK_INTERVAL)

        check_ai_process()

        if not LOG_FILE.exists():
            display_message("WARNING: Log file unavailable.")
            continue

        try:
            current_stat = LOG_FILE.stat()
            current_modified = current_stat.st_mtime_ns
            current_size = current_stat.st_size

        except OSError as error:
            display_message(f"Unable to inspect log file: {error}")
            continue

        # Detect changes, including file truncation/rotation.
        if (
            current_modified != last_modified
            or current_size != last_size
        ):

            display_message("Log file change detected.")

            if current_size < last_size:
                display_message("NOTICE: Log file truncated or rotated.")

            last_modified = current_modified
            last_size = current_size

            if last_change_time is None:
                last_change_time = time.monotonic()

            else:
                # Keep the latest change time for quiet-period detection.
                last_change_time = time.monotonic()

        if last_change_time is None:
            continue

        current_time = time.monotonic()

        quiet_time = current_time - last_change_time
        batch_time = current_time - last_analysis_time

        # Analyse when the file is quiet OR the maximum batch
        # interval is reached. This supports continuously growing logs.
        if (
            quiet_time >= QUIET_SECONDS
            or batch_time >= MAX_BATCH_SECONDS
        ):

            display_message("Starting scheduled log analysis.")

            success = run_fast_analysis()

            last_analysis_time = time.monotonic()
            last_change_time = None

            if success:
                start_ai_analysis()

            else:
                display_message(
                    "Analysis failed. Waiting for the next log change."
                )

            display_message("Monitoring continues.")
            print("-" * 65, flush=True)


except KeyboardInterrupt:

    print()

    display_message("Live monitoring stopped by user.")

    if ai_process is not None and ai_process.poll() is None:
        display_message(
            "Background AI process may continue running."
        )

    display_message("Monitoring completed.")
