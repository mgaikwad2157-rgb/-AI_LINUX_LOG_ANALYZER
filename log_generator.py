
import time
import random
from datetime import datetime
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
LOG_FILE = PROJECT_DIR / "logs" / "application.log"

EVENTS = [
    ("INFO", "Application service running successfully"),
    ("INFO", "Database connection successful"),
    ("INFO", "User login successful"),
    ("WARNING", "High memory utilization detected"),
    ("WARNING", "Disk utilization above threshold"),
    ("ERROR", "Database connection timeout"),
    ("ERROR", "HTTP 500 Internal Server Error"),
    ("ERROR", "SSL handshake failed"),
    ("CRITICAL", "Application service unavailable")
]

print("=" * 60)
print("AI LINUX LOG ANALYZER - LIVE LOG GENERATOR")
print("=" * 60)
print("Log file:", LOG_FILE)
print("Generating a sample event every 5 seconds.")
print("Press CTRL+C to stop.")
print("=" * 60)

LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

try:
    while True:
        severity, message = random.choice(EVENTS)

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"{timestamp} {severity} {message}"

        with open(LOG_FILE, "a", encoding="utf-8") as file:
            file.write(log_entry + "\n")

        print(log_entry)

        time.sleep(5)

except KeyboardInterrupt:
    print("\nLive log generation stopped.")
