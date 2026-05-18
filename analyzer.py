import re
import csv
import os
from collections import defaultdict
from datetime import datetime

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    COLOR = True
except ImportError:
    COLOR = False

# --- Thresholds ---
FAILED_LOGIN_THRESHOLD = 5
BRUTE_FORCE_THRESHOLD  = 10

# --- Regex pattern for log lines ---
LOG_PATTERN = re.compile(
    r"(?P<timestamp>\w+ \d+ \d+:\d+:\d+) \S+ \S+: "
    r"(?P<outcome>Failed password|Accepted password|Invalid user) "
    r"for (?P<user>\S+) from (?P<ip>\S+)"
)

def parse_logs(filepath):
    entries = []
    with open(filepath, "r") as f:
        for line in f:
            match = LOG_PATTERN.search(line)
            if match:
                entries.append(match.groupdict())
    return entries

def analyze(entries):
    failed_by_ip   = defaultdict(int)
    failed_by_user = defaultdict(int)
    success_by_ip  = defaultdict(int)
    alerts         = []

    for e in entries:
        if e["outcome"] in ("Failed password", "Invalid user"):
            failed_by_ip[e["ip"]] += 1
            failed_by_user[e["user"]] += 1
        elif e["outcome"] == "Accepted password":
            success_by_ip[e["ip"]] += 1

    # Threshold alerts
    for ip, count in failed_by_ip.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            alerts.append({"type": "BRUTE FORCE", "target": ip, "count": count})
        elif count >= FAILED_LOGIN_THRESHOLD:
            alerts.append({"type": "REPEATED FAILURES", "target": ip, "count": count})

    for user, count in failed_by_user.items():
        if count >= FAILED_LOGIN_THRESHOLD:
            alerts.append({"type": "ACCOUNT TARGETED", "target": user, "count": count})

    return failed_by_ip, failed_by_user, success_by_ip, alerts

def print_report(failed_by_ip, failed_by_user, success_by_ip, alerts):
    def colored(text, color):
        return f"{color}{text}{Style.RESET_ALL}" if COLOR else text

    print("\n" + "="*50)
    print("       SECURITY LOG ANALYSIS REPORT")
    print("="*50)

    print(colored("\n[!] ALERTS", Fore.RED if COLOR else ""))
    if alerts:
        for a in alerts:
            print(f"  {a['type']:20s} | {a['target']:20s} | count: {a['count']}")
    else:
        print("  No alerts triggered.")

    print(colored("\n[+] Failed Logins by IP", Fore.YELLOW if COLOR else ""))
    for ip, count in sorted(failed_by_ip.items(), key=lambda x: -x[1]):
        print(f"  {ip:20s} : {count} failures")

    print(colored("\n[+] Failed Logins by User", Fore.YELLOW if COLOR else ""))
    for user, count in sorted(failed_by_user.items(), key=lambda x: -x[1]):
        print(f"  {user:20s} : {count} failures")

    print(colored("\n[+] Successful Logins by IP", Fore.GREEN if COLOR else ""))
    for ip, count in sorted(success_by_ip.items(), key=lambda x: -x[1]):
        print(f"  {ip:20s} : {count} successes")

    print("\n" + "="*50)

def save_csv(alerts, failed_by_ip, failed_by_user):
    os.makedirs("reports", exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    alerts_path = f"reports/alerts_{timestamp}.csv"
    with open(alerts_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["type", "target", "count"])
        writer.writeheader()
        writer.writerows(alerts)

    summary_path = f"reports/summary_{timestamp}.csv"
    with open(summary_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["IP Address", "Failed Logins"])
        for ip, count in sorted(failed_by_ip.items(), key=lambda x: -x[1]):
            writer.writerow([ip, count])

    print(f"\n  Reports saved:\n  → {alerts_path}\n  → {summary_path}")

def main():
    log_file = "auth.log"
    if not os.path.exists(log_file):
        print(f"Log file '{log_file}' not found. Run generate_logs.py first.")
        return

    print(f"Parsing '{log_file}'...")
    entries = parse_logs(log_file)
    print(f"  {len(entries)} log entries parsed.")

    failed_by_ip, failed_by_user, success_by_ip, alerts = analyze(entries)
    print_report(failed_by_ip, failed_by_user, success_by_ip, alerts)
    save_csv(alerts, failed_by_ip, failed_by_user)

if __name__ == "__main__":
    main()