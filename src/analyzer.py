import os
from collections import defaultdict
from datetime import datetime

def analyze_log(file_path):
    print("Analyzing logs...\n")

    ip_count = defaultdict(int)
    failed_attempts = []

    with open(file_path, "r") as file:
        for line in file:
            if "failed password" in line.lower():
                print("⚠️ Failed login attempt:", line.strip())

                failed_attempts.append(line.strip())

                ip = line.strip().split()[-1]
                ip_count[ip] += 1

    # Create report content
    report_lines = []
    report_lines.append("=== Security Log Analysis Report ===")
    report_lines.append(f"Generated on: {datetime.now()}\n")

    report_lines.append("Failed Login Attempts:")
    report_lines.extend(failed_attempts)
    report_lines.append("\n--- Suspicious Activity ---")

    for ip, count in ip_count.items():
        if count >= 3:
            report_lines.append(f"🚨 Brute force detected from IP: {ip} ({count} attempts)")
        else:
            report_lines.append(f"⚠️ {ip} had {count} failed attempts")

    # Save report
    base_dir = os.path.dirname(__file__)
    report_path = os.path.join(base_dir, "..", "reports", "report.txt")

    with open(report_path, "w", encoding="utf-8") as report_file:
        report_file.write("\n".join(report_lines))

    print("\n✅ Report saved to: Logs", report_path)


if __name__ == "__main__":
    base_dir = os.path.dirname(__file__)
    log_path = os.path.join(base_dir, "..", "logs", "sample.log")

    analyze_log(log_path)
