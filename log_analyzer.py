import re
from collections import Counter
from datetime import datetime


LOG_FILE = "security.log"
FAILED_LOGIN_THRESHOLD = 3


def analyze_logs():
    failed_logins = Counter()
    unauthorized_access = []
    successful_logins = 0
    total_events = 0

    try:
        with open(LOG_FILE, "r") as file:
            logs = file.readlines()
    except FileNotFoundError:
        print("Error: security.log file not found.")
        return

    for line in logs:
        total_events += 1

        # Extract IP address
        ip_match = re.search(r"IP:\s*([\d.]+)", line)

        if ip_match:
            ip_address = ip_match.group(1)
        else:
            ip_address = "Unknown"

        # Successful login
        if "Login successful" in line:
            successful_logins += 1

        # Failed login
        if "Failed login" in line:
            failed_logins[ip_address] += 1

        # Unauthorized access
        if "Unauthorized access attempt" in line:
            unauthorized_access.append(
                (ip_address, line.strip())
            )

    suspicious_ips = {
        ip: count
        for ip, count in failed_logins.items()
        if count >= FAILED_LOGIN_THRESHOLD
    }

    print("\n" + "=" * 55)
    print("          SECURITY LOG ANALYZER")
    print("=" * 55)

    print(f"\nTotal Events       : {total_events}")
    print(f"Successful Logins  : {successful_logins}")
    print(f"Failed Login IPs   : {len(failed_logins)}")

    print("\nFailed Login Attempts:")
    for ip, count in failed_logins.items():
        print(f"  {ip:<18} -> {count} attempts")

    print("\nSuspicious IP Addresses:")

    if suspicious_ips:
        for ip, count in suspicious_ips.items():
            print(
                f"  [ALERT] {ip} -> "
                f"{count} failed login attempts"
            )
    else:
        print("  No suspicious IPs detected.")

    print("\nUnauthorized Access Attempts:")

    if unauthorized_access:
        for ip, event in unauthorized_access:
            print(f"  [ALERT] IP: {ip}")
            print(f"          {event}")
    else:
        print("  No unauthorized access detected.")

    print("\nSecurity Status:")

    if suspicious_ips or unauthorized_access:
        print("  ⚠ WARNING: Suspicious activity detected!")
    else:
        print("  ✓ No major security threats detected.")

    print("\n" + "=" * 55)


if __name__ == "__main__":
    analyze_logs()