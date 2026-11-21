# detect.py - find brute-force attackers in auth.log

THRESHOLD = 10          # 10+ failed logins from one IP = suspicious
fail_counts = {}        # dictionary: {ip: number of failures}
success_ips = set()     # IPs that logged in successfully at least once

with open("auth.log", "r") as f:
    for line in f:
        parts = line.split()                  # chop the line on spaces
        result = parts[3]                     # 'SUCCESS' or 'FAILURE'
        user = parts[4].split("=")[1]         # 'user=admin' -> 'admin'
        ip = parts[5].split("=")[1]           # 'src_ip=1.2.3.4' -> '1.2.3.4'

        if result == "FAILURE":
            fail_counts[ip] = fail_counts.get(ip, 0) + 1   # add 1 to this IP's count
        else:
            success_ips.add(ip)

print("Failed logins per IP (top 5):")
top = sorted(fail_counts.items(), key=lambda pair: pair[1], reverse=True)
for ip, count in top[:5]:
    print(f"  {ip:<15} {count}")

print()
for ip, count in fail_counts.items():
    if count >= THRESHOLD:
        if ip in success_ips:
            print(f"CRITICAL: {ip} had {count} failed logins and then a SUCCESS - account likely compromised!")
        else:
            print(f"ALERT: {ip} had {count} failed logins - possible brute force")