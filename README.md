# SOC Splunk Lab: Brute-Force Detection

A small Security Operations Centre (SOC) lab that simulates a brute-force attack on a Linux server's login logs, then detects it with Python. Next, the same detections are being rebuilt in Splunk.

## Why this matters

Brute-force attacks are one of the most common alerts a SOC analyst triages. The dangerous case is when the attacker **succeeds** after many failures, because that means an account is probably compromised.

| Detection              | Logic                               | Severity | MITRE ATT&CK         |
| ---------------------- | ----------------------------------- | -------- | -------------------- |
| Brute force            | 10+ failed logins from one IP       | ALERT    | T1110 Brute Force    |
| Success after failures | Same IP also has a successful login | CRITICAL | T1078 Valid Accounts |

## Files

| File               | What it does                                                                                                                                                                                                        |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `generate_logs.py` | Creates `auth.log` (251 lines): 200 normal logins from office IPs (10.0.0.x), a 50-attempt brute-force attack on the `admin` account from `203.0.113.50` (2 seconds apart), then 1 successful login by the attacker |
| `detect.py`        | Reads `auth.log`, counts failed logins per IP using a dictionary, prints the top 5 IPs, raises an **ALERT** at 10+ failures, and **CRITICAL** if that IP also logged in successfully                                |
| `auth.log`         | The generated sample log                                                                                                                                                                                            |

> `203.0.113.50` is from a reserved documentation IP range (TEST-NET-3), so no real system is involved.

## How to run

Requires Python 3 (no extra libraries).

```bash
python generate_logs.py
python detect.py
```

## Results

- `203.0.113.50`: **50 failed logins** on `admin`, then a success → **CRITICAL**, account likely compromised
- Office IPs: only **1 to 2 failures** each (normal mistyped passwords) → **no false positives**

## Design choices

- **Threshold of 10:** catches the attack early, but ignores users who mistype their password a couple of times
- **Severity escalation:** a failed attack is noise, a successful one is an incident, just like real SOC triage

## Next steps

- [ ] Load `auth.log` into Splunk
- [ ] Rebuild both detections as SPL searches
- [ ] Build a Splunk dashboard
- [ ] Write an incident report for the CRITICAL alert

## Author

Soham Lende, MSc Cyber Security (National College of Ireland)
[LinkedIn](https://linkedin.com/in/soham-lende-b48576213) · [GitHub](https://github.com/sohamlende)
