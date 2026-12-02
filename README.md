# SOC Splunk Lab: Brute-Force Detection

A small Security Operations Centre (SOC) lab that simulates a brute-force attack on a Linux server's login logs, then detects it with Python and with Splunk Enterprise (SPL searches and scheduled alerts).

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

## Splunk detections

`auth.log` is loaded into Splunk Enterprise in the index `soc_lab` (sourcetype `soc_auth`, 251 events, fields extracted automatically from `key=value` pairs). The searches are in `detections.spl`.

**1. Brute force (T1110):** count failed logins per IP and keep only IPs above the threshold.

```spl
index=soc_lab "LOGIN FAILURE" | stats count by src_ip | where count > 10
```

![Brute-force table](images/brute-force-table.png)

Result: one IP, `203.0.113.50`, crosses the threshold. Office IPs stay under it, so no false positives.

**2. Success after brute force (T1078):** check whether the attacking IP ever logged in.

```spl
index=soc_lab src_ip=203.0.113.50 "LOGIN SUCCESS"
```

![Attacker login success](images/attacker-success.png)

Result: 1 event. The attacker got into `admin`, so this is an incident, not just noise.

### Scheduled alerts

Both searches are saved as scheduled alerts (cron `*/5 * * * *`) that add an entry to Triggered Alerts when they return any results.

| Alert | Search | Severity |
| --- | --- | --- |
| Brute Force - Excessive Failed Logins (T1110) | Failed logins per IP > 10 | High |
| Compromised Account - Login After Brute Force (T1078) | Successful login from the attacking IP | Critical |

![Triggered alerts](images/triggered-alerts.png)

![Alert results](images/alert-results.png)

The brute-force alert fired again on every 5-minute run for the same attack. In a real SOC that repeat noise causes alert fatigue, so the fix is throttling: suppress repeat triggers for the same IP for 24 hours.

## Design choices

- **Threshold of 10:** catches the attack early, but ignores users who mistype their password a couple of times
- **Severity escalation:** a failed attack is noise, a successful one is an incident, just like real SOC triage

## Next steps

- [x] Load `auth.log` into Splunk
- [x] Rebuild both detections as SPL searches
- [x] Save both detections as scheduled alerts
- [ ] Throttle the brute-force alert (24 hours per IP)
- [ ] Build a Splunk dashboard
- [ ] Write an incident report for the CRITICAL alert

## Author

Soham Lende, MSc Cyber Security (National College of Ireland)
[LinkedIn](https://linkedin.com/in/soham-lende-b48576213) · [GitHub](https://github.com/sohamlende)
