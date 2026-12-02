# Incident Report: Brute-Force Attack Leading to Admin Account Compromise

**Incident ID:** SOC-LAB-001
**Severity:** Critical
**Status:** Closed (lab simulation)
**Analyst:** Soham Lende
**Detected by:** Splunk scheduled alerts (index `soc_lab`)

> This is a simulated incident built on generated lab data. `203.0.113.50` is a reserved documentation IP (TEST-NET-3), so no real system was involved.

## 1. Summary

On 20 Nov 2026, a single external IP (`203.0.113.50`) made 50 failed login attempts against the `admin` account in under two minutes, then logged in successfully. Two Splunk alerts fired: the brute-force alert (High) and the compromised-account alert (Critical). The successful login after repeated failures means the attacker most likely guessed the admin password, so the account is treated as compromised.

## 2. Detection

| Alert | Logic | Severity | MITRE ATT&CK |
| --- | --- | --- | --- |
| Brute Force - Excessive Failed Logins | More than 10 failed logins from one source IP | High | T1110 Brute Force |
| Compromised Account - Login After Brute Force | Successful login from the brute-forcing IP | Critical | T1078 Valid Accounts |

Both run every 5 minutes as scheduled searches and write to Triggered Alerts. The brute-force alert is throttled for 24 hours so one attack does not raise the same alert on every run.

## 3. Timeline (20 Nov 2026)

| Time | Event |
| --- | --- |
| 10:50:30 | First failed login for `admin` from `203.0.113.50` |
| 10:50:30 to 10:52:10 | 50 failed logins, about one every 2 seconds |
| 10:52:16 | Successful login for `admin` from `203.0.113.50` |

The attempts arrive at a steady machine-like rate, which points to an automated password-guessing tool rather than a person typing.

![Dashboard](images/dashboard.png)

## 4. Analysis

- **One source, one target.** All 50 failures came from one IP and all targeted `admin`. That is a focused brute-force attack, not users mistyping passwords.
- **Normal baseline.** Office IPs in `10.0.0.x` had only 1 or 2 failures each, so the threshold of 10 separates the attack cleanly with no false positives in this data.
- **Outcome.** The success at 10:52:16 came right after the last failure from the same IP, so the attacker most likely found the correct password.

## 5. Impact

The attacker had a valid session on the `admin` account. An admin account can usually change settings, create users and read data, so in a real environment this would be treated as a full compromise of that system until proven otherwise.

## 6. Response actions (recommended)

**Contain**
1. Block `203.0.113.50` at the firewall.
2. Disable the `admin` account or force a password reset, and end any active sessions.

**Investigate**
3. Review everything the `admin` account did after 10:52:16 (new users, config changes, data access).
4. Search all other logs for `203.0.113.50` to see if it touched other systems.

**Recover and prevent**
5. Set a strong, unique admin password and enable multi-factor authentication.
6. Add account lockout after repeated failed logins.
7. Restrict admin logins to internal or VPN addresses only.

## 7. Lessons learned

- The detection worked: the failure-count alert caught the attack, and the success-after-failure alert caught the compromise.
- Without throttling, the brute-force alert re-fired every 5 minutes for the same attack, which in a real SOC leads to alert fatigue. Throttling fixed this.
- An improvement would be to throttle per `src_ip` ("For each result"), so a second attacker IP still alerts during the 24-hour quiet period.
