import random
from datetime import datetime, timedelta

# --- Setup ---
users = ["sarah", "john", "aoife", "liam", "conor", "niamh"]
attacker_ip = "203.0.113.50"    # 203.0.113.x is reserved for examples, so it's safe to use
t = datetime(2026, 11, 20, 9, 0, 0)   # logs start at 09:00
lines = []                             # empty list, we'll add log lines to it

# --- Part 1: normal day (200 logins) ---
for i in range(200):
    t = t + timedelta(seconds=random.randint(5, 60))   # 5 to 60 seconds between logins
    user = random.choice(users)
    ip = f"10.0.0.{random.randint(2, 50)}"             # office IPs 10.0.0.2 to 10.0.0.50
    if random.randint(1, 10) == 1:                     # 1 in 10 chance = typo
        result = "FAILURE"
    else:
        result = "SUCCESS"
    lines.append(f"{t} LOGIN {result} user={user} src_ip={ip}")

# --- Part 2: the attack (50 fast failures on 'admin') ---
for i in range(50):
    t = t + timedelta(seconds=2)                       # attacker is FAST: 2 seconds apart
    lines.append(f"{t} LOGIN FAILURE user=admin src_ip={attacker_ip}")

# --- Part 3: the attacker finally gets in ---
t = t + timedelta(seconds=2)
lines.append(f"{t} LOGIN SUCCESS user=admin src_ip={attacker_ip}")

# --- Save to a file ---
with open("auth.log", "w") as f:
    for line in lines:
        f.write(line + "\n")

print("Wrote", len(lines), "lines to auth.log")