# CodeAlpha Cyber Security Internship - TASK 4: Intrusion Detection (SIMPLE VERSION)
#
# IDEA: A guard at the gate keeps a notebook.
#   - Same person fails the password 5+ times  -> BRUTE FORCE attack (guessing passwords)
#   - Same person knocks on 5+ different doors -> PORT SCAN (looking for an open door)
# When the guard sees this, he raises an ALERT and BLOCKS the person.
#
# HOW TO RUN (any of these works):
#   1. VS Code: open this file and press the Run (play) button
#   2. Terminal: python project2_simple_ids.py
#   3. Your own log: python project2_simple_ids.py my_log.txt

import sys
from pathlib import Path
from collections import Counter, defaultdict

FAIL_LIMIT = 5      # this many failed logins = attack
PORT_LIMIT = 5      # this many different ports = scan

# ---- STEP 0: find the log file (this fixes the VS Code error) --------------
# VS Code often runs the program from a DIFFERENT folder than the one that holds
# this file, so a plain "sample_log.txt" is not found. Instead we look in the
# folder where THIS python file is saved. __file__ = path of this python file.
script_folder = Path(__file__).resolve().parent

if len(sys.argv) > 1:                              # a file name was typed after the program name
    log_file = Path(sys.argv[1])
else:                                              # no file name given: use the default
    log_file = script_folder / "sample_log.txt"

# If the sample log does not exist yet, create it automatically so the program always runs.
SAMPLE_LOG = """# ip,port,event
192.168.1.20,443,CONNECT
192.168.1.20,443,CONNECT
198.51.100.7,22,LOGIN_FAILED
198.51.100.7,22,LOGIN_FAILED
198.51.100.7,22,LOGIN_FAILED
198.51.100.7,22,LOGIN_FAILED
198.51.100.7,22,LOGIN_FAILED
198.51.100.7,22,LOGIN_FAILED
10.0.0.99,21,CONNECT
10.0.0.99,22,CONNECT
10.0.0.99,23,CONNECT
10.0.0.99,80,CONNECT
10.0.0.99,443,CONNECT
10.0.0.99,3306,CONNECT
10.0.0.99,8080,CONNECT
192.168.1.30,80,CONNECT
"""
if not log_file.exists():
    if len(sys.argv) > 1:                          # the user typed a name that does not exist
        sys.exit(f"Error: log file not found: {log_file}")
    log_file.write_text(SAMPLE_LOG)
    print(f"(sample_log.txt was missing, so it was created in {script_folder})")

failed_logins = Counter()          # ip -> how many failed logins
ports_touched = defaultdict(set)   # ip -> set of different ports it used

# ---- STEP 1: read the log, one line at a time ----------------------------
# Line format:  ip,port,event      example:  10.0.0.9,22,LOGIN_FAILED
with open(log_file) as file:
    for number, line in enumerate(file, start=1):
        line = line.strip()
        if line == "" or line.startswith("#"):    # skip empty lines and comments
            continue
        try:
            ip, port, event = line.split(",")
        except ValueError:                         # line does not have exactly 3 parts
            print(f"[!] Skipping bad line {number}: {line}")
            continue
        ports_touched[ip].add(port)
        if event.strip() == "LOGIN_FAILED":
            failed_logins[ip] += 1

# ---- STEP 2: apply the rules and make alerts -----------------------------
alerts = []                                        # list of (ip, attack name)
for ip, count in failed_logins.items():
    if count >= FAIL_LIMIT:
        alerts.append((ip, "BRUTE_FORCE"))
for ip, ports in ports_touched.items():
    if len(ports) >= PORT_LIMIT:
        alerts.append((ip, "PORT_SCAN"))

# ---- STEP 3: show alerts and respond (block) -----------------------------
print("========== IDS ALERTS ==========")
if not alerts:
    print("No attacks found. All clear.")
blocked = set()
for ip, attack in alerts:
    print(f"[ALERT] {attack} from {ip}")
    blocked.add(ip)

for ip in sorted(blocked):
    # We only PRINT the firewall command. We do not run it (safe for learning).
    print(f"[RESPONSE] Would block {ip}:  sudo iptables -A INPUT -s {ip} -j DROP")

blocklist_file = script_folder / "blocklist.txt"   # saved next to this python file
with open(blocklist_file, "w") as out:             # save blocked IPs to a file
    out.write("\n".join(sorted(blocked)) + "\n")

# ---- STEP 4: simple graph (each # is one alert) --------------------------
print("\n========== ALERT GRAPH ==========")
for attack, count in Counter(a for _, a in alerts).items():
    print(f"{attack:<12} {'#' * count}  ({count})")
print(f"\nBlocked IPs saved in {blocklist_file}")
