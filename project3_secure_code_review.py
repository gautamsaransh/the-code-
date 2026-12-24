# CodeAlpha Cyber Security Internship - TASK 3: Secure Coding Review (SIMPLE VERSION)
#
# IDEA: A building inspector walks through a house and says:
#   "This window has no lock, this key is under the doormat."
# This program does the same for Python code. It READS a code file (it never runs it),
# looks for dangerous patterns, and tells you the problem, why it is dangerous,
# and how to fix it.
#
# HOW TO RUN (any of these works):
#   1. VS Code: open this file and press the Run (play) button
#   2. Terminal: python project3_secure_code_review.py
#   3. Check your own file: python project3_secure_code_review.py my_code.py

import re
import sys
from collections import Counter
from pathlib import Path

# ---- STEP 0: find the file to check (works from any folder, also in VS Code) ----
script_folder = Path(__file__).resolve().parent     # folder where THIS file is saved

if len(sys.argv) > 1:
    target = Path(sys.argv[1])                      # a file name typed by the user
else:
    target = script_folder / "vulnerable_sample.py" # default demo file

# This demo file is INTENTIONALLY insecure. It is only text that we scan. We never run it.
SAMPLE_CODE = '''import os, pickle, hashlib, sqlite3, subprocess, requests, yaml

DB_PASSWORD = "admin123"
API_KEY = "sk-demo-not-real"

def login(name):
    cur = sqlite3.connect("users.db").cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")

def calculate(text):
    return eval(text)

def ping(host):
    os.system("ping -c 1 " + host)
    subprocess.run("ls " + host, shell=True)

def load(blob, text):
    data = pickle.loads(blob)
    config = yaml.load(text)

def save_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()

def download(url):
    return requests.get(url, verify=False)

app.run(debug=True)
'''
if not target.exists():
    if len(sys.argv) > 1:
        sys.exit(f"Error: file not found: {target}")
    target.write_text(SAMPLE_CODE)
    print(f"(demo file was missing, so it was created: {target.name})")

# ---- STEP 1: the rules ---------------------------------------------------------
# Each rule = (name, text to search, severity, why dangerous, how to fix, ignore if this word is present)
RULES = [
    ("eval() used", "eval(", "HIGH",
     "Runs text as code, so user input can run any command (code injection).",
     "Use ast.literal_eval() for data, or a fixed list of allowed choices.", ""),
    ("exec() used", "exec(", "HIGH",
     "Runs text as code, same danger as eval().",
     "Avoid exec(). Call normal functions instead.", ""),
    ("os.system() used", "os.system(", "HIGH",
     "Builds a shell command from text, so an attacker can add extra commands.",
     "Use subprocess.run([...list of arguments...]) without a shell.", ""),
    ("shell=True used", "shell=True", "HIGH",
     "Starts a shell, which allows command injection.",
     "Keep shell=False (default) and pass arguments as a list.", ""),
    ("Unsafe pickle", "pickle.load", "HIGH",
     "Loading untrusted pickle data can run attacker code.",
     "Use JSON for data exchange.", ""),
    ("Unsafe yaml.load", "yaml.load(", "HIGH",
     "Can build dangerous Python objects from the file.",
     "Use yaml.safe_load().", "SafeLoader"),
    ("Weak hash MD5", "hashlib.md5", "MEDIUM",
     "MD5 is broken and fast to crack.",
     "Use SHA-256, and bcrypt or argon2 for passwords.", ""),
    ("Weak hash SHA1", "hashlib.sha1", "MEDIUM",
     "SHA-1 is broken for security use.",
     "Use SHA-256, and bcrypt or argon2 for passwords.", ""),
    ("TLS check turned off", "verify=False", "MEDIUM",
     "The program will trust fake websites (man-in-the-middle attack).",
     "Remove verify=False.", ""),
    ("Debug mode on", "debug=True", "MEDIUM",
     "Debug mode can expose code and an interactive console to attackers.",
     "Turn debug off in real use.", ""),
]

# Two special rules that need a little more than a simple text search
SECRET_PATTERN = re.compile(r"(password|passwd|secret|api_key|token)\s*=\s*[\"'].+[\"']", re.IGNORECASE)
SQL_MARKS = ['f"', "f'", '" +', "' +", ".format(", '" %', "' %"]     # signs of a built SQL string

# ---- STEP 2: read the file line by line and apply the rules --------------------
findings = []          # each finding = (line number, severity, name, code line, why, fix)
with open(target, encoding="utf-8", errors="replace") as file:
    for number, line in enumerate(file, start=1):
        code = line.strip()
        if code == "" or code.startswith("#"):          # skip empty lines and comments
            continue

        for name, pattern, severity, why, fix, ignore in RULES:
            if pattern in code and not (ignore and ignore in code):
                findings.append((number, severity, name, code, why, fix))

        if SECRET_PATTERN.search(code):
            findings.append((number, "HIGH", "Hardcoded secret", code,
                             "Anyone who sees the code (for example on GitHub) can steal the secret.",
                             "Keep secrets in environment variables, never in the code."))

        if ".execute(" in code and any(mark in code for mark in SQL_MARKS):
            findings.append((number, "HIGH", "Possible SQL injection", code,
                             "The SQL text is built from variables, so an attacker can change the query.",
                             "Use a parameterized query: cursor.execute('... WHERE id = ?', (value,))."))

# ---- STEP 3: print and save the report -----------------------------------------
order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
findings.sort(key=lambda f: (order[f[1]], f[0]))      # most dangerous first

report = [f"SECURE CODE REVIEW REPORT for: {target.name}", "=" * 60]
if not findings:
    report.append("No problems found by these rules. (Manual review is still needed.)")
for number, severity, name, code, why, fix in findings:
    report += [f"[{severity}] Line {number}: {name}",
               f"   Code : {code}",
               f"   Why  : {why}",
               f"   Fix  : {fix}", ""]

counts = Counter(f[1] for f in findings)
report += ["=" * 60, "SUMMARY (each # is one problem)"]
for level in ("HIGH", "MEDIUM", "LOW"):
    report.append(f"{level:<7} {'#' * counts[level]}  ({counts[level]})")
report.append(f"TOTAL   {len(findings)} problems")

text = "\n".join(report)
print(text)

report_file = script_folder / "security_report.txt"
report_file.write_text(text + "\n", encoding="utf-8")
print(f"\nReport saved in {report_file}")
