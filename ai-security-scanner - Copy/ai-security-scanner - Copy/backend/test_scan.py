"""
Test script: POST the vulnerable-agent.json file to the scan endpoint and
print a compact summary of the results.

Run from: backend/
Usage: python test_scan.py
"""

import json
from pathlib import Path
import urllib.request
import uuid

TARGET = "http://localhost:8000/api/scan"
FILE = Path(__file__).resolve().parent / "demo-configs" / "vulnerable-agent.json"


boundary = uuid.uuid4().hex
with open(FILE, "rb") as f:
    file_data = f.read()

filename = FILE.name
body = (
    f"--{boundary}\r\n"
    f'Content-Disposition: form-data; name="files"; filename="{filename}"\r\n'
    f"Content-Type: application/json\r\n"
    f"\r\n"
).encode() + file_data + f"\r\n--{boundary}--\r\n".encode()

req = urllib.request.Request(
    TARGET,
    data=body,
    method="POST",
    headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
)

print(f"Scanning: {filename}")
print(f"Endpoint: {TARGET}")
print("=" * 60)

try:
    with urllib.request.urlopen(req, timeout=90) as resp:
        result = json.loads(resp.read().decode())

    overall = result["overall"]
    first_file = result["files"][0]

    print(f"Risk Score     : {overall['risk_score']} ({overall['risk_level']})")
    print(f"Total Findings : {first_file['total_findings']}")
    print(f"Scan Duration  : {first_file['scan_duration']}s")
    print()
    print("FINDINGS:")
    print("-" * 60)

    rule_count = 0
    ai_count = 0
    for finding in first_file.get("findings", []):
        method = finding.get("detection_method", "?")
        icon = "AI" if "llm" in method else "Rule"
        if "llm" in method:
            ai_count += 1
        else:
            rule_count += 1
        print(
            f"  [{icon:4}] [{finding['severity']:8}] "
            f"{finding['category']} - {finding['description'][:60]}"
        )

    print()
    print(f"Rule-based findings : {rule_count}")
    print(f"AI-powered findings : {ai_count}")

except Exception as e:
    print(f"ERROR: {type(e).__name__}: {e}")
