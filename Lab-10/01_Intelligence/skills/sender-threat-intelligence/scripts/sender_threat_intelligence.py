from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys


def run_script(script_path: str, *args: str) -> dict:
    cmd = [sys.executable, script_path, *args]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode == 0:
        try:
            return json.loads(res.stdout)
        except Exception:
            return {"error": "Failed to parse JSON output", "raw_output": res.stdout}
    else:
        return {"error": f"Script exited with code {res.returncode}", "stderr": res.stderr}


def main() -> int:
    parser = argparse.ArgumentParser(description="Investigate a suspicious email sender.")
    parser.add_argument("email_address", help="Email address of the sender")
    args = parser.parse_args()

    email_address = args.email_address.strip()
    if "@" in email_address:
        domain = email_address.rsplit("@", 1)[1]
    else:
        domain = email_address

    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    dns_script = os.path.join(base_dir, "dns-intelligence", "scripts", "dns_intelligence.py")
    url_script = os.path.join(base_dir, "url-intelligence", "scripts", "url_intelligence.py")
    email_script = os.path.join(base_dir, "email-intelligence", "scripts", "email_intelligence.py")

    dns_results = run_script(dns_script, domain)
    url_results = run_script(url_script, f"https://{domain}")
    email_results = run_script(email_script, email_address)

    output = {
        "email_address": email_address,
        "domain": domain,
        "dns_intelligence": dns_results,
        "url_intelligence": url_results,
        "email_intelligence": email_results,
    }

    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
