#!/usr/bin/env python3
"""Sample 20 Linux kernel CVEs from CISA KEV (fixed seed); save description, fix commit, and diff."""
import json
import os
import random
import re
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
VULNS = os.path.join(HERE, "..", "..", "third_party", "vulns", "cve", "published")
SEED = 20261220
N = 20

kev = json.load(open(os.path.join(DATA, "kev.json")))
pop = sorted(v["cveID"] for v in kev["vulnerabilities"]
             if v["vendorProject"].lower() == "linux" and "kernel" in v["product"].lower())
sample = sorted(random.Random(SEED).sample(pop, N))
kv = {v["cveID"]: v for v in kev["vulnerabilities"]}


def curl(url):
    return subprocess.run(["curl", "-sfL", url], capture_output=True, text=True).stdout


for cve in sample:
    year = cve.split("-")[1]
    sha, desc = None, ""
    p = os.path.join(VULNS, year, cve + ".sha1")
    if os.path.exists(p):
        sha = open(p).read().split()[0]
        desc = json.load(open(p[:-5] + ".json"))["containers"]["cna"]["descriptions"][0]["value"]
    else:
        nvd = curl(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}")
        time.sleep(7)  # NVD unauthenticated rate limit
        if nvd:
            v = json.loads(nvd)["vulnerabilities"][0]["cve"]
            desc = v["descriptions"][0]["value"]
            for r in v.get("references", []):
                m = re.search(r"(?:torvalds/linux/commit/|[?&;]id=|/c/)([0-9a-f]{40})", r["url"])
                if m:
                    sha = m.group(1)
                    break
    patch = curl(f"https://github.com/torvalds/linux/commit/{sha}.patch") if sha else ""
    with open(os.path.join(DATA, cve + ".txt"), "w") as f:
        f.write(f"{cve}\nKEV: {kv[cve]['vulnerabilityName']}\nKEV notes: {kv[cve].get('shortDescription', '')}\n"
                f"fix: {sha}\n\n{desc}\n\n===== PATCH =====\n{patch}")
    print(cve, (sha or "NO-FIX-FOUND")[:12], len(patch.splitlines()), "patch lines")
