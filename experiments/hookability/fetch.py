#!/usr/bin/env python3
"""Sample 20 kernel CVEs from 2026 at random (fixed seed) and save description + fix diff for each."""
import json
import os
import random
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
PUB = os.path.join(HERE, "..", "..", "third_party", "vulns", "cve", "published", "2026")
OUT = os.path.join(HERE, "data")
SEED = 20261220
N = 20

ids = sorted(f[:-5] for f in os.listdir(PUB) if f.endswith(".json"))
sample = sorted(random.Random(SEED).sample(ids, N))
os.makedirs(OUT, exist_ok=True)
for cve in sample:
    d = json.load(open(os.path.join(PUB, cve + ".json")))
    desc = d["containers"]["cna"]["descriptions"][0]["value"]
    sha = open(os.path.join(PUB, cve + ".sha1")).read().split()[0]
    patch = subprocess.run(["curl", "-sfL", f"https://github.com/torvalds/linux/commit/{sha}.patch"],
                           capture_output=True, text=True).stdout
    with open(os.path.join(OUT, cve + ".txt"), "w") as f:
        f.write(f"{cve}\nfix: {sha}\n\n{desc}\n\n===== PATCH =====\n{patch}")
    print(cve, sha[:12], len(patch.splitlines()), "patch lines")
