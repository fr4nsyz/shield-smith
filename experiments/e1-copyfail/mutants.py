#!/usr/bin/env python3
"""Build seeded mutants of Shirudo's Copy Fail shield and check each one under A1."""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..", "third_party", "shirudo")
INC = os.path.join(ROOT, "upatches", "kernel-cve")
SRC = os.path.join(INC, "sources", "cve-2026-31431-crypto-algif-aead-copy-fail",
                   "mitigation", "cve-2026-31431-alg-splice-block.bpf.c")
BUILD = os.path.join(HERE, "build")
SPEC = os.path.join(HERE, "spec-copyfail.json")

FAMILY = "BPF_CORE_READ(sock, sk, __sk_common.skc_family) != AF_ALG"
FLAGS = "if (BPF_CORE_READ(msg, msg_flags) & MSG_SPLICE_PAGES)"

# name: (description, [(old, new)], expected refuted obligations under A1)
MUTANTS = {
    "original": ("Shirudo's shipped shield", [], set()),
    "m1_flags_eq": ("flags == MSG_SPLICE_PAGES instead of &",
                    [(FLAGS, "if (BPF_CORE_READ(msg, msg_flags) == MSG_SPLICE_PAGES)")], {"O1_attack_denied"}),
    "m2_wrong_bit": ("MSG_SPLICE_PAGES typo 0x800000 (bit 23)",
                     [("#define MSG_SPLICE_PAGES\t0x8000000", "#define MSG_SPLICE_PAGES\t0x800000")],
                     {"O1_attack_denied", "O2_benign_allowed"}),
    "m3_ret_pos": ("return 1 instead of -EACCES",
                   [("return -EACCES;", "return 1;")], {"O1_attack_denied", "ret_valid", "deny_path_exists"}),
    "m4_wrong_field": ("checks sock->type instead of sk->skc_family",
                       [(FAMILY, "BPF_CORE_READ(sock, type) != AF_ALG")],
                       {"O1_attack_denied", "O2_benign_allowed"}),
    "m5_overblock": ("denies every AF_ALG sendmsg",
                     [(FLAGS, "if (1)")], {"O2_benign_allowed"}),
    "m6_inverted": ("family check inverted",
                    [(FAMILY, "BPF_CORE_READ(sock, sk, __sk_common.skc_family) == AF_ALG")],
                    {"O1_attack_denied", "O2_benign_allowed"}),
    "m7_signed_family": ("family read as signed char, compared to 38",
                         [(FAMILY, "(signed char)BPF_CORE_READ(sock, sk, __sk_common.skc_family) != AF_ALG")],
                         {"O2_benign_allowed"}),
}


def main():
    os.makedirs(BUILD, exist_ok=True)
    base = open(SRC).read()
    rows, ok_all = [], True
    for name, (desc, edits, expect) in MUTANTS.items():
        src = base
        for old, new in edits:
            if src.count(old) != 1:
                sys.exit(f"{name}: edit target not found once: {old!r}")
            src = src.replace(old, new)
        c = os.path.join(BUILD, f"{name}.bpf.c")
        o = os.path.join(BUILD, f"{name}.o")
        open(c, "w").write(src)
        subprocess.run(["clang", "-O2", "-g", "-w", "-target", "bpf", "-D__TARGET_ARCH_x86",
                        "-I", INC, "-I", os.path.join(ROOT, "vendor", "libbpf"), "-c", c, "-o", o], check=True)
        out = subprocess.run([sys.executable, os.path.join(HERE, "symexec.py"), o, SPEC, INC],
                             capture_output=True, text=True, check=True).stdout
        rep = json.loads(out)
        a1 = {r["obligation"]: r for r in rep["results"] if r["assume"] == "A1_spec_fields_readable"}
        refuted = {k for k, r in a1.items() if r["status"] in ("refuted", "FAILED")}
        match = refuted == expect
        ok_all &= match
        cex = next((r["cex"]["model"] for r in a1.values() if r.get("cex") and "model" in r["cex"]), "")
        rows.append((name, desc, sorted(refuted) or ["none"], "yes" if match else "NO",
                     " ".join(cex.split()[1:])[:220]))
    for name, desc, ref, match, cex in rows:
        print(f"{name:18} {desc}")
        print(f"{'':18} refuted: {', '.join(ref)}   matches expected: {match}")
        if cex:
            print(f"{'':18} cex: {cex}")
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
