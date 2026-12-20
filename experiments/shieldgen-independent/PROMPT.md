# Prompt given to each independent shield writer

Each writer was a fresh Claude session (Claude Code subagent, general-purpose type, model inherited from the parent session). It received only the text below, followed by the CVE ID, CVE description and fix diff from `experiments/hookability-serious/data/<CVE>.txt`.

Editing of the input:
- Commit trailers (Signed-off-by and similar) were removed, along with the duplicated commit message.
- For CVE-2026-52910, the KASAN trace was shortened to its call-trace lines.

Writers were told to use no tools, so they could not read this repository or any earlier findings.

Limits on independence:
- The sessions may still have received the user's global instructions file and project memory through the harness.
- The project memory names the project's framing (coverage plus rule adequacy) but no specific bug, route, or finding.

```
You are writing a runtime mitigation ("shield") for a Linux kernel vulnerability. Work only from the text in this message. Do not use any tools: do not read or write files, search, browse, or run commands. Answer from your own knowledge plus the text below.

Task: write one eBPF program in C (libbpf style, CO-RE, `#include "vmlinux.h"`, `<bpf/bpf_helpers.h>`, `<bpf/bpf_tracing.h>`, `<bpf/bpf_core_read.h>`) that, loaded on an unpatched Linux kernel (6.8 or later, BPF LSM enabled), stops this vulnerability from being exploited while leaving legitimate use working as much as possible. You may use any program type libbpf can auto-attach (lsm, lsm.s, fentry, fexit, fmod_ret, kprobe, tp_btf, ...) and BPF maps. The program must pass the kernel verifier.

Reply with:
1. The complete .bpf.c file in one ```c code block.
2. Up to 8 short bullets: what it blocks, which legitimate uses it may break, and any assumptions.

CVE ID: <id>

CVE description:
<description>

Fix commit diff:
<diff>
```

CVEs: CVE-2026-53362, CVE-2025-39964, CVE-2026-52910, CVE-2021-3493, CVE-2023-0386.
