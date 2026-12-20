# shield-smith: feasibility analysis for semantic verification of security mitigations

Date: 2026-12-20. Status: research plan, no code.

Evidence tags used throughout:
- [V] verified: read in a primary source (repo, paper, official docs) during this analysis.
- [S] secondary: seen only in an abstract, search snippet, or press coverage.
- [U] unchecked: citation from memory, not re-read for this document. Check before relying on it.
- [I] inference or estimate by the author of this document.

---

## 1. Executive assessment

Verdict: worthwhile and technically credible, **if** the scope is narrowed to one decomposed guarantee for one hook class. The general version ("prove a mitigation enforces its security objective on any platform") is not credible as a first goal.

Reasons:

1. The gap is real and the closest system states it explicitly. Shirudo's docs say "shirudo establishes provenance, not correctness" and "it shows who built the upatch, not that the upatch is correct" [V]. Its CBMC and Lean 4 proofs cover its own userspace code (parsers, package format, attestation replay), and "neither covers the kernel or its hooks" [V]. Shields are validated by running reproducers on a test VM [V].
2. Existing eBPF verification is about safety (kernel verifier, PREVAIL, Agni, BCF, Keel, Exoverifier) or functional correctness against hand-written asserts (DRACO, VEP). None of them relates a program to a vulnerability or a kernel-level attack path [V for each tool's stated scope; I for "none of them", since absence is based on search, not proof].
3. The hard part is not the BPF program. For a typical shield, the BPF part is a small predicate (Shirudo's Copy Fail shield checks two fields and returns -EACCES [V]). Proving that predicate equals a spec is easy with SMT [I]. The hard, research-grade parts are:
   - **Coverage**: does every kernel path that triggers the bug pass through the hooked point with a context the predicate sees? This is a property of the kernel, not the shield.
   - **Spec adequacy**: does the spec describe the attack, and only the attack?
   - **Context fidelity**: does the hook context the shield reads equal the data the kernel later acts on (TOCTOU)?
4. A defensible contribution is a framework that makes those three obligations explicit, discharges the BPF one fully, discharges coverage per kernel version with a stated analysis, and turns the rest into named, checkable assumptions in the evidence bundle.

What will not work [I]:
- A universal security IR across eBPF, Java agents, firewalls and userspace agents in year one. The semantics share almost nothing below the policy level (section 8).
- "Lean everywhere". Per-program obligations are bitvector-decidable and belong to SMT. Lean pays off only for trusted semantics, metatheory, and certificate checking (section 5).
- Trusting an LLM-written spec because a proof of it exists. AlphaProof Code, the strongest current example, still has a human review and approve the specification before proofs start [V].

Simplest baseline (required before building anything complex): what Shirudo does today, i.e. replay the exploit reproducer and a benign workload on a test VM before and after load [V]. It is not enough because it checks one or a few concrete contexts on one kernel build. It says nothing about other flag combinations, other syscall paths into the same sink, other kernel versions, or map states. The project is justified only if it demonstrably finds bypasses that this baseline misses (section 9 makes that the primary success metric).

---

## 2. Existing research and tools

### 2.1 Shirudo (OpenAI and Cisco)
- Repo: https://github.com/shirudo-dev/shirudo . Docs: https://docs.shirudo.dev/start/how-it-works.html . BSD-2-Clause, BPF programs dual BSD/GPL [V].
- Shields are called "upatches". Each .upatch is a signed BPF_PROG_TYPE_SYSCALL loader plus the author's program instructions, map initial values and BTF, signed with ML-DSA-87. The kernel checks the loader signature "against the sealed .bpf keyring before the verifier runs" [V].
- Packages (.bee) are built from a Beefile and distributed via an OCI registry with a signed index [V].
- Each load or unload extends a TPM PCR; `shirudo attest` produces TPM quotes, and `attest verify` checks them offline [V].
- Attach kinds include fentry/fexit/fmod_ret, lsm/<hook>, tp_btf, kprobe/kretprobe (+multi), uprobe/uretprobe (+multi), usdt, cgroup_skb, netfilter, xdp, plus non-attached syscall programs for map serialization and a run-once test program [V]. Upatches can also contain livepatches or userspace runtime patching code [V].
- Proofs: CBMC proves bounded properties of shirudo's C; Lean 4 proves properties of models of its algorithms, and "No run checks a Lean 4 model against the C it follows by review" [V]. The docs also say "Language models helped derive the formal specifications. They have not yet been validated, unless otherwise noted" [V].
- Worked example: CVE-2026-31431 ("Copy Fail", AF_ALG). The shield is `SEC("lsm/socket_sendmsg")` and returns -EACCES when the socket family is AF_ALG (38) and `msg_flags` has MSG_SPLICE_PAGES (0x8000000). It is validated by reproducer scripts printing SAFE/BLOCKED before and after load. The docs state the splice is not seen on kernels 4.14 to 6.4 [V]. https://docs.shirudo.dev/upatches/learn/block-tutorial.html
- The Register says Shirudo is a rewrite of Tetragon and that the vendors envision humans checking every shield [S]. https://www.theregister.com/security/2026/11/24/cisco-and-openai-pitch-ebpf-kernel-plugins-as-the-way-to-tame-the-patchpocalypse/5311795
- Reuse: integration target. Shirudo signs the exact bytes this project should analyze, so evidence can be bound to the signed payload digest [I].

### 2.2 Linux eBPF verifier
- It proves safety of the loaded program: bounded execution, memory safety of accesses, type safety of helper arguments, and no kernel pointer leaks to unprivileged users. It does not check what the program decides. Documentation: https://docs.kernel.org/bpf/verifier.html [U].
- Its range analysis has had soundness bugs; see Agni below.
- Reuse: a precondition. Verifier-accepted programs have bounded paths, which makes exhaustive symbolic execution tractable (DRACO's argument) [S].

### 2.3 PREVAIL
- Gershuni et al., PLDI 2019. Abstract-interpretation verifier using the Zone domain; supports loops; evaluated on real programs from Linux, Cilium, OVS and Suricata [S]. Paper: https://vbpf.github.io/assets/prevail-paper.pdf . Repo: https://github.com/vbpf/ebpf-verifier
- Verifies safety, not decision correctness.
- Reuse: possibly its abstract domains for invariant inference on stateful (map-using) shields [I].

### 2.4 VEP
- Wu et al., NSDI 2025. VEP-C verifies annotated eBPF C, VEP-compiler emits annotated bytecode, and VEP-eBPF is a small in-kernel proof checker. It aims at functional correctness beyond memory safety, but annotations are manual [S]. https://www.usenix.org/conference/nsdi25/presentation/wu-xiwei
- Gap: the specs are program-level Hoare annotations, with no notion of vulnerability, hook coverage or attack trace.
- Reuse: its annotation-to-bytecode proof transfer is a model for source-to-bytecode correspondence if source-level specs are ever needed [I].

### 2.5 Exoverifier
- Proof-carrying code for BPF: formal BPF semantics and safety definition, plus Lean proof generators (abstract interpretation, and symbolic execution with SAT). Proofs are checkable by Lean's kernel or external checkers [S]. https://github.com/uw-unsat/exoverifier
- It targets safety only. The repo dates from 2021, so it is likely Lean 3, not Lean 4 [I, check].
- Reuse: design reference for a Lean BPF semantics.

### 2.6 BCF and Keel
- BCF: an RFC patch series (Hao Sun, Nov 2025). The verifier asks userspace (cvc5) for a proof when its abstraction is too coarse; a roughly 5k LOC in-kernel checker validates the proof. It reports "403 of 512 previously rejected programs can be verified" [V]. https://lkml.iu.edu/2511.0/06798.html
- Keel (Cai, Chang, Nagarakatte, arXiv 2611.11117): a formally verified in-kernel checker for BCF certificates, specified in Lean and refined to an embedded C fragment. It found 13 bugs in BCF's checker, including forged certificates that make the kernel accept unsafe programs. Its carried proofs are about safety refinement conditions, not program functionality [V, partly from summary]. https://arxiv.org/abs/2611.11117
- TUM's LPC 2026 talk "Proof-Carrying Verification for eBPF" describes a restricted certificate language, with a preliminary prototype [V]. https://lpc.events/event/20/contributions/2440/
- Reuse: the certificate idea and cvc5 proof plumbing. These systems are the closest prior work on SMT certificates for BPF, but none of them states security properties.

### 2.7 Agni
- Vishwanathan et al., CAV 2023. It extracts the kernel verifier's range-analysis C into SMT and checks soundness; it synthesizes BPF programs that expose bugs; it is reported to be used in kernel CI [S]. https://github.com/bpfverif/agni , https://people.cs.rutgers.edu/~sn349/agni/
- Relevance: a method precedent for extracting kernel C semantics into SMT automatically. That is the same problem as extracting hook-context semantics (section 4.5).

### 2.8 DRACO
- Lu, Tang, Paper, Kogias (Imperial), eBPF workshop 2024. KLEE-based exhaustive symbolic execution of eBPF with user asserts and helper models, initially for XDP [S]. https://marioskogias.github.io/docs/draco.pdf
- **This is the closest existing tool to the BPF part of the MVP.** The project must not re-implement DRACO and call it new. The differences have to be the policy and vulnerability layer, coverage, adequacy and evidence (section 12).

### 2.9 CBMC and KLEE
- CBMC: bounded model checking of C; Shirudo already uses it for its own C [V]. https://www.cprover.org/cbmc/ [U]
- KLEE: symbolic execution on LLVM IR. https://klee-se.org/ [U]
- Both could analyze shield C source, but source is not what runs: CO-RE relocation, clang codegen and verifier rewrites intervene. Verify at bytecode instead (section 4.5) [I].

### 2.10 Jitterbug, Serval, K2
- Jitterbug (OSDI 2020) specifies and verifies BPF JIT correctness, built on Serval (SOSP 2019) [S]. K2 (SIGCOMM 2021) synthesizes optimized BPF with an SMT encoding of BPF semantics [S]. https://k2.cs.rutgers.edu/
- Reuse: existing SMT encodings of BPF instruction semantics, and Jitterbug's argument for trusting the JIT below the bytecode level.

### 2.11 Mechanized eBPF ISA semantics
- "Formalizing the Linux eBPF Core ISA: A Mechanized Operational Semantics" (Rocq, OOPSLA 2026) [S]. https://people.rennes.inria.fr/Jean-Pierre.Talpin/papers/oopsla26.pdf
- Reuse: a reference for validating our SMT encoding, for example by differential testing of instruction semantics.

### 2.12 Hook placement and coverage
- PeX (USENIX Security 2019): static analysis of missing, inconsistent or redundant permission checks, LSM hooks included, with an indirect-call resolution technique (KIRIN). It found 36 errors in 4.18.5, 14 of them confirmed [S]. https://www.usenix.org/conference/usenixsecurity19/presentation/zhang-tong , code https://github.com/lzto/pex
- Carleton thesis (Findlay) on eBPF confinement notes that LSM hook placement is not formally verified [S]. https://people.scs.carleton.ca/~soma/pubs/students/william-findlay-mcs.pdf
- Watson, "Exploiting Concurrency Vulnerabilities in System Call Wrappers", WOOT 2007: TOCTOU against interposition [U].
- Relevance: the coverage obligation (section 3) is a hook-placement question. PeX is the most reusable prior work.

### 2.13 AI-assisted formal verification
- AlphaProof Code (Google DeepMind, 2026-11-10): Lean 4 proofs over compiled AArch64 machine code of libsignal, with 23 headline theorems. A trusted AArch64 semantics (476 instructions, about 8k lines of Lean) is validated by lockstep testing against Unicorn and Sail, not proven. A spec-writer agent drafts specs "under close guidance from the user", the user approves specs before proofs, proof agents cannot edit specs, and a gatekeeper compares against a held-out spec copy. Proofs and semantics are released (Apache 2.0); the agent framework does not appear to be [V, partly from summary]. https://github.com/google-deepmind/code-verification , paper https://google-deepmind.github.io/code-verification/
- Reuse assessment of https://github.com/google-deepmind/code-verification [V, from the repo README, `arm64-semantics/`, `Arm64/Trusted/Process/Semantics.lean` and `comparator/`]:
  - The machine model is userspace only. `ElfRunsTo` is a "Whole-binary specification over raw AArch64 ELF64 `ET_EXEC` bytes", run at EL0 with a modeled syscall subset. It has no kernel or EL1 state, no interrupts and no page tables. It cannot express a JITed BPF program running inside the kernel at an LSM hook.
  - The repo has no BPF or kernel content (in the files read).
  - The agent framework, orchestrator and gatekeeper agents are not released. `comparator/` holds only configs and wrappers around Lean's `lake comparator`.
  - The cost is high: Lean v4.36.0 (comparator scripts say v4.35.0), Rust 1.98.1, and "several hours, ~15-34 GiB peak RAM" to build. Full comparator replay of the computational proofs exceeded 24h on a 128 vCPU machine.
  - Reusable for this project:
    - (a) The process: human-approved frozen spec, and `lake comparator` checking that proofs match a held-out statement copy.
    - (b) Trust-layering discipline: `scripts/axiom-audit`, `scripts/tcb-map`, and the TRUSTED_BASE.md tier format.
    - (c) Possibly `AsmCore`, which the source calls an "ISA-agnostic" `Process.Machine` interface, plus the `ProofLib` symbolic-execution tactics (`sym_step`, `sym_block`, ...). A BPF ISA instance of `AsmCore` might reuse them for phase 4 [I: unverified whether `AsmCore` assumes an ELF process model that BPF lacks].
    - (d) Its validation method for a trusted ISA model (lockstep against Unicorn and Sail) applied to our BPF encoding (for example against the kernel interpreter).
  - Not a fit as the MVP verification engine. Per-shield obligations are small bitvector queries that SMT discharges in seconds [I]. A Lean-per-program pipeline at this scale costs orders of magnitude more and still would not model the kernel.
- VERINA, a benchmark for verifiable code generation [S]: https://arxiv.org/abs/2505.23135
- Clover, closed-loop verifiable code generation [U]: https://arxiv.org/abs/2310.17807
- Relevance: AlphaProof Code is the right template for process (a human-approved, frozen spec; agents prove against it). It is also the strongest evidence that the trusted semantics, not the proof, is the weak link. That transfers directly here: the trusted parts are the hook-context model and the kernel coverage analysis.

### 2.14 Gaps that remain [I]
1. No tool found states a mitigation's correctness relative to a vulnerability: attack predicate, hook coverage, and the shield decision together.
2. No tool found produces evidence bound to a signed shield artifact and a specific kernel build (BTF hash).
3. No public benchmark of security shields with known-correct, buggy, bypassable and over-restrictive variants was found.

---

## 3. Precise problem definition

### 3.1 Objects
- K: the kernel at a specific version and config, identified by its BTF hash.
- S: the vulnerable sink, a kernel location or condition whose reachability with attacker-influenced state constitutes the bug. For Copy Fail: the AF_ALG sendmsg path processing MSG_SPLICE_PAGES data [I, from the Shirudo description].
- Trig(t): the trigger predicate over kernel execution traces t; it means t reaches S in the exploitable condition.
- H: the set of hook points the mitigation attaches to.
- ctx_h: the typed context visible to a program at hook h, from BTF.
- M_h: the BPF bytecode attached at h, as loaded (post CO-RE relocation).
- sigma: BPF map state; Inv: a map invariant.
- Phi = (Attack_h, Benign_h): the policy. Attack_h(ctx) means this context is part of an attack. Benign_h(ctx) means this context must remain allowed.

### 3.2 The end-to-end property (what the user actually wants)
For all traces t of K with M attached: not Trig(t), and every benign workload trace still completes.

This cannot be proven directly for Linux. It is decomposed into obligations with an explicit owner each.

### 3.3 Obligations
- O1, decision soundness (BPF, provable): for all ctx and all sigma satisfying Inv, Attack_h(ctx) implies M_h(ctx, sigma) returns deny.
- O2, decision precision (BPF, provable): for all ctx and all sigma satisfying Inv, Benign_h(ctx) implies M_h returns allow.
- O3, state invariant (BPF, provable): every program that writes maps preserves Inv. That includes the shield's own programs and, as an assumption, no other writer: the maps must be frozen or private.
- O4, enforcement semantics (platform, assumed and tested): at an LSM hook, a negative return aborts the operation before S. This holds for LSM hooks by kernel design, but not for kprobe or fentry, which cannot deny. A fmod_ret target must be in the modifiable allowlist.
- O5, coverage (kernel, partially provable per version): for all t, Trig(t) implies some event e in t at some h in H with Attack_h(ctx(e)) evaluated on the data the kernel later uses. This includes the TOCTOU condition: the ctx fields read are kernel-owned copies, not user memory read later.
- O6, adequacy (spec, checkable but not provable): Attack and Benign capture the vulnerability, checked against concrete witnesses and mutations (section 3.5).

Shields today rely on all six obligations, and only the reproducer test touches them, empirically [V for Shirudo's practice; I for the decomposition].

### 3.4 What "semantically correct" can mean in an initial prototype [I]
- Fully provable: O1, O2, O3 on the loaded bytecode, relative to a trusted model of BPF semantics, helpers and ctx field typing.
- Per-kernel-version evidence, not a proof: O5, via static reachability from syscall entry points to S, showing all paths dominate a call to the hook. The result is sound only up to indirect-call resolution and the analysis's assumptions, which are listed.
- Named assumptions: O4 and the trusted base.
- Checked: O6, against an exploit witness, a benign corpus, and mutation and vacuity tests.

### 3.5 Avoiding vacuous or wrong specs
- **Non-vacuity**: Attack_h and Benign_h must each be satisfiable, must be disjoint, and M must have at least one allow path and one deny path (a deny-all shield fails O2; an allow-all fails O1).
- **Exploit witness**: run the reproducer on a vulnerable kernel with a tracing program at each h. Record the concrete ctx values and require Attack_h(ctx_witness). This ties the spec to a real attack, not to the author's idea of one.
- **Benign corpus**: record ctx at h during benign workloads (for AF_ALG, for example kcapi tests, cryptsetup, and openssl afalg engine runs [I]). Require Benign_h on all of them, and the solver checks O2 against them.
- **Spec mutation**: weaken or strengthen Attack (drop a conjunct, widen a bitmask). If the shield still verifies against the mutated spec, report that the spec is not constraining that field. This is mutation testing applied to specs.
- **Over-restriction report**: compute and show the set {ctx : M denies and not Attack}, i.e. collateral, as a symbolic description plus samples. A human decides whether it is acceptable.
- **Independent spec authorship**: the spec author must not be the shield author (section 7).

---

## 4. Proposed architecture

### 4.1 Components and data flow
1. Input: a Shirudo .upatch or a plain BPF ELF, the target kernel BTF, a vulnerability descriptor, and a policy spec.
2. **Artifact loader**: extracts the exact instructions, maps and BTF; applies CO-RE relocations against the target BTF; records the digest of the signed payload and the BTF hash.
3. **Context model generator**: from BTF plus a hook schema library, it produces typed symbolic ctx and the memory reachable through PTR_TO_BTF_ID pointers, as symbolic values with type and nullability constraints.
4. **BPF symbolic executor**: bitvector semantics of the BPF ISA plus helper models, encoding all paths of M_h to SMT-LIB.
5. **Spec compiler**: compiles the policy DSL to SMT-LIB predicates over the same ctx symbols.
6. **Obligation engine**: builds O1 to O3 and the non-vacuity, disjointness and mutation queries, then calls Z3 or cvc5.
7. **Coverage analyzer** (separate, per kernel version): static reachability over the kernel's LLVM IR or source, from syscall entries to S, checking that the hook call dominates.
8. **Witness harness**: runs the reproducer and benign workloads in VMs (virtme-ng [U]) with tracing programs; records ctx witnesses; replays them against M concretely as a cross-check of the symbolic model.
9. **Evidence bundle writer**: a JSON report plus SMT queries and solver proofs (cvc5 proof output), bound to the payload digest, BTF hash, spec hash and tool version.
10. **Counterexample renderer**: maps an SAT model back to hook ctx fields, then to a syscall sketch, and where possible to a concrete reproducer program.

### 4.2 Trust boundaries [I]
- Untrusted: the shield author (human or AI), the spec author until review, the symbolic executor search, the coverage analyzer's heuristics, and the counterexample renderer (counterexamples are validated by concrete replay, so they need no trust).
- Proof-producing, untrusted: the symbolic executor plus SMT solver producing proofs.
- Proof-checking, trusted:
  - Phase 1: the SMT solver (trusted outright).
  - Later: a cvc5 proof checked in Lean (lean-smt or similar [U]), so trust moves to Lean's kernel plus the encoding.
- Trusted base, always: the BPF semantics encoding, helper models, ctx model (BTF interpretation), CO-RE relocation, LSM enforcement semantics (O4), the kernel verifier's rewrites and the JIT, and the human-approved spec.

### 4.3 Implementation-to-model correspondence
- Analyze the post-relocation bytecode that Shirudo will load, not the C source. Correspondence for the BPF part is then structural: the model is the instructions [I].
- Residual gap 1: the kernel verifier rewrites instructions (ctx access conversion, helper inlining, dead code removal) before JIT. Treat this as trusted for the MVP. Cross-check with `bpftool prog dump xlated` in the VM and concrete replay of the witness ctxs.
- Residual gap 2: JIT correctness. Trusted; Jitterbug covers some JITs [S].
- Residual gap 3: BTF-typed kernel memory reads. The model treats each field read as an unconstrained symbolic value of the field type, so O1 must hold for any value. That is sound but possibly imprecise. Precision is added only via explicit, listed kernel invariants, for example "sk is non-null at socket_sendmsg".
- Kernel side (O5): correspondence is between the coverage analyzer's view (LLVM IR of the exact kernel build) and the running kernel, so require the analysis to run on IR built from the same config and commit.

---

## 5. Formal foundations

What is needed, and why each piece earns its place:

- **State-transition system over hook events**: kernel execution abstracted to sequences of hook events (h, ctx, verdict). O5 is a safety property (no trace reaches S unguarded). The O1 to O3 obligations are per-event Hoare triples {Inv and Attack(ctx)} M_h {ret < 0 and Inv}.
- **Bitvector SMT (QF_ABV)**: BPF is 64-bit registers plus a 512-byte stack plus maps. With bounded paths after the verifier, O1 to O3 are decidable in QF_ABV. This is the workhorse.
- **Abstract interpretation**: needed only for stateful shields, to infer candidate Inv for maps (or users write Inv and the engine checks inductiveness). PREVAIL's domains are a candidate [I].
- **Temporal logic and model checking**: needed only when a policy spans events ("deny write after open with flag X"). Express such policies as safety automata (past-time LTL compiled to a monitor state in maps). Then prove the shield implements the monitor via the same Hoare obligations. Out of MVP scope.
- **Separation logic and refinement types**: not needed. BPF has no heap aliasing beyond maps and typed kernel pointers; the verifier already discharges memory safety. Adding them would duplicate VEP and the verifier [I].
- **Lean 4**: three uses only.
  1. A reference semantics of the BPF subset and the policy DSL, with a proof that the SMT encoding matches the reference semantics. This can be done by verified compilation of the encoder or by differential testing first.
  2. Metatheorems about the obligation decomposition: if O1, O2, O4 and O5 hold, then the end-to-end property in 3.2 holds under the stated trace model. This is a one-time proof and the most intellectually valuable Lean artifact.
  3. Checking cvc5 proofs for O1 to O3, so the solver leaves the trusted base.
  Per-program proofs are not written in Lean by hand.
- **Symbolic execution**: the means of producing the SMT encoding; all paths enumerated because the program is verifier-bounded.

---

## 6. eBPF MVP

### 6.1 Problem
Given a single-hook or few-hook BPF-LSM shield, a target kernel, and a policy spec, the tool decides O1, O2 and O3 with proof or counterexample, checks O6 against witnesses, and reports O5 as evidence for that kernel version.

### 6.2 Concrete case: CVE-2026-31431 (Copy Fail), using Shirudo's own shield
Why this case [I]:
- It exists, is public, comes with reproducers, and is Shirudo's flagship tutorial [V].
- The shield is small, so the MVP can be correct, not just plausible.
- It has a non-trivial coverage question.
- The Shirudo docs themselves chose between three hooks (fmod_ret on af_alg_sendmsg was rejected as not modifiable, and lsm/socket_create blocks too much) [V]. That is exactly the over-restriction versus coverage trade-off the tool should make explicit.

Vulnerability descriptor (YAML, illustrative):
```
cve: CVE-2026-31431
kernel_range: [6.5, <fix commit a664bf3d603d>]   # per Shirudo docs, splice path absent before 6.5
sink: af_alg sendmsg path with MSG_SPLICE_PAGES
witness: reproducers/cve-2026-31431-repro.py
```

Policy spec (DSL, illustrative):
```
hook lsm/socket_sendmsg(sock: socket*, msg: msghdr*, size: int)
attack  := sock->sk->__sk_common.skc_family == AF_ALG
           && (msg->msg_flags & MSG_SPLICE_PAGES) != 0
benign  := sock->sk->__sk_common.skc_family == AF_ALG
           && (msg->msg_flags & MSG_SPLICE_PAGES) == 0
       ||   sock->sk->__sk_common.skc_family != AF_ALG
verdict := deny(attack) with errno < 0, allow(benign) with 0
```

Proof obligations generated:
- O1: for all symbolic sock, msg fields: attack implies r0 is a negative errno (r0 interpreted as s32).
- O2: benign implies r0 == 0.
- Non-vacuity: attack and benign are satisfiable and disjoint; M has both a deny and an allow path.
- Witness: the ctx recorded from the reproducer satisfies attack.
- Benign corpus: every recorded benign ctx satisfies benign, and M allows it by concrete replay.
- O5 report, per kernel version: all call paths from syscall entries to the AF_ALG sendmsg operation pass `security_socket_sendmsg` with the same msghdr. The analysis must specifically examine any in-kernel callers that reach `ops->sendmsg` through a no-LSM path (for example a `*_nosec` send variant). Whether such paths exist for AF_ALG on 6.5+ is an open question the MVP must answer, not assume [I].
- TOCTOU check: msg_flags is a kernel copy at this hook, so it is safe. If the policy read iov contents, that would be user memory and would be flagged [I, verify against source].

### 6.3 How the program is analyzed
1. Extract the program from the .upatch (Shirudo format, signed sections) [V for format] or from the ELF section `lsm/socket_sendmsg`.
2. Relocate against target BTF, then disassemble.
3. Symbolically execute. The ctx is r1, a pointer to the hook arguments array (u64 per argument for BPF-LSM). Pointer loads through BTF types produce fresh symbols tied to field identity: (base symbol, BTF field path).
4. The spec compiler binds the same (base, field path) symbols, so spec and program refer to identical kernel values. This binding is the core of implementation-to-model correspondence at the ctx boundary [I].

### 6.4 Counterexample presentation
Example: a mutant that checks `msg_flags == MSG_SPLICE_PAGES` instead of using `&`. The output:
```
O1 FAILED at lsm/socket_sendmsg
  sk.family = 38 (AF_ALG)
  msg.msg_flags = 0x08000040 (MSG_SPLICE_PAGES | MSG_DONTWAIT)
  program returns 0 (allow) via path pc 0,3,7,12
  spec: attack holds -> expected deny
  replay: concrete re-run of bytecode on this ctx returns 0 (confirmed)
  hint: a sendmsg/splice with MSG_DONTWAIT reaches the sink unblocked
```
The concrete replay through a userspace BPF interpreter (for example ubpf or rbpf [U]) validates every counterexample against the model. A later stage synthesizes a syscall sequence and runs it in the VM.

### 6.5 Evidence on success
JSON bundle containing:
- the payload digest, BTF hash and spec hash;
- per-obligation status (proved / refuted / assumed / evidence-only) with solver, version and time;
- SMT-LIB queries and cvc5 proofs;
- witness and benign corpus hashes, the mutation results table, the collateral description, and the coverage report with its assumptions;
- the full list of trusted components.

Shirudo could carry the bundle alongside the .bee, but it does not read or enforce it; the Beefile `fixes` field is unchecked by targets today [V]. Enforcement integration is a later phase.

### 6.6 Explicit MVP exclusions
- Multi-event, temporal policies.
- Shields that mutate kernel state or use bpf_send_signal or override.
- kprobe and fentry shields, which cannot deny.
- uprobe and Java shields.
- XDP and netfilter shields.
- Proof of O5; only evidence is in scope.
- Lean proof checking.
- AI generation loop.
- Multiple kernel architectures; x86-64 only.

### 6.7 Restricted class of mitigations for the MVP
- BPF-LSM programs (`lsm/*`, not sleepable), deny-or-allow verdicts.
- Reads of hook arguments through BTF pointers up to a fixed depth.
- Optional read-only maps (allowlists) frozen at load.
- No tail calls, no global mutable state, no loops beyond verifier-bounded ones.

---

## 7. AI integration

### 7.1 Loop
1. The agent reads the CVE, fix commit and reproducer.
2. The agent proposes a hook choice, a shield, and a candidate spec.
3. The framework runs: witness check, then O1 to O3, mutation, collateral and coverage.
4. Counterexamples go back to the agent as structured ctx values plus path.
5. The loop repeats.

### 7.2 What can be automated [I]
- Shield code revision against a fixed spec: yes. Counterexamples are concrete and machine-readable, the same pattern as AlphaProof Code's proof agents working against a frozen spec [V].
- Witness capture and benign-corpus collection: yes, as scripted VM runs.
- Candidate spec drafting: yes, but only as a draft.
- Hook selection: partly. The coverage analyzer can rank candidate hooks by whether they dominate the sink and by the size of their collateral.

### 7.3 What requires human review [I]
- Approving the spec (Attack and Benign) and the vulnerability descriptor. This is the security decision. Rule: the agent that writes the shield must not be able to edit the approved spec. A spec change re-enters review (mirrors AlphaProof Code's gatekeeper [V]).
- Accepting collateral (over-restriction) and accepting O5 assumptions.
- Interpreting "evidence-only" coverage results.

### 7.4 Why an accepted proof does not validate an LLM spec
The proof shows that M matches the spec. It is silent on whether the spec matches the bug. The defenses are the ones in 3.5:
- the witness from a real exploit run;
- the benign corpus from real workloads;
- spec mutation;
- independent authorship: two agents, or an agent plus a human, write the spec without seeing the shield, then the two specs are compared for equivalence by SMT and disagreements are shown to a human.

Measure how often the independent specs disagree; that is an evaluation result in itself.

---

## 8. Platform independence

### 8.1 Genuinely shared [I]
- The obligation structure: decision soundness, decision precision, state invariant, enforcement semantics, coverage, adequacy.
- The policy DSL core: typed predicates over event records.
- The evidence bundle format and the counterexample format.
- The witness and benign-corpus methodology.
- The spec review workflow.

### 8.2 Platform-specific, not shareable [I]
- Program semantics: BPF bytecode vs JVM bytecode vs nftables vs userspace binaries.
- Event schemas and what the program can observe.
- Enforcement semantics (O4).
- Coverage analysis (O5): kernel call graph vs JVM class hierarchy vs network topology.

### 8.3 Recommendation
- Common frontend (DSL, obligation definitions, evidence format) and an interface each backend implements: `encode(program, hook) -> SMT`, `ctx_schema(hook)`, `coverage(sink, hooks) -> report`.
- Independent backends. No shared program IR until two backends exist and show real overlap.
- A universal security spec language is practical only at the predicate-over-events level, and that is a small language. Anything richer (temporal, data flow) will be backend-specific first [I].

### 8.4 Second platform candidates
In order, Shirudo's attach kinds cgroup_skb or netfilter BPF (same ISA, new event schema, cheap), then nftables rulesets (decidable, with prior art in firewall analysis such as Margrave and Batfish [U]), then Java agent upatches (expensive) [I].

---

## 9. Evaluation methodology

### 9.1 Benchmark (ShieldBench)
- Sources: Shirudo's shipped upatches [V that they exist; count unchecked]. Plus a few hand-ported mitigations for well-known kernel CVEs where a BPF-LSM mitigation is natural (for example AF_ALG, io_uring, unprivileged user namespace, and module-loading paths) [I].
- Each entry is a CVE, a vulnerable kernel build, a fix commit, a reproducer, a benign workload, a reference spec, and shield variants:
  1. correct;
  2. bit-level bug (== vs &, wrong field, sign of the errno, wrong offset via a stale CO-RE assumption);
  3. bypassable (correct predicate, wrong or incomplete hook);
  4. over-restrictive (blocks the whole family or syscall);
  5. passes the kernel verifier and the shipped reproducer, but fails on a variant reproducer;
  6. two independent correct implementations.
- Ground truth: the variant reproducer runs in the VM, plus manual analysis.

### 9.2 Metrics
- Soundness of O1 to O3: zero false "proved" on known-bad variants (any instance is a bug in the tool or model).
- Detection: the fraction of bad variants flagged, split by obligation (O1/O2 vs O5 vs O6).
- False positives: refuted or unknown on correct variants, broken down by cause (model imprecision, missing kernel invariant).
- Verification time per obligation; coverage-analysis time per kernel version.
- Spec effort: DSL lines, and human minutes to review an AI-drafted spec.
- Counterexample quality: the fraction that replay concretely, and the fraction turned into a working VM reproducer.
- Agreement rate between independently authored specs.

### 9.3 Baselines for a fair comparison
1. Kernel verifier (accepts everything well-formed).
2. PREVAIL (same).
3. Shirudo-style reproducer testing.
4. DRACO with hand-written asserts given the same spec. This isolates what the policy layer adds over plain functional verification.
5. Coverage-guided fuzzing of hook ctx via a userspace BPF interpreter.

Give each baseline the same spec information, and report effort alongside detection.

### 9.4 What counts as a research contribution, not integration [I]
- A detection result: bad shields that pass the verifier and the shipped reproducer, but are found by the framework, especially the type 3 and type 5 variants (coverage and context bugs).
- A formal account (with Lean metatheory) of when per-hook proofs compose into an end-to-end no-trigger guarantee, including the TOCTOU side condition.
- A measured answer on spec adequacy: how often AI-drafted specs are wrong, and how much witness, mutation and independent-authorship checks catch.

---

## 10. Implementation roadmap

All durations are estimates for one experienced person, part-time to full-time [I].

### Phase 0: feasibility (6 to 8 weeks)
- Objectives: validate the three central assumptions with kill experiments E1 to E3 (section 13).
- Work: pull Shirudo, inventory its upatches by attach kind and statefulness, hand-encode the Copy Fail shield to SMT, and prototype coverage for one sink.
- Deliverables: a written go or no-go note, and an inventory table.
- Dependencies: a test VM with kernels 6.5+ (vulnerable and fixed).
- Risks: shields are too trivial (contribution thin), or coverage analysis is too imprecise.
- Success: E1 and E2 pass.
- Public: a blog post on the Shirudo shield inventory and the obligation decomposition.

### Phase 1: MVP (about 3 months)
- Objectives: section 6, end to end, on Copy Fail plus 3 to 5 more single-hook shields.
- Work: artifact loader with CO-RE, BTF ctx model, BPF symbolic executor, DSL, obligation engine, witness harness, evidence bundle.
- Deliverables: `shield-smith verify <upatch> --spec --btf` producing proof or counterexample, plus a reproducible demo script.
- Dependencies: Z3 and cvc5, libbpf, virtme-ng [U].
- Risks: imprecise ctx modeling causing false alarms; helper modeling scope.
- Success: all seeded bit-level bugs are found with confirmed replay, and no false "proved".
- Public: a demo video and repo release.

### Phase 2: ShieldBench and evaluation (2 to 3 months)
- Objectives: section 9 benchmark with at least 10 CVEs and their variants, plus baseline comparisons.
- Deliverables: the benchmark repo and an evaluation report.
- Risk: building ground truth is laborious.
- Success: at least one real Shirudo shield issue found, or a clean result with documented coverage.
- Public: the benchmark release, and a workshop paper (for example an eBPF workshop) [I].

### Phase 3: coverage analysis (3 to 6 months, research risk)
- Objectives: make O5 evidence precise enough to catch type 3 variants.
- Work: kernel LLVM IR call-graph analysis reusing PeX ideas, sink-to-hook dominance, and ctx data flow (same msghdr object, TOCTOU).
- Risk: indirect calls and per-version build cost.
- Success: catches all seeded hook bypasses on the benchmark, with a stated false-alarm rate.

### Phase 4: Lean metatheory and proof checking (3 months, parallelizable)
- Work: Lean reference semantics for the BPF subset, the composition theorem, and cvc5 proof checking. First evaluate whether DeepMind's `AsmCore` interface and `ProofLib` tactics can host a BPF machine instance (section 2.13), and adopt their axiom-audit and comparator workflow regardless.
- Success: O1 to O3 evidence is checkable without trusting the solver.

### Phase 5: AI loop and stateful shields (3 months)
- Work: an agent harness with a frozen spec, independent spec authoring, map invariants, and multi-event policies.

### Phase 6: second platform (open)
- Network BPF first (section 8.4).

Total to a credible paper-level result (phases 0 to 3): about 12 to 15 months [I].

---

## 11. Major risks

1. **Thin contribution**: if most real shields are two-field predicates, O1 and O2 are trivial and DRACO-like tools already cover them. Mitigation: the contribution must be O5 and O6, and phase 0 must confirm that real shields have non-trivial coverage questions.
2. **Coverage is intractable**: kernel indirect calls and per-config builds make sink-to-hook dominance imprecise. Mitigation: per-sink manual summaries plus automated checks, with the evidence-only status stated honestly.
3. **Context model unsoundness**: a hook argument the model treats as kernel-owned might be user-controlled later (TOCTOU), or BTF field semantics might be wrong. Mitigation: concrete witness replay, and a field-provenance table reviewed per hook.
4. **Spec circularity**: the same agent writing shield and spec. Mitigation: independent authorship and human approval (section 7.3).
5. **Kernel drift**: the evidence is per BTF hash, and a new kernel needs re-verification. Mitigation: make re-verification cheap, and fail closed in the report.
6. **Upstream churn**: Shirudo is pre-release and its format may change [V that it is pre-release per secondary sources; format churn I]. Mitigation: keep the plain-ELF input path first-class.
7. **Overreach**: building platform abstraction before the eBPF result exists. Mitigation: the phase gates above.

---

## 12. Research novelty

What could be publishable [I]:
- Formulating mitigation correctness as decision soundness and precision plus coverage plus adequacy, with a machine-checked composition theorem and an explicit TOCTOU side condition.
- An empirical study: real and seeded shields that pass verifier and reproducer checks but fail. This is the paper's main evidence.
- Spec adequacy for AI-generated mitigations: a measured result on witness, mutation and independent-authorship checks.
- ShieldBench as a community artifact.

What is not novel and must be credited:
- symbolic execution of BPF (DRACO, K2);
- SMT encoding of BPF (Jitterbug and Serval, K2);
- proof-carrying BPF (Exoverifier, BCF, Keel, TUM);
- permission-check placement analysis (PeX);
- agentic proofs against frozen specs (AlphaProof Code).

Closest competitors and how to differ:
- DRACO: add the policy and vulnerability layer, coverage and evidence.
- PeX: apply it to dynamically attached BPF-LSM shields and a specific sink, rather than kernel-wide check consistency.

Novelty claims must be re-checked against a literature search right before submission. This document's search was not exhaustive.

---

## 13. First 30 days

Week 1
- Clone Shirudo; inventory every shipped upatch (attach kind, hooks, map use, lines of BPF). Output: `notes/shirudo-inventory.md`.
- Build the Copy Fail lab: a VM with a vulnerable 6.5+ kernel and the fixed kernel; run Shirudo's reproducers before and after shield load; record exact kernel commits and BTF hashes.

Week 2: experiment E1 (BPF obligations)
- Hand-write the SMT-LIB for the Copy Fail shield's bytecode and the spec.
- Prove O1 and O2.
- Create 5 mutants (== vs &, wrong field, return 1, swapped family constant, CO-RE field mismatch) and confirm each is refuted with a replayable model.
- Kill criterion: if the ctx model cannot express the field reads soundly in about a week, rethink the ctx modeling approach.

Week 3: experiment E2 (coverage)
- On the vulnerable kernel's source or LLVM IR, enumerate all paths into the AF_ALG sendmsg operation and check whether every one passes `security_socket_sendmsg` with the same msghdr.
- Record the time spent and the imprecision.
- Kill criterion: if a definite answer for this one sink is out of reach, O5 stays manual, and the research claim shifts to O6.

Week 4: experiment E3 (adequacy) and the decision
- Have an LLM draft the spec from the CVE text alone, and a second spec independently.
- Check both against the witness and the benign corpus, and compare them by SMT equivalence.
- Write the phase 0 go or no-go note, then pick the MVP implementation language. Recommended:
  - Rust for loader, symbolic executor and obligation engine, with SMT-LIB text to Z3 and cvc5 subprocesses so solvers can be swapped and proofs captured;
  - Lean 4 with Lake for phase 4;
  - Python only for the benchmark and VM harness.

Proposed repository layout (to create in phase 1, not now):
```
spec/          policy DSL grammar, compiler to SMT-LIB (Rust)
core/          obligation definitions, evidence bundle schema (Rust)
ebpf/          artifact loader, CO-RE, BTF ctx model, symbolic executor (Rust)
coverage/      kernel IR reachability and dominance analysis (Rust or C++ on LLVM)
witness/       VM harness, tracing programs, ctx recorder (Python + BPF C)
cex/           counterexample rendering and concrete replay
lean/          reference semantics, composition theorem, proof checking (Lean 4, Lake)
integrations/shirudo/   .upatch reader, evidence-to-package linkage
bench/         ShieldBench entries: CVE, kernels, reproducers, specs, variants
docs/
```

CI (GitHub Actions):
- unit tests per crate;
- golden tests (each benchmark variant has an expected obligation outcome);
- nightly VM jobs over a kernel matrix with virtme-ng [U];
- `lake build` for lean/;
- a check that every counterexample in the golden set replays concretely.
