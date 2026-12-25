# The security specification and what gets checked against it

An AI may propose what to block. It does not write the shield's code or the solver's input: both are compiled from one typed specification, and the compiled bytecode is then compared with that specification.

```
CVE text, fix, kernel source
        |  AI or person proposes
        v
specification (ir.json)  <- structure, cited source, consistency, human review
   |                |
   v                v
BPF C            SMT model  <- compared with a separate evaluator on samples
   |  clang         |
   v                |
bytecode  --------->+-- translation check: same decision on every input?
   |                |
   |                +-- z3: attacks denied, permitted uses allowed
   |                +-- z3 again, with a separately written spec if there is one
   v
test VM: attack works without the shield, fails with it, normal use unaffected
```

A mistake in the specification reaches the shield and the model alike, and they will agree with each other. The translation check cannot see it. Only inputs that do not come from the specification can: a second specification, the behavior tests, the call graph, and a reviewer. That is why `VERIFIED` needs all four.

## The specification

Code: [`crates/ir`](../crates/ir). Worked example: [`cve-2026-53362/ir.json`](../pipeline/cases/cve-2026-53362/ir.json).

Version 1 covers one kind of policy: a stateless allow or deny decision at one BPF-LSM hook, over hook arguments, kernel fields reached from them, and the caller's uid. Maps, locks, races, strings, bitfields, capabilities and other hook kinds are rejected.

| Key | Content |
|---|---|
| `schema_version`, `cve`, `source_tree` | Version of this format, the CVE, and the kernel version the evidence cites |
| `affected`, `privileges` | Versions, configs and privileges an attack needs. `{"unknown": "why"}` where not known |
| `vulnerable_operation` | What goes wrong, in which file and function |
| `hook`, `args` | Where the shield attaches and the hook's parameters. Each pointer the policy reads through also states what a call with NULL there means: `"null": "allow"`, `"deny"`, or `"never"` if the kernel never does it |
| `state` | Typed values the policy reads, each with the chain of struct fields that leads to it |
| `predicates` | Named conditions over state. Each cites evidence |
| `attack` | Every input that can trigger the bug |
| `deny` | What the shield refuses, the errno, and what it does if a kernel read fails |
| `permit` | Legitimate uses that must keep working |
| `default` | Must be `"allow"`, stated explicitly |
| `invariants` | What stays true while the shield is loaded, and the predicates that enforce it |
| `attack_paths` | Known routes, each `deny_rule`, `none` (known, not stopped) or `unknown` |
| `assumptions`, `limitations` | `critical: true` means the shield fails if it is false |
| `evidence` | Exact source quotes with file, function and lines |

Rules:
- Every key is required and no others are accepted. There are no silent defaults.
- Comparisons may only appear inside predicates, so each one has evidence.
- A declared state value or predicate that nothing uses is an error. It usually means a forgotten condition.
- A quote has at least 10 characters besides spaces, and its line range spans at most 20 lines.
- The canonical form has sorted keys and decimal constants. Its SHA-256 identifies the specification.

Operators: `eq ne lt le gt ge any_bits no_bits`, and `and or not`. Their typing rule, evaluation, C text and SMT text are defined side by side in [`expr.rs`](../crates/ir/src/expr.rs), and nowhere else.

## Checks on the specification

| Check | Shows | Does not show |
|---|---|---|
| Structure | Well formed, for this case's CVE, types fit, hook exists, can deny, allows with 0, and has these parameters. No caller in the source passes a literal NULL for a `"never"` argument | That NULL never arrives in a variable |
| Cited source found | Each quote is at the stated lines, inside the stated function | That the quote supports the predicate |
| Rules consistent (z3) | Attacks exist, all are denied, each permitted use is possible and never denied | That `attack` is complete |
| Attack paths | Each declared path has evidence, is covered by the deny rule, and has an attack test that passed | That no other path exists |
| Critical assumptions accepted | A reviewer accepted each one | That it is true |
| Human review | A named person reviewed this exact hash. Any edit voids it, together with the assumptions and bypass routes they accepted | |

A specification cannot mark its own paths tested or its own assumptions accepted. Those come from test results and from `review` in `case.json`.

## Translation check

Code: [`translate.rs`](../crates/checker/src/translate.rs). It reads the object file, not the C. It walks every path of the bytecode and asks z3 whether, for every input:

- the program returns the specified errno when the specification denies;
- it returns 0 otherwise;
- it takes the specified action if a kernel read fails;
- the walked paths cover all inputs, and some input really is denied;
- all of this still holds when every field offset is an unknown that program and specification share.

The last one is what libbpf's relocation needs. A shield that reads a field at a fixed offset, or relocates a different field that happens to sit at the same offset, matches only on the struct layout it was compiled with. That is reported as unsupported.

It accepts one program with no maps, globals, function calls, kfuncs or other code in the object, and only the helpers `probe_read` (4), `get_current_uid_gid` (15) and `probe_read_kernel` (113). Anything else gives "unsupported", which blocks `VERIFIED`.

NULL arguments are part of the comparison. The kernel verifier assumes hook arguments are never NULL and may delete a direct test of one, so the generated shield tests a copy, and the comparison refuses a shield that depends on a direct test. These tests come first, in argument order, so a failed read never decides such a call by accident. Each `"allow"` or `"deny"` adds a critical assumption for the reviewer: that no attack, or no normal use, arrives that way.

It does not cover mistakes in libbpf itself, the kernel verifier's rewrites, the JIT, or kernel memory changing during the call. The report lists the assumptions it makes. Two of them are critical for every shield, so a reviewer must accept them: memory does not change between the check and the use, and the pointers followed are not NULL.

## Kernel versions

A shield reads hook arguments by position. libbpf relocates fields, not arguments, and the kernel verifier accepts the read whatever the argument is. `inode_setattr`, for example, takes three arguments in v7.2 and two in Ubuntu's 6.8. So:

- The test VM reads the hook's argument types from its own kernel. If they differ from the analysed source, the shield is `REJECTED`.
- If the tested kernel is not exactly the analysed release, the report adds a critical assumption that names both, such as `analysed_7.2_tested_6.8.0-31-generic`. Stable updates (`7.2.5`) and vendor builds (`7.2.0-31-generic`) count as different, because both carry patches. A reviewer who accepts it accepts that pair only.

A verdict therefore holds for the kernel named in the report. Nothing checks the arguments when the shield is loaded elsewhere: test on each kernel release you deploy to.

## Verdicts

| Verdict | Criteria |
|---|---|
| `REJECTED` | At least one check failed |
| `VERIFIED` | Every mandatory check ran and passed, and so did every other check that ran |
| `PARTIALLY_VERIFIED` | Nothing failed, and the shield was shown to deny the attack: by an attack test, z3 or the translation check |
| `UNVERIFIED` | Nothing failed, but the shield was not shown to deny anything. A good specification alone ends here, and so does a shield that does nothing |

Mandatory: compile, load, matching hook arguments, unload, refused bad load, coverage, all specification checks, model agreement, translation, the z3 results for attacks, normal use and return values, the three z3 checks that the spec is not vacuous, the second specification's results for attacks and normal use, and every behavior test, with at least one attack and one normal use.

"Unchecked", "not observable" and "needs review" are incomplete, not failed. They block `VERIFIED` and never become a pass. A solver timeout is one of these. VM results count only if they were measured on the object that was checked. Shields without a typed specification, including every lock shield, cannot get past `PARTIALLY_VERIFIED`.

`VERIFIED` does not mean the vulnerability is fully mitigated. It is relative to the specification, the test kernel and the call graph.

## Report

`report.json` in each work directory holds the verdict, the reason for each check that did not pass (`failed` or `incomplete`), hashes of the specification, model, source and object, evidence, attack paths, assumptions, unsupported constructs, z3 and translation results, and the VM run with its environment. `claims` separates what was established about the specification, the model, the bytecode, the solver results and the runtime results. `all_attack_paths_known` is always "not established".

## Before this change

| Part | Written by | Checked by |
|---|---|---|
| Shield C | AI | compiler, kernel verifier, tests, z3 |
| Attack and normal-use formulas, raw SMT | person or AI | syntax, satisfiable, disjoint |
| Checker, call graph, tests, report | deterministic code | |

The checker already ran on real bytecode, so the shield and the formulas could not silently drift apart. The weak points were:

- **Raw SMT from an AI** went straight to the solver, with no types and no link to evidence.
- **Two programs in one section:** only the first was analyzed. A second one that denied everything still got "normal use allowed: proved".
- **All maps were merged into one,** which the code called sound. It was not: a shield that looks up a map it never fills was proved to deny attacks.
- **Calls to the program's own functions** were read as kernel helper numbers.
- **A failed kernel read** could return 0 in the model. The kernel never does that.
- **Vacuous specs:** the results for "some input is an attack" were computed but not reported.
- **`spec_reviewed: true`** stayed true after the spec was edited.
- **A missing VM run** counted as a failed load, not as an incomplete one.
- **An attack test that errored** without the shield still counted as "blocked" with it.

The first three program shapes are regression tests in [`translate.rs`](../crates/checker/tests/translate.rs) (`former_false_proofs`, `unmodeled_objects_are_not_a_pass`, `helper_calls_are_identified_exactly`).
