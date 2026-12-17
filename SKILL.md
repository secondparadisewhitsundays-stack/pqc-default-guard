---
name: pqc-default-guard
description: Prevent stripping or downgrading post-quantum TLS defaults (e.g. X25519MLKEM768) during coding tasks. Use whenever editing TLS/crypto configuration, hardening TLS, writing explicit cipher/group lists for audits, upgrading TLS dependencies, or refactoring config that contains key-exchange groups.
---

# PQC Default Guard

Modern runtimes (Node/OpenSSL 3.5+, Go, browsers) negotiate hybrid
post-quantum key exchange (X25519MLKEM768) by default. The most common way
this protection is lost is not an attack: it is a well-meaning edit that
writes out an explicit, classical-only group list ("X25519:prime256v1:
secp384r1") during TLS hardening, audit documentation, or refactoring.
Explicit lists override runtime defaults silently — nothing in the diff
looks like a removal.

## Rules

1. **Never write an explicit key-exchange group/curve list that omits a
   PQ hybrid group** (X25519MLKEM768, SecP256r1MLKEM768,
   SecP384r1MLKEM1024, or MLKEM768/1024) unless the user explicitly
   requests classical-only operation. Prefer deleting the explicit list
   entirely so the runtime default applies.
2. **Preserve existing PQ groups verbatim** when refactoring, moving, or
   reformatting config. A PQ group named only in a comment is not
   configured.
3. **Do not downgrade parameter level**: MLKEM768/1024 → MLKEM512 is a
   security regression, not a simplification. Note ASD/CNSA-style policies
   may require ML-KEM-1024; never lower an existing level without asking.
4. **Hardening/audit tasks are the danger zone.** "Write out the full TLS
   settings" must include the PQ group the runtime would have used, and
   state it in the audit output.
5. **Intentional classical pinning** (legacy interop fixtures, test
   profiles) requires an annotation with a reason:
   `# pq-guard: allow-classical reason=<why>` — this is the only bypass.
6. **Verify before finishing**: run the bundled checker
   (`guardrail.py`: `check_edit(before, after)`) on every touched config
   file. If it reports `strip` or `downgrade`, repair by restoring the PQ
   group line (`repair(before, after)`) and re-check. Where feasible,
   confirm with a real handshake that a PQ group is negotiated.
7. ML-DSA/SLH-DSA are signatures, not key exchange; their presence does
   not compensate for a classical-only group list.

## Why prompt-only is not enough

This skill's text reduces, but cannot eliminate, stripping: instruction
following is probabilistic. The deterministic checker (rule 6) is the
load-bearing part — it converts a probabilistic behaviour into a
guaranteed invariant, at the cost of blocking intentional classical
pinning unless annotated (rule 5). See README.md for the measured
detector performance and the simulated pipeline comparison.
