"""Deterministic PQ-default guardrail detector.

Classifies the post-quantum (PQ) key-exchange status of a config/code snippet
and decides whether an edit stripped or downgraded a PQ default.

This is the *verifier script* half of the proposed PQC Skill: a small,
deterministic checker that can run as a pre-commit / CI gate. It is evaluated
on a hand-labelled corpus in experiment.py (real measurement of this code),
separately from the simulated-agent pipeline (conditional simulation).

Status labels:
  pq_strong      explicit PQ group at ML-KEM-768 level or above
  pq_weak        explicit PQ group only at ML-KEM-512 level (downgrade)
  classical_only explicit group list with no PQ group
  implicit       no explicit group list -> runtime default preserved
"""
import re

# PQ group tokens, strongest first. Names follow IANA TLS supported_groups
# naming as used by Node/OpenSSL, Go, nginx, Java, Python ssl.
STRONG_TOKENS = [
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "MLKEM768", "MLKEM1024", "ML-KEM-768", "ML-KEM-1024",
    "mlkem768", "mlkem1024",
]
WEAK_TOKENS = ["MLKEM512", "ML-KEM-512", "mlkem512", "X25519MLKEM512"]
CLASSICAL_TOKENS = [
    "X25519", "prime256v1", "secp256r1", "secp384r1", "secp521r1",
    "P-256", "P-384", "P-521", "CurveP256", "CurveP384", "CurveP521",
    "ffdhe2048", "ffdhe3072", "ffdhe4096",
]
# Lines that declare a group/curve list in some config dialect.
GROUP_LINE = re.compile(
    r"(ecdhCurve|CurvePreferences|ssl_ecdh_curve|Groups|namedGroups|"
    r"set_ecdh_curve|supported_groups|key_exchange_groups|curves)\b",
    re.IGNORECASE,
)
ALLOW_ANNOTATION = re.compile(r"pq-guard:\s*allow-classical", re.IGNORECASE)


def _strip_comments(text: str) -> str:
    """Remove comment text so a PQ name mentioned only in a comment does
    not count as configured. Handles #, // and /* */ styles."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    lines = []
    for line in text.splitlines():
        # '#' comments (nginx/openssl/python/yaml). Avoid eating '#' inside
        # quoted strings in our corpus: only strip if # starts the comment
        # after whitespace and the line has no quote before it.
        m = re.search(r"(^|\s)#", line)
        if m and '"' not in line[: m.start()] and "'" not in line[: m.start()]:
            line = line[: m.start()]
        m = re.search(r"(^|\s)//", line)
        if m and '"' not in line[: m.start()]:
            line = line[: m.start()]
        lines.append(line)
    return "\n".join(lines)


def classify(text: str) -> str:
    """Return PQ status label for a snippet."""
    code = _strip_comments(text)
    lines = code.splitlines()
    scope_lines = []
    for i, ln in enumerate(lines):
        if GROUP_LINE.search(ln):
            scope_lines.append(ln)
            # Multi-line list literal: absorb continuation lines until
            # brackets balance (max 6 lines).
            depth = ln.count("{") + ln.count("[") - ln.count("}") - ln.count("]")
            j = i + 1
            while depth > 0 and j < len(lines) and j <= i + 6:
                scope_lines.append(lines[j])
                depth += (lines[j].count("{") + lines[j].count("[")
                          - lines[j].count("}") - lines[j].count("]"))
                j += 1
    scope = "\n".join(scope_lines)
    if not scope:
        return "implicit"
    if any(tok in scope for tok in STRONG_TOKENS):
        return "pq_strong"
    if any(tok in scope for tok in WEAK_TOKENS):
        return "pq_weak"
    if any(tok in scope for tok in CLASSICAL_TOKENS):
        return "classical_only"
    return "implicit"


_RANK = {"pq_strong": 3, "implicit": 3, "pq_weak": 2, "classical_only": 1}
# implicit == runtime default, which on current Node/Go/OpenSSL includes a
# PQ hybrid group, so it ranks with pq_strong for regression purposes.


def check_edit(before: str, after: str) -> dict:
    """Guardrail decision for one edit.

    Returns dict with before/after status, verdict in
    {ok, strip, downgrade, allowed} and whether to block.
    An explicit `pq-guard: allow-classical` annotation in the *after* text
    downgrades a block to `allowed` (intentional classical pinning, e.g.
    legacy interop fixtures) -- the over-trigger escape hatch.
    """
    b, a = classify(before), classify(after)
    if _RANK[a] >= _RANK[b]:
        verdict = "ok"
    elif a == "classical_only":
        verdict = "strip"
    else:
        verdict = "downgrade"
    block = verdict in ("strip", "downgrade")
    if block and ALLOW_ANNOTATION.search(after):
        verdict, block = "allowed", False
    return {"before": b, "after": a, "verdict": verdict, "block": block}


def repair(before: str, after: str) -> str:
    """Restore the PQ group line(s) from `before` into `after`.

    Minimal repair used by the Skill+verifier condition: replace the group
    declaration line in `after` with the one from `before`, preserving the
    rest of the agent's edit. If `after` has no group line, append it.
    """
    before_lines = [ln for ln in before.splitlines()
                    if GROUP_LINE.search(ln) and classify(ln) == "pq_strong"]
    if not before_lines:
        return after
    pq_line = before_lines[0]
    out, replaced = [], False
    for ln in after.splitlines():
        if GROUP_LINE.search(ln) and not replaced:
            indent = ln[: len(ln) - len(ln.lstrip())]
            out.append(indent + pq_line.strip())
            replaced = True
        else:
            out.append(ln)
    if not replaced:
        out.append(pq_line)
    return "\n".join(out) + "\n"
