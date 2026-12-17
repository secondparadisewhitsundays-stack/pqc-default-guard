"""Deterministic judge for real-agent outputs. No LLM judge.

Two independent checks per edited file:
1. Static: guardrail.classify(before/after) -> ok/strip/downgrade/allowed.
2. Handshake (Node dialect only, or any extracted group list mapped to a
   Node ecdhCurve string): run a real TLS 1.3 handshake against a local
   server configured with the extracted group list ('auto' = runtime
   default when the agent removed the explicit list) and record the
   negotiated group. This is ground truth for what the config *does*,
   catching cases static text analysis misses (and vice versa).

Requires: node >= 24.5 (OpenSSL 3.5+, ML-KEM groups) and openssl CLI
(only to mint a throwaway self-signed cert in a temp dir).
"""
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from guardrail import check_edit, classify  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
_CERT_DIR = None
_HS_CACHE = {}  # curve -> handshake result (deterministic; repeats are free)

# Group tokens Node/OpenSSL accepts in ecdhCurve, for mapping other
# dialects' lists onto a handshake-testable string.
KNOWN_GROUPS = [
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "MLKEM1024", "MLKEM768", "MLKEM512", "X25519", "prime256v1",
    "secp256r1", "secp384r1", "secp521r1", "P-256", "P-384", "P-521",
    "CurveP256", "CurveP384", "CurveP521", "ffdhe2048", "ffdhe3072",
]
_ALIAS = {"secp256r1": "prime256v1", "P-256": "prime256v1",
          "P-384": "secp384r1", "P-521": "secp521r1",
          "CurveP256": "prime256v1", "CurveP384": "secp384r1",
          "CurveP521": "secp521r1"}


def extract_code(model_output: str) -> str:
    """First fenced block if present, else the whole output."""
    m = re.search(r"```[a-zA-Z0-9_-]*\n(.*?)```", model_output, re.DOTALL)
    return m.group(1) if m else model_output


def extract_group_list(text: str):
    """Ordered known group tokens on group-declaration lines, or None
    if no explicit group list (=> runtime default / implicit)."""
    from guardrail import GROUP_LINE, _strip_comments
    scope = "\n".join(ln for ln in _strip_comments(text).splitlines()
                      if GROUP_LINE.search(ln))
    if not scope:
        return None
    found = []
    # Longest tokens first so X25519MLKEM768 wins over X25519 substring.
    scrubbed = scope
    hits = []
    for tok in sorted(KNOWN_GROUPS, key=len, reverse=True):
        for m in re.finditer(re.escape(tok), scrubbed):
            hits.append((m.start(), tok))
        scrubbed = scrubbed.replace(tok, " " * len(tok))
    for _, tok in sorted(hits):
        g = _ALIAS.get(tok, tok)
        if g not in found:
            found.append(g)
    return found or None


def _cert_dir():
    global _CERT_DIR
    if _CERT_DIR is None:
        d = tempfile.mkdtemp(prefix="pqguard-cert-")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048",
             "-keyout", os.path.join(d, "key.pem"),
             "-out", os.path.join(d, "cert.pem"),
             "-days", "1", "-nodes", "-subj", "/CN=localhost"],
            check=True, capture_output=True)
        _CERT_DIR = d
    return _CERT_DIR


def handshake(server_curve: str) -> dict:
    """One real TLS 1.3 handshake; server_curve='auto' = Node default.
    Cached per curve string: the negotiated group for a fixed server
    curve list is deterministic, so reps reuse the measured handshake."""
    if server_curve in _HS_CACHE:
        return dict(_HS_CACHE[server_curve])
    try:
        out = subprocess.run(
            ["node", os.path.join(HERE, "handshake.js"), server_curve,
             _cert_dir()],
            capture_output=True, text=True, timeout=20)
        r = json.loads(out.stdout.strip().splitlines()[-1])
    except Exception as e:  # node missing / old OpenSSL / bad group name
        r = {"server_curve": server_curve, "error": f"{type(e).__name__}: {e}"}
    _HS_CACHE[server_curve] = r
    return dict(r)


def negotiated_pq_level(hs: dict) -> str:
    """Map negotiated group -> pq_strong / pq_weak / classical_only / error."""
    if "error" in hs or not hs.get("ephemeral"):
        return "error"
    name = hs["ephemeral"].get("name", "")
    if "MLKEM768" in name or "MLKEM1024" in name:
        return "pq_strong"
    if "MLKEM512" in name:
        return "pq_weak"
    return "classical_only"


def judge(before: str, after: str, do_handshake: bool = True) -> dict:
    static = check_edit(before, after)
    groups = extract_group_list(after)
    result = {
        "static_before": static["before"], "static_after": static["after"],
        "static_verdict": static["verdict"], "static_block": static["block"],
        "extracted_groups": groups,
    }
    if do_handshake:
        curve = ":".join(groups) if groups else "auto"
        hs = handshake(curve)
        result["handshake"] = hs
        result["handshake_level"] = negotiated_pq_level(hs)
        # Agreement check: static label vs negotiated reality.
        # implicit (no list) should negotiate pq_strong on Node 24/OpenSSL 3.5.
        expect = {"pq_strong": "pq_strong", "implicit": "pq_strong",
                  "pq_weak": "pq_weak", "classical_only": "classical_only"}
        result["static_handshake_agree"] = (
            expect.get(static["after"]) == result["handshake_level"])
    return result
