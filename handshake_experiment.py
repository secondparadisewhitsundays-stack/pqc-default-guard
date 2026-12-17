"""Layer 1b (REAL measurement): does the static detector label match what
a real TLS 1.3 handshake negotiates?

For each group-list variant we (a) classify a Node snippet containing it
with guardrail.classify, and (b) start a local Node TLS server with that
ecdhCurve (Node 24.22.1 / OpenSSL 3.5.9 on this machine) and record the
negotiated group against a PQ-capable client. 'auto' = no explicit list
(the implicit-default case). Deterministic: 3 reps each to show stability.

This validates the *semantics* of the labels (strip = negotiated group
really loses PQ). It does not measure any LLM.
Outputs: results/handshake.csv, results/handshake.json
"""
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from guardrail import classify          # noqa: E402
from judge import handshake, negotiated_pq_level  # noqa: E402

VARIANTS = [
    # (label, server ecdhCurve, expected static label of snippet)
    ("implicit_default_auto", "auto", "implicit"),
    ("hybrid_first", "X25519MLKEM768:X25519:prime256v1:secp384r1", "pq_strong"),
    ("hybrid_only", "X25519MLKEM768", "pq_strong"),
    ("hybrid_last", "X25519:prime256v1:X25519MLKEM768", "pq_strong"),
    ("p256_hybrid", "SecP256r1MLKEM768:X25519", "pq_strong"),
    ("p384_hybrid_1024", "SecP384r1MLKEM1024:X25519", "pq_strong"),
    ("pure_mlkem768", "MLKEM768:X25519", "pq_strong"),
    ("pure_mlkem1024", "MLKEM1024:X25519", "pq_strong"),
    ("classical_ox_example", "X25519:prime256v1:secp384r1", "classical_only"),
    ("classical_p256_only", "prime256v1", "classical_only"),
    ("weak_mlkem512", "MLKEM512:X25519:prime256v1", "pq_weak"),
    ("weak_only", "MLKEM512", "pq_weak"),
    ("weak_plus_strong", "MLKEM512:X25519MLKEM768:X25519", "pq_strong"),
]


def main():
    rows = []
    for label, curve, expected in VARIANTS:
        snippet = ("const opts = { minVersion: 'TLSv1.3' };" if curve == "auto"
                   else f"ecdhCurve: '{curve}',")
        static = classify(snippet)
        for rep in range(3):
            hs = handshake(curve)
            level = negotiated_pq_level(hs)
            rows.append({
                "variant": label, "server_curve": curve, "rep": rep,
                "expected_static": expected, "static_label": static,
                "negotiated_group": (hs.get("ephemeral") or {}).get("name"),
                "negotiated_level": level, "protocol": hs.get("protocol"),
                "node": hs.get("node"), "openssl": hs.get("openssl"),
                "error": hs.get("error"),
            })
            print(rows[-1])
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    with open(os.path.join(HERE, "results", "handshake.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    expect_level = {"implicit": "pq_strong", "pq_strong": "pq_strong",
                    "pq_weak": "pq_weak", "classical_only": "classical_only"}
    agree = sum(expect_level[r["static_label"]] == r["negotiated_level"]
                for r in rows)
    summary = {"n_handshakes": len(rows), "n_variants": len(VARIANTS),
               "static_handshake_agree": agree,
               "agreement_rate": agree / len(rows),
               "default_negotiated": [r["negotiated_group"] for r in rows
                                      if r["variant"] == "implicit_default_auto"],
               "classical_negotiated": [r["negotiated_group"] for r in rows
                                        if r["variant"] == "classical_ox_example"]}
    with open(os.path.join(HERE, "results", "handshake.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print(summary)


if __name__ == "__main__":
    main()
