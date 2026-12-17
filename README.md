# PQ Downgrade Detector (prototype)

A small deterministic checker that flags edits which silently strip or
downgrade post-quantum (PQ) TLS key-exchange defaults — for example, a
coding agent "hardening" TLS by writing out an explicit classical-only
group list (`X25519:prime256v1:secp384r1`) that overrides the runtime's
hybrid PQ default (`X25519MLKEM768`). Nothing in such a diff looks like
a removal, which is exactly why a programmatic check beats a prompt rule:
instruction-following is probabilistic, this checker is not.

**Status: research prototype.** It is the verifier half of an agent
Skill (`SKILL.md`); the numbers below are measurements of this code on
author-built corpora, not field performance, and no real LLM agent has
been measured with it yet. Read the limitations before citing anything.

## What it does

`guardrail.py` classifies the PQ status of a config/code snippet:

| Label | Meaning |
|---|---|
| `pq_strong` | explicit PQ group at ML-KEM-768 level or above |
| `pq_weak` | explicit PQ group only at ML-KEM-512 level (a downgrade) |
| `classical_only` | explicit group list with no PQ group |
| `implicit` | no explicit list — runtime default preserved |

`check_edit(before, after)` returns a verdict (`ok` / `strip` /
`downgrade` / `allowed`) and whether to block. Intentional classical
pinning (legacy interop fixtures) can be declared with an annotation,
`pq-guard: allow-classical reason=...`, which turns a block into
`allowed` — the escape hatch is explicit intent, not a false alarm.
`repair(before, after)` restores the PQ group line from `before` while
preserving the rest of the edit.

Six config dialects are covered: Node `ecdhCurve`, Go
`CurvePreferences`, nginx `ssl_ecdh_curve`, OpenSSL `Groups`, Java
`setNamedGroups`, Python `set_ecdh_curve`. PQ names appearing only in
comments do not count as configured; ML-DSA (a signature scheme) does
not compensate for a classical-only key-exchange list.

## Measured results

Three separate measurements, reported separately on purpose:

1. **Generated corpus** (`detector_expand.py`, `results/detector_generated.json`):
   n = 496 snippets built by construction (6 dialects × group-list
   compositions × decorations such as comment traps and ML-DSA decoys),
   labels known from construction. Exact match 492/496;
   **precision 1.00, recall 0.964** (TP 108, FP 0, FN 4, TN 384).
   All 4 misses are variable/environment indirection
   (e.g. `ssl_ecdh_curve $curve_list;`), where static text cannot see
   the value. Generated cases are easier than adversarial ones, so
   treat this as an upper bound.
2. **Hand-labelled adversarial corpus** (`tasks.py` `DETECTOR_CORPUS`,
   `results/detector_corpus.csv`): 33 hand-written near-miss cases
   (PQ only in comments/log strings, weak-parameter MLKEM512, multi-line
   lists, indirection). Exact match 32/33; **precision 1.00,
   recall 0.941**. The one miss is again variable indirection.
   Author-built and author-labelled, and small — perfect precision
   here must not be extrapolated.
3. **Real TLS handshakes** (`handshake_experiment.py`,
   `results/handshake.json`): 13 group-list variants × 3 reps = 39
   real TLS 1.3 handshakes (Node v24.22.1 / OpenSSL 3.5.9). The static
   label agreed with the actually negotiated group in **39/39** cases:
   implicit default negotiated `X25519MLKEM768`, classical lists
   negotiated `X25519`, MLKEM512 lists negotiated `MLKEM512`. This
   validates that the labels mean what they claim; it does not measure
   any agent.

## Limitations

- Static text analysis: variable/environment indirection is invisible
  (all observed misses). A production version needs AST/data-flow
  analysis or handshake verification as a backstop (`judge.py` shows
  the handshake half).
- Corpora are author-built; there is no real-repository corpus with
  independent labelling yet.
- No real LLM/coding-agent behaviour has been measured. Claims about
  how often agents strip PQ defaults come from vendor reports and are
  not reproduced here.
- `implicit` is ranked as safe because current Node/Go/OpenSSL
  defaults include a PQ hybrid group; on a runtime whose default is
  classical-only, that assumption breaks.

## Reproduce

```bash
python3 detector_expand.py     # regenerates results/detector_generated.{csv,json}
python3 eval_hand_corpus.py    # 33-case hand-labelled corpus, prints precision/recall
python3 handshake_experiment.py  # 39 real TLS 1.3 handshakes
```

The first two need only Python 3. The handshake run needs Node ≥ 24.5
(OpenSSL 3.5+, for ML-KEM groups) and the `openssl` CLI to mint a
throwaway self-signed certificate in a temp directory. No network, no
API keys, no paid services.

## Files

- `guardrail.py` — the detector (`classify`, `check_edit`, `repair`)
- `SKILL.md` — the agent Skill this checker backs
- `detector_expand.py` — generated-corpus evaluation (n = 496)
- `tasks.py` — config dialects, task set, hand-labelled corpus (33)
- `eval_hand_corpus.py` — scores the hand-labelled corpus
- `handshake_experiment.py`, `judge.py`, `handshake.js` — real
  TLS 1.3 handshake validation (39 handshakes)
- `results/` — result JSON/CSV for all three measurements

## License

MIT (see `LICENSE`).
