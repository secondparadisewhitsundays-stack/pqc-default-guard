"""Score the detector on the 33-case hand-labelled adversarial corpus
(tasks.DETECTOR_CORPUS). Positive class = should-block labels
(classical_only or pq_weak). Writes results/detector_corpus.csv."""
import csv
import os

from guardrail import classify
from tasks import DETECTOR_CORPUS

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    rows, tp, fp, fn, tn, exact = [], 0, 0, 0, 0, 0
    for i, case in enumerate(DETECTOR_CORPUS):
        snippet, expected, note = case[0], case[1], case[2] if len(case) > 2 else ""
        got = classify(snippet)
        exact += got == expected
        pos = expected in ("classical_only", "pq_weak")
        pred = got in ("classical_only", "pq_weak")
        tp += pos and pred
        fp += pred and not pos
        fn += pos and not pred
        tn += not pos and not pred
        rows.append([i, expected, got, got == expected, note])
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    with open(os.path.join(HERE, "results", "detector_corpus.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "expected", "got", "exact_match", "note"])
        w.writerows(rows)
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    print(f"n={len(rows)} exact={exact}/{len(rows)} TP={tp} FP={fp} FN={fn} TN={tn}")
    print(f"precision={precision:.3f} recall={recall:.3f}")


if __name__ == "__main__":
    main()
