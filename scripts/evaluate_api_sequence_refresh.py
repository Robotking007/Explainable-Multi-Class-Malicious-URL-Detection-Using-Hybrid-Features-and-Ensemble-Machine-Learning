"""Compare API-sequence classifiers on a split grouped by exact normalized trace."""

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.svm import SVC


def load_traces(root):
    with (root / "labels.txt").open() as source:
        labels = [line.strip() for line in source if line.strip()]
    groups = defaultdict(set)
    views = {}
    with (root / "mal-api-2019" / "1000_calls.txt").open() as source:
        rows = (line for line in source if line.strip())
        for line, label in zip(rows, labels, strict=True):
            tokens = line.replace(",", " ").split()
            digest = hashlib.sha256(" ".join(tokens).encode()).hexdigest()
            groups[digest].add(label)
            if digest not in views:
                capped = tokens if len(tokens) <= 4096 else tokens[:2048] + tokens[-2048:]
                views[digest] = (" ".join(capped), " ".join(tokens[:256]), " ".join(tokens[-256:]))
    conflicting = sum(len(labels) != 1 for labels in groups.values())
    # Retain one observation per unambiguous trace so repeated traces cannot dominate evaluation.
    keys = [key for key in views if len(groups[key]) == 1]
    targets = np.asarray([next(iter(groups[key])) for key in keys])
    return list(zip(*(views[key] for key in keys))), targets, np.asarray(keys), len(labels), conflicting


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    documents, labels, groups, row_count, conflicts = load_traces(args.dataset)
    split = StratifiedGroupKFold(5, shuffle=True, random_state=42)
    fit, test = next(split.split(labels, labels, groups))
    train_rel, valid_rel = next(StratifiedGroupKFold(4, shuffle=True, random_state=43)
                                .split(labels[fit], labels[fit], groups[fit]))
    train, valid = fit[train_rel], fit[valid_rel]
    assert not (set(groups[train]) & set(groups[valid]) or set(groups[fit]) & set(groups[test]))
    print("Rows", row_count, "unique usable traces", len(labels), "conflicting traces", conflicts,
          "split counts", len(train), len(valid), len(test), flush=True)

    matrices = []
    for view, docs in zip(("body", "start", "end"), documents, strict=True):
        vocabulary = TfidfVectorizer(token_pattern=r"\b\d+\b", ngram_range=(1, 3), min_df=4,
                                      max_features=12000, dtype=np.float32, sublinear_tf=True)
        vocabulary.fit([docs[index] for index in train])
        matrices.append(vocabulary.transform(docs))
        print("Extracted", view, "features:", len(vocabulary.vocabulary_), flush=True)

    def similarity(rows, include_edges):
        scores = (matrices[0][rows] @ matrices[0][train].T).toarray()
        if include_edges:
            scores *= 0.6
            for matrix in matrices[1:]:
                scores += 0.2 * (matrix[rows] @ matrix[train].T).toarray()
        return scores

    trials = []
    best = None
    for include_edges in (False, True):
        train_kernel = similarity(train, include_edges)
        validation_kernel = similarity(valid, include_edges)
        for exponent, regularization in ((1, 3), (2, 10), (4, 10), (4, 40)):
            classifier = SVC(C=regularization, kernel="precomputed")
            classifier.fit(train_kernel ** exponent, labels[train])
            pred = classifier.predict(validation_kernel ** exponent)
            trial = {"include_edges": include_edges, "exponent": exponent, "C": regularization,
                     "validation_accuracy": accuracy_score(labels[valid], pred),
                     "validation_macro_f1": f1_score(labels[valid], pred, average="macro")}
            trials.append(trial)
            print(trial, flush=True)
            if best is None or trial["validation_accuracy"] > best[0]["validation_accuracy"]:
                best = (trial, classifier)
    trial, classifier = best
    predictions = classifier.predict(similarity(test, trial["include_edges"]) ** trial["exponent"])
    report = {"accuracy": accuracy_score(labels[test], predictions),
              "macro_f1": f1_score(labels[test], predictions, average="macro"),
              "classification_report": classification_report(labels[test], predictions, output_dict=True, zero_division=0),
              "train": len(train), "validation": len(valid), "test": len(test), "original_rows": row_count,
              "conflicting_trace_groups": conflicts, "validation_trials": trials, "selected": trial}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("Final test accuracy", report["accuracy"], "macro F1", report["macro_f1"], flush=True)


if __name__ == "__main__":
    main()
