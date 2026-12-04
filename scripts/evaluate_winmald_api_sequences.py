"""Evaluate named API-call traces from the MalwareBazaar-derived WinMalD-V1 CSV."""

import argparse
import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import train_test_split
from sklearn.svm import SVC


def load_traces(path):
    by_sample = defaultdict(list)
    counts = Counter()
    with path.open(encoding="utf-8-sig", newline="") as source:
        rows = csv.DictReader(source)
        required = {"sha256", "Label", "report_date", "API_Sequence"}
        if not required.issubset(rows.fieldnames or []):
            raise ValueError("Expected the WinMalD-V1 metadata columns")
        for row in rows:
            sample = (row.get("sha256") or "").strip().lower()
            if not re.fullmatch("[a-f0-9]{64}", sample):
                counts["records_without_valid_sample_id"] += 1
                continue
            counts["records_with_valid_sample_id"] += 1
            trace = " ".join((row.get("API_Sequence") or "").split()).lower()
            if not trace:
                counts["records_without_calls"] += 1
                continue
            label = (row.get("Label") or "").strip()
            if not label or not re.fullmatch(r"[a-z_][a-z_0-9]*( [a-z_][a-z_0-9]*)*", trace):
                counts["records_with_invalid_calls_or_label"] += 1
                continue
            try:
                date = datetime.strptime(row["report_date"], "%Y-%m-%d %H:%M")
            except (TypeError, ValueError):
                counts["records_with_invalid_date"] += 1
                continue
            by_sample[sample].append((date, trace, label))

    by_trace = defaultdict(list)
    for observations in by_sample.values():
        if len({(trace, label) for _, trace, label in observations}) > 1:
            counts["conflicting_samples_excluded"] += 1
            continue
        counts["repeated_sample_records_excluded"] += len(observations) - 1
        date, trace, label = min(observations)
        by_trace[trace].append((date, label))

    unique = []
    for trace, observations in by_trace.items():
        if len({label for _, label in observations}) > 1:
            counts["conflicting_trace_groups_excluded"] += 1
            counts["samples_in_conflicting_trace_groups"] += len(observations)
            continue
        counts["duplicate_traces_excluded"] += len(observations) - 1
        date, label = min(observations)
        unique.append((date, trace, label))
    counts["usable_distinct_traces"] = len(unique)
    return sorted(unique), dict(counts)


def evaluate(traces, train, valid, test):
    dates, documents, targets = zip(*traces)
    labels = np.asarray(targets)
    if len(set(labels[train])) < 2 or not len(valid) or not len(test):
        raise ValueError("Expected at least two training classes and nonempty validation and test splits")

    trials = []
    best = None
    for ngrams in ((1, 1), (1, 3)):
        vectorizer = TfidfVectorizer(
            token_pattern=r"[a-z_][a-z_0-9]*", ngram_range=ngrams, min_df=2, sublinear_tf=True
        )
        fit = vectorizer.fit_transform([documents[index] for index in train])
        validation = vectorizer.transform([documents[index] for index in valid])
        for kernel in ("linear", "rbf"):
            for regularization in (1, 10):
                pipeline = SVC(kernel=kernel, C=regularization, class_weight="balanced").fit(fit, labels[train])
                prediction = pipeline.predict(validation)
                trial = {
                    "ngram_range": ngrams,
                    "kernel": kernel,
                    "C": regularization,
                    "validation_accuracy": accuracy_score(labels[valid], prediction),
                    "validation_macro_f1": f1_score(labels[valid], prediction, average="macro", zero_division=0),
                }
                trials.append(trial)
                if best is None or trial["validation_accuracy"] > best[0]["validation_accuracy"]:
                    best = (trial, pipeline, vectorizer, fit)

    selected, model, vectorizer, fit = best
    held_out = vectorizer.transform([documents[index] for index in test])
    predictions = model.predict(held_out)
    known = np.isin(labels[test], np.unique(labels[train]))
    closest = (held_out @ fit.T).max(axis=1).toarray().ravel()
    near = closest >= 0.99
    majority_class = Counter(labels[train]).most_common(1)[0][0]
    return {
        "split": {
            name: {
                "rows": len(indices),
                "first_report_date": min(dates[index] for index in indices).date().isoformat(),
                "last_report_date": max(dates[index] for index in indices).date().isoformat(),
                "class_counts": dict(Counter(labels[indices])),
            }
            for name, indices in (("train", train), ("validation", valid), ("test", test))
        },
        "validation_trials": trials,
        "selected": selected,
        "test_accuracy": accuracy_score(labels[test], predictions),
        "test_macro_f1": f1_score(labels[test], predictions, average="macro", zero_division=0),
        "test_families_absent_from_training": sorted(set(labels[test]) - set(labels[train])),
        "test_traces_from_training_families": int(known.sum()),
        "test_accuracy_on_training_families": (
            accuracy_score(labels[test][known], predictions[known]) if known.any() else None
        ),
        "majority_class_test_accuracy": float(np.mean(labels[test] == majority_class)),
        "test_traces_at_least_0_99_cosine_to_train": int(near.sum()),
        "test_accuracy_below_0_99_cosine_to_train": (
            accuracy_score(labels[test][~near], predictions[~near]) if (~near).any() else None
        ),
        "per_family": classification_report(labels[test], predictions, output_dict=True, zero_division=0),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    traces, cleaning = load_traces(args.dataset)
    dates, _, labels = zip(*traces)
    days = np.asarray([date.date() for date in dates])
    validation_start, test_start = [days[int(len(days) * ratio)] for ratio in (0.6, 0.8)]
    chronological = evaluate(
        traces,
        np.flatnonzero(days < validation_start),
        np.flatnonzero((validation_start <= days) & (days < test_start)),
        np.flatnonzero(days >= test_start),
    )
    labels = np.asarray(labels)
    development, test = train_test_split(
        np.arange(len(traces)), test_size=0.2, stratify=labels, random_state=42
    )
    train, valid = train_test_split(
        development, test_size=0.25, stratify=labels[development], random_state=43
    )
    stratified = evaluate(traces, train, valid, test)
    report = {
        "dataset_sha256": hashlib.sha256(args.dataset.read_bytes()).hexdigest(),
        "cleaning": cleaning,
        "chronological": chronological,
        "stratified": stratified,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for name in ("chronological", "stratified"):
        scores = report[name]
        print(f"{name.title()} test accuracy {scores['test_accuracy']:.2%} and macro F1 {scores['test_macro_f1']:.2%}")


if __name__ == "__main__":
    main()
