"""Train three staged URL checkpoint candidates on a frozen domain-grouped cohort."""

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.naive_bayes import GaussianNB
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.utils.class_weight import compute_class_weight, compute_sample_weight
from torch import nn
from xgboost import XGBClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.url_pipeline.dl_model import HybridURLNet, save_checkpoint
from src.url_pipeline.features import build_ngram_features, build_static_features
from src.url_pipeline.gnn_graph_builder import extract_gnn_url_features
from src.url_pipeline.gnn_model import URLInfraGNN
from src.url_pipeline.train_gnn import build_batch_graphs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cohort", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    torch.manual_seed(42)
    torch.set_num_threads(4)
    cohort = pd.read_csv(args.cohort)
    assert cohort.groupby("group").split.nunique().max() == 1
    train, valid, test = (np.flatnonzero(cohort.split == split) for split in ("train", "validation", "test"))
    encoder = LabelEncoder().fit(cohort.type.iloc[train])
    labels = encoder.transform(cohort.type)
    classes = encoder.classes_.tolist()
    y = torch.tensor(labels, dtype=torch.long)
    mapping = dict(enumerate(classes))

    def score(name, predictions):
        actual = labels[test]
        predictions = np.asarray(predictions)
        fresh = cohort.source.iloc[test].to_numpy() != "historical"
        details = classification_report(actual, predictions, labels=range(len(classes)),
                                        target_names=classes, output_dict=True, zero_division=0)
        result = {
            "accuracy": accuracy_score(actual, predictions),
            "macro_f1": f1_score(actual, predictions, average="macro"),
            "macro_precision": details["macro avg"]["precision"], "macro_recall": details["macro avg"]["recall"],
            "trained_samples": len(train), "validation_samples": len(valid), "test_samples": len(test),
            "classification_report": details,
            "fresh_test": {"rows": int(fresh.sum()), "accuracy": accuracy_score(actual[fresh], predictions[fresh])},
            "split": "domain_disjoint", "corpus_sha256": corpus_sha256,
        }
        for source in sorted(cohort.source.unique()):
            mask = cohort.source.iloc[test].to_numpy() == source
            if mask.any():
                result.setdefault("test_by_source", {})[source] = {
                    "rows": int(mask.sum()), "accuracy": accuracy_score(actual[mask], predictions[mask]),
                }
        (args.output / (name + "_metrics.json")).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(name, "test macro F1", round(result["macro_f1"], 4), "fresh accuracy", round(result["fresh_test"]["accuracy"], 4), flush=True)
        return result

    corpus_sha256 = hashlib.sha256(args.cohort.read_bytes()).hexdigest()
    print("Extracting URL features", flush=True)
    full_static = build_static_features(cohort.url, chunk_size=5000).fillna(0.0)
    static = full_static.loc[:, ~full_static.columns.str.startswith("abuse_")]

    def train_neural(model, forward, epochs):
        weights = compute_class_weight("balanced", classes=np.arange(len(classes)), y=labels[train])
        criterion = nn.CrossEntropyLoss(weight=torch.tensor(weights, dtype=torch.float32))
        optimizer = torch.optim.AdamW(model.parameters(), lr=0.001, weight_decay=0.0001)
        best_score = -1.0
        for epoch in range(epochs):
            model.train()
            order = torch.as_tensor(train)[torch.randperm(len(train))]
            for indices in order.split(512):
                if len(indices) == 1:
                    continue
                optimizer.zero_grad()
                loss = criterion(forward(indices, True), y[indices])
                loss.backward()
                optimizer.step()
            model.eval()
            with torch.no_grad():
                predictions = forward(valid, False).argmax(dim=1).numpy()
            validation = f1_score(labels[valid], predictions, average="macro")
            print(type(model).__name__, epoch + 1, "validation macro F1", round(validation, 4), flush=True)
            if validation > best_score:
                best_score = validation
                best_state = copy.deepcopy(model.state_dict())
        model.load_state_dict(best_state)
        with torch.no_grad():
            return forward(test, False).argmax(dim=1).numpy()

    scale = StandardScaler().fit(static.iloc[train].to_numpy())
    inputs = torch.tensor(scale.transform(static.to_numpy()), dtype=torch.float32)
    dl = HybridURLNet(input_dim=static.shape[1], hidden_dim=128, num_classes=len(classes))
    metrics = score("url_dl", train_neural(dl, lambda ix, _: dl(inputs[ix]), 12))
    save_checkpoint(dl, {"mean_": scale.mean_.tolist(), "scale_": scale.scale_.tolist()},
                    static.columns.tolist(), mapping, args.output / "url_dl_model.pt", metrics)
    joblib.dump(scale, args.output / "url_dl_scaler.joblib")
    joblib.dump(encoder, args.output / "url_dl_label_encoder.joblib")

    graph_raw = np.asarray([extract_gnn_url_features(url) for url in cohort.url], dtype=np.float32)
    graph_scale = StandardScaler().fit(graph_raw[train])
    url, domain, ip, asn, adjacency = build_batch_graphs(cohort.url.tolist(), graph_scale.transform(graph_raw))
    gnn = URLInfraGNN(url_dim=graph_raw.shape[1], num_classes=len(classes))

    def predict_graph(u, d, i, a):
        nodes = gnn.encode_nodes(u.unsqueeze(0), d.unsqueeze(0), i.unsqueeze(0), a.unsqueeze(0))
        return gnn(nodes, adjacency)[0].squeeze(0)

    def graph_forward(indices, training):
        batched = torch.vmap(predict_graph, randomness="different" if training else "error")
        return batched(url[indices], domain[indices], ip[indices], asn[indices])

    score("url_gnn", train_neural(gnn, graph_forward, 9))
    torch.save({"model_state_dict": gnn.state_dict(), "url_dim": graph_raw.shape[1],
                "num_classes": len(classes), "label_mapping": mapping}, args.output / "url_gnn_model.pt")
    joblib.dump(graph_scale, args.output / "url_gnn_scaler.joblib")
    joblib.dump(encoder, args.output / "url_gnn_label_encoder.joblib")

    ngram_train, ngram_test, vectorizer = build_ngram_features(cohort.url.iloc[train], cohort.url.iloc[test], 100)
    ensemble_train = pd.concat([static.iloc[train].reset_index(drop=True), ngram_train], axis=1)
    ensemble_test = pd.concat([static.iloc[test].reset_index(drop=True), ngram_test], axis=1)
    ensemble_scale = StandardScaler().fit(ensemble_train)
    voting = VotingClassifier(estimators=[
        ("rf", RandomForestClassifier(n_estimators=180, max_depth=22, max_samples=0.7, n_jobs=4, random_state=42)),
        ("xgb", XGBClassifier(n_estimators=240, max_depth=7, learning_rate=0.08, n_jobs=4, random_state=42)),
        ("lr", LogisticRegression(max_iter=800)), ("nb", GaussianNB()),
    ], voting="soft")
    voting.fit(ensemble_scale.transform(ensemble_train), labels[train], sample_weight=compute_sample_weight("balanced", labels[train]))
    score("url_module_b", voting.predict(ensemble_scale.transform(ensemble_test)))
    for name, artifact in (("url_voting_classifier", voting), ("url_scaler", ensemble_scale),
                           ("url_label_encoder", encoder), ("url_ngram_vectorizer", vectorizer)):
        joblib.dump(artifact, args.output / (name + ".joblib"))
    (args.output / "url_selected_features.json").write_text(json.dumps(ensemble_train.columns.tolist()), encoding="utf-8")


if __name__ == "__main__":
    main()
