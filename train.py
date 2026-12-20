"""Train on URL text, select on validation data, evaluate once on held-out hosts."""
import argparse
import csv
import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

import portable
from features import FEATURE_NAMES, extract_features, parse_url
from host_model import HOST_NAMES, PROFILE, UCI_HASH, host_features

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "data" / "sample_urls.csv"
POSITIVE = {"bad", "phishing", "malicious"}
NEGATIVE = {"good", "legitimate", "benign", "safe", "legit"}


def load_dataset(path, max_rows=None, seed=42, phishing_label=1):
    """Drop conflicting URLs entirely instead of silently trusting the first row."""
    seen, conflicts = {}, set()
    audit = dict(total=0, invalid=0, unknown=0, duplicates=0, conflicts=0, sampled_out=0)
    with Path(path).open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        cols = {k.strip().lower(): k for k in reader.fieldnames or []}
        url_key = next((cols[k] for k in ("url", "urls", "link") if k in cols), None)
        label_key = next((cols[k] for k in ("label", "class", "type", "status", "result")
                          if k in cols), None)
        if not url_key or not label_key:
            raise ValueError("Expected CSV columns url and label.")
        if {"filename", "urllength", "domain", "tld"} <= cols.keys() and phishing_label != 0:
            raise ValueError("Looks like PhiUSIIL. Check its codebook and use --phishing-label 0.")
        for record in reader:
            audit["total"] += 1
            url = (record[url_key] or "").strip()
            label = (record[label_key] or "").strip().lower().removesuffix(".0")
            if label in ("0", "1"):
                y = int(int(label) == phishing_label)
            elif label in POSITIVE | NEGATIVE:
                y = int(label in POSITIVE)
            else:
                audit["unknown"] += 1
                continue
            try:
                host = parse_url(url)[3].removeprefix("www.")
            except ValueError:
                audit["invalid"] += 1
                continue
            if url in seen:
                if seen[url][0] != y:
                    conflicts.add(url)
                audit["duplicates"] += 1
            else:
                seen[url] = (y, host)
    audit["conflicts"] = len(conflicts)
    rows = [(u, y, host) for u, (y, host) in seen.items() if u not in conflicts]
    if max_rows is not None:
        if max_rows < 6:
            raise ValueError("Increase --max-rows to include enough distinct hosts.")
        if max_rows < len(rows):
            audit["sampled_out"] = len(rows) - max_rows
            rows = random.Random(seed).sample(rows, max_rows)
    audit.update(used=len(rows), phishing=sum(r[1] for r in rows),
                 hosts=len({r[2] for r in rows}))
    return rows, audit


def split_hosts(rows, seed=42, test_size=.2):
    """Greedily balance each class by target count without sharing a host."""
    if not 0 < test_size < .5:
        raise ValueError("--test-size must be between 0 and 0.5.")
    groups = defaultdict(list)
    totals = Counter()
    for i, (_, y, host) in enumerate(rows):
        groups[host].append(i)
        totals[y] += 1
    if any(len({host for _, y, host in rows if y == k}) < 3 for k in (0, 1)):
        raise ValueError("Need at least three different hosts per class for three splits.")
    group_list = list(groups.values())
    random.Random(seed).shuffle(group_list)
    group_list.sort(key=len, reverse=True)
    splits = [[], [], []]
    targets = [1 - 2 * test_size, test_size, test_size]
    counts = [Counter() for _ in splits]
    for group in group_list:
        labels = Counter(rows[i][1] for i in group)

        def cost(k):
            return sum(n * (2 * counts[k][y] + n) / (totals[y] * targets[k])
                       for y, n in labels.items())

        target = min(range(3), key=cost)
        splits[target].extend(group)
        counts[target].update(labels)
    if any(len(c) < 2 for c in counts):
        raise ValueError("Not enough independent hosts in each split. Add more data.")
    return splits


def evaluate(y, scores):
    """Binary confusion matrix and tie-aware ROC AUC by rank counting."""
    tp = sum(t == 1 and p >= .5 for t, p in zip(y, scores))
    fp = sum(t == 0 and p >= .5 for t, p in zip(y, scores))
    positive, negative = sum(y), len(y) - sum(y)
    fn, tn = positive - tp, negative - fp
    bins = defaultdict(Counter)
    for t, p in zip(y, scores):
        bins[p][t] += 1
    wins = below = 0
    for _, c in sorted(bins.items()):
        wins += c[1] * (below + .5 * c[0])
        below += c[0]
    metrics = dict(accuracy=(tp + tn) / len(y), precision=tp / max(tp + fp, 1),
                   recall=tp / positive, f1=2 * tp / (2 * tp + fn + fp),
                   roc_auc=wins / (positive * negative))
    return metrics, [[tn, fp], [fn, tp]]


def train(path=SAMPLE, seed=42, test_size=.2, max_rows=None, phishing_label=1,
          advanced=False, output=ROOT):
    path = Path(path)
    rows, audit = load_dataset(path, max_rows, seed, phishing_label)
    train_ids, val_ids, test_ids = split_hosts(rows, seed, test_size)
    print("Data audit:", audit, flush=True)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    real = digest == UCI_HASH
    extractor = host_features if real else extract_features
    names = HOST_NAMES if real else FEATURE_NAMES
    X = [list(extractor(r[0]).values()) for r in rows]
    y = [r[1] for r in rows]
    if advanced:
        from advanced import build_models, charts
        import joblib
        candidates = build_models(seed)
    else:
        candidates = portable.NAMES

    def run(name, fit_ids, eval_ids):
        features = [X[i] for i in fit_ids]
        labels = [y[i] for i in fit_ids]
        if advanced:
            model = candidates[name].fit(features, labels)
            scores = model.predict_proba([X[i] for i in eval_ids])[:, 1].tolist()
        else:
            model = portable.fit(name, features, labels, seed)
            scores = [portable.score(model, X[i]) for i in eval_ids]
        metrics, matrix = evaluate([y[i] for i in eval_ids], scores)
        return model, metrics, matrix

    comparison = []
    for name in candidates:
        _, metrics, _ = run(name, train_ids, val_ids)
        comparison.append(dict(model=name, **metrics))
        print(f"Validation F1 | {name}: {metrics['f1']:.4f}", flush=True)
    comparison.sort(key=lambda r: (r["f1"], r["roc_auc"]), reverse=True)
    winner = comparison[0]["model"]
    model, metrics, matrix = run(winner, train_ids + val_ids, test_ids)
    splits = {name: dict(rows=len(ids), phishing=sum(y[i] for i in ids),
                         hosts=len({rows[i][2] for i in ids}))
              for name, ids in zip(("train", "validation", "test"), (train_ids, val_ids, test_ids))}
    report = dict(name=winner, dataset=path.name, synthetic=path.name == SAMPLE.name,
                  seed=seed, numeric_phishing_label=phishing_label, audit=audit,
                  splits=splits, comparison=comparison, metrics=metrics, matrix=matrix,
                  feature_names=names, backend="advanced" if advanced else "portable",
                  profile=PROFILE if real else "url-v1", source_sha256=digest,
                  source="UCI PhiUSIIL" if real else path.name, max_rows=max_rows, test_size=test_size)
    print("Held-out test:", winner, metrics, matrix)
    results = output / "results" / ("advanced" if advanced else "")
    models = output / "models"
    for folder in (results, models):
        folder.mkdir(parents=True, exist_ok=True)
    with (results / "model_comparison.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(comparison[0]))
        writer.writeheader()
        writer.writerows(comparison)
    (results / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    bundle = dict(report, model=model)
    if advanced:
        charts(winner, model, matrix, results, names)
        joblib.dump(bundle, models / "best_model.joblib")
    else:
        temp = models / "portable.tmp"
        temp.write_text(json.dumps(bundle, allow_nan=False), encoding="utf-8")
        temp.replace(models / "portable.json")
    return bundle


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True, help="Use real_data.py --train for UCI")
    parser.add_argument("--output", type=Path, default=ROOT, help="Directory for models/ and results/")
    parser.add_argument("--max-rows", type=int)
    parser.add_argument("--test-size", type=float, default=.2, help="Fraction for each holdout")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--phishing-label", type=int, choices=[0, 1], default=1)
    parser.add_argument("--advanced", action="store_true", help="Use optional scikit-learn models")
    args = vars(parser.parse_args())
    try:
        data_path = args.pop("data")
        if data_path.resolve() == SAMPLE.resolve() and args["output"].resolve() == ROOT:
            args["output"] = ROOT / "sample_run"
            print("Writing sample outputs to sample_run to preserve the real model.")
        train(path=data_path, **args)
    except (ValueError, OSError, ImportError, csv.Error) as exc:
        sys.exit(f"Training failed: {exc}")
