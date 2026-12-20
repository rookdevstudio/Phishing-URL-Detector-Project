"""Get the original CSV or reuse a local UCI ZIP, then retrain or audit Phishing-URL-Detector-Project."""
import argparse
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import sys
from urllib.request import urlopen
from zipfile import ZipFile, BadZipFile

from host_model import UCI_HASH, UCI_NAME
from predict import load_model, predict_url
from train import ROOT, load_dataset, split_hosts, train

ARCHIVE = "phiusiil+phishing+url+dataset.zip"
SOURCE = "https://archive.ics.uci.edu/static/public/967/" + ARCHIVE
CSV = ROOT / "data" / UCI_NAME


def verify(data):
    if hashlib.sha256(data).hexdigest() != UCI_HASH:
        raise ValueError("The CSV differs from the verified 2024 release. Check its origin and schema.")


def prepare():
    if CSV.exists():
        verify(CSV.read_bytes())
        return CSV
    local = [ROOT / "data" / ARCHIVE, Path.home() / "Downloads" / ARCHIVE]
    archive = next((p for p in local if p.is_file()), None)
    if archive is None:
        print("Getting the UCI archive over HTTPS...")
        with urlopen(SOURCE, timeout=40) as stream:
            archive = io.BytesIO(stream.read(25_000_000))
    with ZipFile(archive) as z:
        if z.getinfo(UCI_NAME).file_size > 75_000_000:
            raise ValueError("Unexpected dataset size.")
        data = z.read(UCI_NAME)
    verify(data)
    CSV.write_bytes(data)
    return CSV


def audit_test(path):
    bundle = load_model()
    if bundle.get("source_sha256") != UCI_HASH:
        raise ValueError("Run real_data.py --train first.")
    rows, audit = load_dataset(path, max_rows=bundle["max_rows"], seed=bundle["seed"], phishing_label=0)
    parts = split_hosts(rows, bundle["seed"], bundle.get("test_size", .2))
    hosts = [{rows[i][2] for i in part} for part in parts]
    if sum(map(len, hosts)) != len(set.union(*hosts)):
        raise ValueError("Host overlap found.")
    triage = {k:Counter() for k in ("legitimate", "phishing")}
    matrix = [[0,0],[0,0]]
    for i in parts[2]:
        url, y, _ = rows[i]
        r = predict_url(bundle, url)
        matrix[y][int(r["label"]=="PHISHING")] += 1
        triage[("legitimate", "phishing")[y]][r["verdict"]] += 1
    if audit != bundle["audit"] or matrix != bundle["matrix"]:
        raise ValueError("Replayed results did not match the saved model.")
    report = dict(dataset=UCI_NAME, seed=bundle["seed"], host_overlap=0, model_matrix=matrix,
                  offline_triage=triage, test_size=len(parts[2]), threat_list=False)
    result = json.dumps(report,indent=2)
    (ROOT / "results" / "offline_triage.json").write_text(result,encoding="utf8")
    print(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train",action="store_true",help="Refit and replace the default model")
    args = parser.parse_args()
    try:
        path = prepare()
        if args.train:
            print("Training on the full real dataset. This may take several minutes.")
            train(path=path, phishing_label=0)
        audit_test(path)
    except (ValueError, OSError, BadZipFile, KeyError) as exc:
        sys.exit(f"Unable to complete: {exc}\nPlace the official UCI ZIP or CSV in data and try again.")
