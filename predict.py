"""Shared CLI and web inference. Only the explicit advanced option uses joblib."""
import argparse
import json
import sys
from pathlib import Path

import portable
from features import FEATURE_NAMES, explain, extract_features, parse_url
from host_model import HOST_NAMES, PROFILE, host_features
from reputation import match

MODELS = Path(__file__).resolve().parent / "models"


def load_model(advanced=False):
    if advanced:
        import joblib
        bundle = joblib.load(MODELS / "best_model.joblib")
    else:
        bundle = json.loads((MODELS / "portable.json").read_text(encoding="utf-8"))
    names = HOST_NAMES if bundle.get("profile") == PROFILE else FEATURE_NAMES
    if bundle.get("feature_names") != names or "backend" not in bundle:
        raise ValueError("Incompatible model. Train again using this version.")
    return bundle


def predict_url(bundle, url, domains=frozenset()):
    raw, _, parsed, host, port, _ = parse_url(url)
    feats = extract_features(raw)
    inputs = host_features(raw) if bundle.get("profile") == PROFILE else feats
    row = [inputs[k] for k in bundle["feature_names"]]
    model = bundle["model"]
    effects = {}
    path = []
    if bundle["backend"] == "portable":
        score = portable.score(model, row)
        if model["kind"] == "logistic":
            effects = {name: round(w * (v - m) / s, 4) for name, w, v, m, s in
                       zip(bundle["feature_names"], model["weights"], row, model["mean"], model["scale"])}
        elif len(model["trees"]) == 1:
            node = model["trees"][0]
            while isinstance(node, list):
                j, cut, left, right = node
                path.append([bundle["feature_names"][j], row[j], "<=" if row[j] <= cut else ">", round(cut, 6)])
                node = left if row[j] <= cut else right
    else:
        score = float(model.predict_proba([row])[0][1])
    flags = explain(raw, feats)
    listed = bool(domains) and match(host, domains)
    if listed:
        flags.insert(0, "This host or a parent domain appears in HaGeZi's threat list.")
        review = "Threat listed"
    elif score >= .5:
        review = "Likely phishing"
    elif score >= .25 or flags:
        review = "Review advised"
    else:
        review = "Lower risk"
    return dict(host=host, scheme=parsed.scheme.upper() if raw.lower().startswith(("http://", "https://")) else "Unspecified",
                port=port, label="PHISHING" if score >= .5 else "LEGITIMATE",
                verdict=review, phishing_probability=score, red_flags=flags,
                features=inputs, url_features=feats, effects=effects, decision_path=path,
                reputation="Listed" if listed else ("No match" if domains else "Not checked"))


def main():
    parser = argparse.ArgumentParser(description="Score URL text locally.")
    parser.add_argument("--advanced", action="store_true")
    parser.add_argument("urls", nargs="*")
    args = parser.parse_args()
    try:
        bundle = load_model(args.advanced)
    except (ValueError, ImportError, OSError) as exc:
        sys.exit(f"{exc} | Run python train.py with the same options.")
    print(bundle["name"], "|", bundle.get("source", "Custom data"), "| Offline model + rules")

    def check(value):
        try:
            result = predict_url(bundle, value)
        except ValueError as exc:
            print(f"Invalid URL: {exc}")
            return False
        print(f"{result['host']} | {result['verdict']} | Model score {result['phishing_probability']:.1%}")
        for flag in result["red_flags"]:
            print(f"  - {flag}")
        return True

    if args.urls:
        sys.exit(0 if all([check(u) for u in args.urls]) else 1)
    print("Enter one address per line. Press Enter to finish.")
    while True:
        try:
            value = input("> ").strip()
        except EOFError:
            break
        if not value:
            break
        check(value)


if __name__ == "__main__":
    main()
