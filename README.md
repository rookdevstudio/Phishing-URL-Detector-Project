# Phishing-URL-Detector-Project

**V1** · [GitHub](https://github.com/rookdevstudio/Phishing-URL-Detector-Project)

Paste a link before opening it to inspect the destination host and see warning signs. This project does not open the destination, follow redirects, check certificates, read emails automatically or block sites. It gives a second opinion. A lower-risk result can be wrong.

[Tamil guide](START_TAMIL.txt) · [Evaluation report](Phishing-URL-Detector-Project_V1_Report.pdf) · [Test data for the demo](data/demo_batch.csv)

**Windows quick start** — Download the repository using **Code → Download ZIP**, extract it and double-click **START.bat**.

**தமிழில்** — ZIP-ஐ extract செய்து START.bat திறக்கவும். Internet இல்லாமல் பயன்படுத்த START_OFFLINE.bat திறக்கவும். Link-ஐ paste செய்து Analyze URL அழுத்தவும்.

## Start

1. Extract the ZIP to a writable folder. Install Python 3.10 or newer and enable **Add Python to PATH**. Tested with Python 3.12.10.
2. Double-click **START.bat**. The included Decision Tree is already trained. No API keys, accounts or pip installs are required.
3. Keep the terminal open. If the browser does not open, copy the exact 127.0.0.1 address printed in the terminal. Stop with Ctrl+C.

**START_OFFLINE.bat** disables network updates. On other operating systems use `python3 app.py` or `python3 app.py --offline`. For a fixed local address run `python app.py --no-browser --port 8765`. Do not expose this classroom server publicly.

## Two-minute demo

1. Try **Standard URL**. Expand **Why this score?** to see the path through the tree.
2. Select **Hidden host**. Point to the actual host after @. The site is never opened.
3. Compare **Plain HTTP** with the first example. The model evaluates the same normalized host, while a plain HTTP warning changes the suggested action.
4. Under **Batch scan → Paste message**, choose **Try example → Extract links**. Select **Analyze batch**. Only explicit HTTP, HTTPS and www links are extracted, and the original message stays in this tab. Check the extracted text before scanning. You can filter the result table by verdict and export the visible rows.
5. Open **Batch scan**, select data/demo_batch.csv and analyze. Exported rows include hostnames, scores, list results and warnings, omitting paths and queries. The scanner accepts up to 100 non-empty lines or a UTF-8 CSV with a URL column, up to 1 MB. Invalid entries are identified individually.
6. Open **Model report** for the validation comparison, test confusion matrix and offline replay. Print the model report or a single result to PDF. Exports can reveal hostnames. Avoid entering private links, access tokens and passwords.

## Online and offline operation

The scanner always runs locally. With START.bat, a background task fetches [HaGeZi TIF Mini](https://github.com/hagezi/dns-blocklists) through a fixed HTTPS address on jsDelivr. If Python cannot get the list, the browser tries the same publisher’s fixed GitHub mirror, with no cookies or referrer. The local app checks the list format, entry count, size and publication time before accepting it. The service receives a list download request and ordinary connection metadata, never the checked URL or hostname. The application creates no scan log or history. The UI retains results until a reload. The CLI is model and rules only.

- The top right menu shows the download status, entry count and local download time. The list contains several threat types. A host or parent match takes priority as **Threat listed**. A missing entry is inconclusive. IP addresses are checked by URL rules, outside this domain-only list.
- Refresh is attempted on startup and while the browser is open when the cache is eight hours old. The manual update has a 30-second cooldown. Network failures preserve usable cache entries. Entries expire seven days after publication. Offline mode can use this cache. No blocklist is redistributed.
- **Local only** means the model and rules are available without a list. If an update completes after a batch, rerun that batch to apply the new list. The single scan updates automatically when active.
- The live list format was checked in a browser. Automated tests cover the mirror, cache, expiry and failure paths with controlled data. Live end-to-end refresh on the test machine was blocked by network isolation. Confirm the list count before presenting online mode.

## What the scores mean

The model uses 21 normalized hostname features. It removes the scheme, leading www., port, path, credentials and query to reduce dataset formatting bias. A separate parser computes 26 full URL properties for inspection and warning rules. The tree score is the smoothed phishing fraction in the leaf. Different addresses can reach the same leaf. It is uncalibrated.

- **Likely phishing** means an ML score of at least 50%.
- **Review advised** means a lower score with at least one rule warning or a score of 25% to below 50%.
- **Lower risk** means below 25% with no matching rule warning. It does not certify legitimacy.
- The live threat list takes priority over all three labels. The score remains the model's output.

## Experiment and limitations

Source: Prasad, A. & Chandra, S. (2024), [PhiUSIIL Phishing URL (Website)](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset), UCI Machine Learning Repository, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). [Associated paper](https://doi.org/10.1016/j.cose.2023.103545). Changes include URL and label selection, deduplication, normalization and feature extraction. The source has numeric 0 for phishing and 1 for legitimate. Phishing-URL-Detector-Project maps phishing to the positive class.

All 134,850 legitimate records used HTTPS and a www prefix with no non-root path or query. A whole-URL model could learn those collection conventions. The UCI model therefore uses a separate hostname profile. The synthetic baseline and real evaluation are not directly comparable.

Of 235,795 records, 425 repeated rows and 4 invalid inputs were removed. No sample cap was applied. Split by normalized hostname with seed 42. Training used 141,220 rows and validation used 47,073. Candidates were ranked by validation F1 followed by ROC AUC and fixed order. The best was refitted on the combined 188,293 development rows. The final 47,073 test rows share no normalized host with development. Subdomains of a parent can still occur across splits.

| Test measure | Result |
|---|---:|
| Accuracy | 83.40% |
| Precision | 93.41% |
| Recall | 65.78% |
| F1 | 77.19% |
| ROC AUC | 85.63% |

| Actual class | Likely phishing | Review advised | Lower risk |
|---|---:|---:|---:|
| Phishing | 13,223 | 5,779 | 1,101 |
| Legitimate | 933 | 2,982 | 23,055 |

Test metrics use the model alone at 50%. The three-way table replays the same test with offline rules. Reviews are not confirmed detections. No threat feed was used to compute either result. A compromised host, a shortened link, a similar-looking domain, or an unfamiliar subdomain can mislead this system. Evaluate on independent later data and use registrable-domain grouping for a future study.

## Reproduce and develop

The full UCI source is kept out of the distribution to avoid circulating live addresses. **RETRAIN_REAL.bat** verifies an existing data/PhiUSIIL_Phishing_URL_Dataset.csv, looks for the original phiusiil+phishing+url+dataset.zip in data or Downloads, or fetches the UCI archive. It verifies the CSV against the original release, trains the portable models and replays the test set. A changed release requires checking the label definitions and training profile. Do not open any addresses in the dataset.

```text
python real_data.py                  # replay the saved UCI model
python real_data.py --train          # replace portable model and reports, then replay
python predict.py "https://www.example.org/"
python -m unittest discover -s tests -v
node tests/check_tools.cjs           # optional Node 18+ message and update tests
node tests/check_ui.cjs              # optional Node 18+ local API and UI logic smoke test
python train.py --data data/sample_urls.csv
```

The final command writes to sample_run, protecting the UCI model. Custom CSV training should use a separate directory, for example `python train.py --data data/custom.csv --output custom_run --phishing-label 1`. Custom files use the 26 URL features by default. Only the verified UCI CSV selects the normalized host profile. Keep the original model when trying changes. Restart the app after retraining.

| Module | Responsibility |
|---|---|
| app.py, web/ | Local server, scanner, batch import and browser reporting |
| features.py, host_model.py | URL validation, warning rules and model inputs |
| portable.py, train.py | Logistic Regression, Decision Tree and Random Forest, host splitting and evaluation |
| predict.py, reputation.py | Model scoring, decision path and optional domain-list checks |
| real_data.py | Verified source preparation and independent replay |
| models/portable.json | Bundled trained Decision Tree |
| results/ | Model comparison, test summary and offline outcome counts |
| tests/ | Python regression suite and optional UI logic smoke test |

The portable forest uses 25 trees, up to 18,000 bootstrap draws per tree. The optional scikit-learn backend in advanced.py uses requirements.txt and is not required for running or training the portable model. To try it, install requirements in a separate environment and run `python train.py --advanced --data data/PhiUSIIL_Phishing_URL_Dataset.csv --phishing-label 0`, then `python app.py --advanced`. Only use joblib models trained by you. The optional backend was not exercised on this machine.
