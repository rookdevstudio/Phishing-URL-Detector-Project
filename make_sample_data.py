"""Generate a SMALL SYNTHETIC dataset so you can test the pipeline end to end.

!! This is demo data only. For your project report, train on a real dataset
(see README.md) - results on synthetic data are not meaningful. !!
"""
import argparse
import csv
import random
from pathlib import Path

LEGIT_DOMAINS = [
    "google.com", "wikipedia.org", "github.com", "python.org", "bbc.com",
    "nytimes.com", "amazon.in", "flipkart.com", "irctc.co.in", "thehindu.com",
    "stackoverflow.com", "microsoft.com", "apple.com", "linkedin.com",
    "coursera.org", "khanacademy.org", "who.int", "nic.in", "mozilla.org",
]
LEGIT_PATHS = [
    "", "about", "docs/getting-started", "news/2026/market-update",
    "products/laptops", "courses/machine-learning", "search?q=python+tutorial",
    "wiki/Machine_learning", "blog/how-to-learn-sql", "help/contact",
    "category/books/page/2", "login", "account/settings", "support/faq",
]
BRANDS = ["paypal", "amazon", "sbi", "hdfc", "icici", "netflix",
          "microsoft", "apple", "google", "facebook"]
WORDS = ["login", "verify", "secure", "account", "update", "confirm",
         "signin", "billing", "support", "wallet"]
BAD_TLDS = ["xyz", "top", "tk", "ml", "ga", "cf", "click", "icu", "link", "work"]
ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"


def rand_str(n):
    return "".join(random.choice(ALNUM) for _ in range(n))


def legit_url():
    scheme = "https" if random.random() < 0.9 else "http"
    www = "www." if random.random() < 0.6 else ""
    path = random.choice(LEGIT_PATHS)
    if random.random() < 0.15:  # some legit URLs are long / messy too
        path += f"?id={rand_str(12)}&ref={rand_str(6)}&utm_source=newsletter"
    return f"{scheme}://{www}{random.choice(LEGIT_DOMAINS)}/{path}"


def phishing_url():
    brand, brand2 = random.choice(BRANDS), random.choice(BRANDS)
    word, tld = random.choice(WORDS), random.choice(BAD_TLDS)
    scheme = "https" if random.random() < 0.3 else "http"
    ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
    kind = random.randint(1, 6)
    if kind == 1:
        return f"http://{ip}/{word}/{brand}/index.php?id={rand_str(10)}"
    if kind == 2:
        return f"{scheme}://{brand}.{word}-{rand_str(5)}.{tld}/{word}"
    if kind == 3:
        return (f"{scheme}://{brand}-{word}-{brand2}.{rand_str(6)}.com/"
                f"{word}.php?session={rand_str(24)}")
    if kind == 4:
        return f"http://{brand}.com@{rand_str(8)}.{tld}/{word}"
    if kind == 5:
        path = "/".join(rand_str(6) for _ in range(4))
        return f"{scheme}://{rand_str(10)}.{tld}/{path}/{word}-{brand}.html"
    return f"{scheme}://{rand_str(8)}.com/index.html"  # "clean-looking" case


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=2000, help="rows per class")
    ap.add_argument("--out", default="data/sample_urls.csv")
    args = ap.parse_args()

    random.seed(42)
    rows = [(legit_url(), 0) for _ in range(args.n)]
    rows += [(phishing_url(), 1) for _ in range(args.n)]
    random.shuffle(rows)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label"])  # label: 1 = phishing, 0 = legitimate
        w.writerows(rows)
    print(f"Wrote {len(rows)} synthetic rows to {out}")


if __name__ == "__main__":
    main()
