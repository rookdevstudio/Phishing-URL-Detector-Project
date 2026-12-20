"""Small, inspectable classifiers for offline demos. All model state is JSON."""
import math
import random
from statistics import fmean


def sigmoid(z):
    return 1 / (1 + math.exp(-max(-500, z)))


def logistic(X, y, rng):
    """Standardized logistic regression, balanced classes, SGD with L2."""
    mean = [fmean(c) for c in zip(*X)]
    scale = [math.sqrt(fmean((v - m)**2 for v in c)) or 1
             for c, m in zip(zip(*X), mean)]
    data = [[(v - m) / s for v, m, s in zip(row, mean, scale)] for row in X]
    weights = [0.] * len(mean)
    bias = 0.
    order = list(range(len(y)))
    balance = [len(y) / (2 * y.count(k)) for k in (0, 1)]
    for epoch in range(18):
        rng.shuffle(order)
        rate = .025 / (1 + epoch * .3)
        for i in order:
            row = data[i]
            p = sigmoid(bias + sum(a*b for a, b in zip(weights, row)))
            error = (p - y[i]) * balance[y[i]]
            bias -= rate * error
            for j, v in enumerate(row):
                weights[j] -= rate * (error * v + .002 * weights[j])
    return dict(kind="logistic", mean=mean, scale=scale, weights=weights, bias=bias)


def grow(X, y, indices, rng, subset, depth=0):
    """CART with Gini splits. A leaf contains a smoothed class fraction."""
    n = len(indices)
    positives = sum(y[i] for i in indices)
    leaf = (positives + 1) / (n + 2)
    if depth >= 9 or n < 12 or positives in (0, n):
        return leaf
    best = positives * (n - positives) / n
    split = None
    for j in rng.sample(range(len(X[0])), subset):
        pairs = sorted((X[i][j], y[i]) for i in indices)
        left = 0
        for k in range(1, n):
            v, label = pairs[k - 1]
            left += label
            if k < 5 or n - k < 5 or v == pairs[k][0]:
                continue
            right = positives - left
            loss = left * (k - left) / k + right * (n - k - right) / (n - k)
            if loss < best:
                best, split = loss, (j, (v + pairs[k][0]) / 2)
    if split is None:
        return leaf
    j, cut = split
    groups = [[], []]
    for i in indices:
        groups[int(X[i][j] > cut)].append(i)
    return [j, cut, *(grow(X, y, group, rng, subset, depth + 1) for group in groups)]


NAMES = ["Logistic Regression", "Decision Tree", "Random Forest"]


def fit(name, X, y, seed):
    rng = random.Random(seed)
    if name == NAMES[0]:
        return logistic(X, y, rng)
    indices = list(range(len(y)))
    if name == NAMES[1]:
        trees = [grow(X, y, indices, rng, len(X[0]))]
    else:
        # Bound the cost of each bootstrap tree on large URL corpora.
        trees = [grow(X, y, rng.choices(indices, k=min(len(y), 18000)), rng, math.isqrt(len(X[0])))
                 for _ in range(25)]
    return dict(kind="trees", trees=trees)


def score(model, row):
    if model["kind"] == "logistic":
        return sigmoid(model["bias"] + sum(
            w * (v - m) / s for w, v, m, s in
            zip(model["weights"], row, model["mean"], model["scale"])))
    votes = []
    for node in model["trees"]:
        while isinstance(node, list):
            j, cut, left, right = node
            node = left if row[j] <= cut else right
        votes.append(node)
    return fmean(votes)
