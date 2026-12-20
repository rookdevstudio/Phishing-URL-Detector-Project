"""Optional scikit-learn training backend and printable charts."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import ConfusionMatrixDisplay
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from features import FEATURE_NAMES


def build_models(seed):
    models = {
        "Logistic Regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=2000, class_weight="balanced")),
        "Random Forest": RandomForestClassifier(
            n_estimators=200, n_jobs=-1, class_weight="balanced",
            random_state=seed),
        "Gradient Boosting": GradientBoostingClassifier(random_state=seed),
    }
    try:
        from xgboost import XGBClassifier
        models["XGBoost"] = XGBClassifier(
            n_estimators=300, max_depth=6, learning_rate=0.1,
            eval_metric="logloss", random_state=seed, n_jobs=-1)
    except ImportError:
        print("(xgboost not installed - skipping it. `pip install xgboost` to add it.)")
    return models


def charts(best_name, best, matrix, directory, names=FEATURE_NAMES):
    # Confusion matrix of the best model
    cm = np.array(matrix)
    disp = ConfusionMatrixDisplay(cm, display_labels=["Legitimate", "Phishing"])
    fig, ax = plt.subplots(figsize=(5, 4))
    disp.plot(ax=ax, cmap="Blues", colorbar=False)
    ax.set_title(f"Confusion matrix - {best_name}")
    fig.tight_layout()
    fig.savefig(directory / "confusion_matrix.png", dpi=150)
    plt.close(fig)

    # Feature importance (Random Forest) for the report
    if best_name == "Random Forest":
        imp = pd.Series(best.feature_importances_,
                        index=names).sort_values().tail(15)
        fig, ax = plt.subplots(figsize=(6, 5))
        imp.plot.barh(ax=ax, color="#3b6ea5")
        ax.set_title("Top 15 features (Random Forest)")
        ax.set_xlabel("Importance")
        fig.tight_layout()
        fig.savefig(directory / "feature_importance.png", dpi=150)
        plt.close(fig)


