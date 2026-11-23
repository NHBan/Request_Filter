import os
import matplotlib
matplotlib.use("Agg")
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier, export_text

from feature_extractor import FEATURE_NAMES

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "dataset_requests.csv")
PLOTS_DIR = os.path.join(BASE_DIR, "plots")


def load_raw_splits(csv_path: str):
    df = pd.read_csv(csv_path)
    X = df[FEATURE_NAMES].to_numpy(dtype=np.float64)
    y = df["label"].to_numpy(dtype=np.int64)

    X_temp, X_test, y_temp, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_temp, y_temp, test_size=0.25, random_state=42, stratify=y_temp
    )
    return X_train, X_val, X_test, y_train, y_val, y_test


def compute_gini(y: np.ndarray) -> float:
    if(len(y)==0): return 0.0
    p1 =np.mean(y==1)
    p0=1.0-p1;
    return float(1.0-(p0**2+p1**2))
def evaluate_cart_depths(X_train, y_train, X_val, y_val, max_depths=range(1, 16)):
    #Huấn luyện cây quyết định với độ sâu max_depths
    train_accs = []
    val_accs = []
    models = []
    for d in max_depths:
        clf = DecisionTreeClassifier(criterion="gini", max_depth=d, random_state=42)
        clf.fit(X_train, y_train)
        train_acc = clf.score(X_train, y_train) * 100
        val_acc = clf.score(X_val, y_val) * 100
        train_accs.append(train_acc)
        val_accs.append(val_acc)
        models.append(clf)
    return list(max_depths), train_accs, val_accs, models
def extract_whitebox_rules(best_tree: DecisionTreeClassifier, feature_names: list) -> str:
    return export_text(best_tree, feature_names=feature_names, class_names=["NORMAL", "MALICIOUS"])

