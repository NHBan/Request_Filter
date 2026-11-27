import importlib.util
import os
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "dataset_requests.csv")
PLOTS_DIR = os.path.join(BASE_DIR, "plots")
SAVED_MODELS_DIR = os.path.join(BASE_DIR, "saved_models")


def _import_module(module_name: str, file_path: str):
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod_lr = _import_module("lr_mod", os.path.join(BASE_DIR, "02_logistic_early_stopping.py"))
mod_dt = _import_module("dt_mod", os.path.join(BASE_DIR, "03_decision_tree.py"))

def train_and_select_rf(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    n_estimators_list=None,
):
    if n_estimators_list is None:
        n_estimators_list = [10, 30, 50, 100, 200]

    val_accs_dict = {}
    best_rf_model = None
    best_n_trees = None
    best_val_acc = -1.0

    for n_trees in n_estimators_list:
        rf = RandomForestClassifier(
            n_estimators=n_trees,
            criterion="gini",
            max_features="sqrt",
            random_state=42,
        )
        # huấn luyện trên tập train
        rf.fit(X_train, y_train)
        #thực hiện dán nhãn trên tập X_val
        val_pred = rf.predict(X_val)
        val_acc = float(np.mean(val_pred == y_val) * 100.0)
        val_accs_dict[n_trees] = val_acc

        if val_acc > best_val_acc:
            best_val_acc = val_acc
            best_rf_model = rf
            best_n_trees = n_trees

    return best_rf_model, best_n_trees, val_accs_dict

def compute_metrics_from_cm(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> dict:
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    #positive and negative
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))

    total = tp + tn + fp + fn
    # độ chính xác dự đoán đúng trên tổng số dự đoán
    accuracy = float((tp + tn) / total) if total > 0 else 0.0
    # độ chính xác dự đoán đúng tấn công (1) trên tổng số dự đoán tấn công
    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    # độ phủ dự đoán đúng tấn công trên toàn bộ các tấn công
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    # trung hòa precision và recall
    f1 = float(2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    roc_auc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "roc_auc": roc_auc,
    }
