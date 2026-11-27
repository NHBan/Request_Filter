import importlib.util
import os
import numpy as np
from sklearn.ensemble import RandomForestClassifier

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


