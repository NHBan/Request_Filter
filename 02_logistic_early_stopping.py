import os
import matplotlib
matplotlib.use("Agg")
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from feature_extractor import FEATURE_NAMES

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "dataset_requests.csv")
PLOTS_DIR = os.path.join(BASE_DIR, "plots")


def load_and_prepare_data(csv_path: str):
    df = pd.read_csv(csv_path)
    X = df[FEATURE_NAMES].to_numpy(dtype=np.float64)
    y = df["label"].to_numpy(dtype=np.float64)

    X_temp, X_test, y_temp, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_temp, y_temp, test_size=0.25, random_state=42, stratify=y_temp
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)
    X_test_scaled = scaler.transform(X_test)

    return scaler, X_train_scaled, X_val_scaled, X_test_scaled, y_train, y_val, y_test


def sigmoid(z: np.ndarray) -> np.ndarray: #sigmoid function
    z_clipped = np.clip(z, -500, 500)
    return 1.0 / (1.0 + np.exp(-z_clipped))
def compute_loss(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    eps = 1e-15
    y_pred_clipped = np.clip(y_pred, eps, 1.0 - eps)
    loss = -np.mean(
        y_true * np.log(y_pred_clipped) + (1.0 - y_true) * np.log(1.0 - y_pred_clipped)
    )
    return float(loss)
def train_logistic_gd(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    lr: float = 0.1,
    epochs: int = 1000,
    patience: int = 20,
):
    m, n_features = X_train.shape # khai báo kích thước 
    w = np.zeros(n_features, dtype=np.float64)
    b = 0.0

    train_losses = []
    val_losses = []

    best_val_loss = float("inf")
    best_w = w.copy()
    best_b = b
    best_epoch = 0
    wait = 0

    for epoch in range(1, epochs + 1):
        # 3a: lan truyền xuôi và tính train_loss
        z_train = X_train @ w + b
        y_hat_train = sigmoid(z_train)
        train_loss = compute_loss(y_train, y_hat_train)
        train_losses.append(train_loss)

        # 3b: tính gradient dw, db và cập nhật w, b
        error = y_hat_train - y_train
        dw = (X_train.T @ error) / m
        db = float(np.mean(error))
        w -= lr * dw
        b -= lr * db

        # 3c: đánh giá trên tập validation và kiểm tra Early Stopping
        z_val = X_val @ w + b
        y_hat_val = sigmoid(z_val)
        val_loss = compute_loss(y_val, y_hat_val)
        val_losses.append(val_loss)

        if val_loss < best_val_loss:
            best_val_loss = val_loss
            best_w = w.copy()
            best_b = b
            best_epoch = epoch
            wait = 0
        else:
            wait += 1
            if wait >= patience:
                break

    return best_w, best_b, train_losses, val_losses, best_epoch



