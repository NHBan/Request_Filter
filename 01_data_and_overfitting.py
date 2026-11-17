
import os
import pandas as pd
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import StandardScaler

from feature_extractor import FEATURE_NAMES

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "dataset_requests.csv")


def load_and_explore_data(csv_path: str):
    df = pd.read_csv(csv_path)
    print(f"Tổng số mẫu: {len(df)} | Số cột: {df.shape[1]}")
    print("\nPhân bố nhãn :")
    print(df["label"].value_counts())
    print("\nPhân bố loại tấn công :")
    print(df["attack_type"].value_counts())
    X =df[FEATURE_NAMES]
    y = df["label"]
    return df, X, y


def split_train_val_test(X, y):
    #chia dữ liệu 60_20_20;
    X_temp,X_test,y_temp,y_test=train_test_split(X,y,test_size=0.2,random_state=42,stratify=y)
    X_train,X_val,y_train,y_val=train_test_split(X_temp,y_temp,test_size=0.25,random_state=42,stratify=y_temp)
    return X_train, X_val, X_test, y_train, y_val, y_test


def scale_features(X_train, X_val, X_test):
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)
    X_test_scaled = scaler.transform(X_test)
    return scaler, X_train_scaled, X_val_scaled, X_test_scaled


def setup_kfold(n_splits: int = 5):
    return StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)


if __name__ == "__main__":
    df, X, y = load_and_explore_data(DATASET_PATH)
    print("\n Đã đọc file css")
