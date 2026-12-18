
import random
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score
from telemetry import generate_event

SEED = 42
N_TRAIN = 3000
N_CALIBRATION = 1000

FEATURES = [
    "cpu_percent",
    "memory_percent",
    "network_mb",
    "api_requests",
    "failed_logins",
]

random.seed(SEED)
np.random.seed(SEED)

def generate_events(start_id, count):
    return [
        generate_event(i)
        for i in range(start_id, start_id + count)
    ]

training_events = generate_events(1, N_TRAIN)
calibration_events = generate_events(
    N_TRAIN + 1, N_CALIBRATION
)

normal_events = [
    event for event in training_events
    if event["demo_label"] == "normal"
]

X_train = pd.DataFrame(normal_events)[FEATURES]
X_calibration = pd.DataFrame(calibration_events)[FEATURES]

y_calibration = np.array([
    int(event["demo_label"] == "simulated_suspicious")
    for event in calibration_events
])

model = IsolationForest(
    n_estimators=200,
    contamination="auto",
    random_state=SEED,
    n_jobs=1,
)
model.fit(X_train)

calibration_scores = -model.decision_function(X_calibration)

best_f1 = -1
best_threshold = None

thresholds = np.unique(
    np.percentile(
        calibration_scores,
        np.arange(70, 99.6, 0.25),
    )
)

for threshold in thresholds:
    predictions = (calibration_scores >= threshold).astype(int)
    score = f1_score(
        y_calibration,
        predictions,
        zero_division=0,
    )

    if score > best_f1:
        best_f1 = score
        best_threshold = float(threshold)

joblib.dump(
    {
        "model": model,
        "threshold": best_threshold,
        "features": FEATURES,
        "calibration_f1": float(best_f1),
    },
    "cloudsentinel_model.joblib",
)

print("CloudSentinel model training complete")
print(f"Normal training events: {len(normal_events)}")
print(f"Calibration events: {len(calibration_events)}")
print(f"Selected threshold: {best_threshold:.6f}")
print(f"Calibration F1-score: {best_f1:.2%}")
print("Saved: cloudsentinel_model.joblib")
