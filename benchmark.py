
import random
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)
from telemetry import generate_event
from rule_detector import analyze_rule_event

SEED = 42
N_TRAIN = 3000
N_CALIBRATION = 1000
N_TEST = 2000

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

train = generate_events(1, N_TRAIN)
calibration = generate_events(N_TRAIN + 1, N_CALIBRATION)
test = generate_events(N_TRAIN + N_CALIBRATION + 1, N_TEST)

X_train = pd.DataFrame([
    event for event in train
    if event["demo_label"] == "normal"
])[FEATURES]

X_calibration = pd.DataFrame(calibration)[FEATURES]
X_test = pd.DataFrame(test)[FEATURES]

def get_labels(events):
    return np.array([
        int(event["demo_label"] == "simulated_suspicious")
        for event in events
    ])

y_calibration = get_labels(calibration)
y_test = get_labels(test)

model = IsolationForest(
    n_estimators=200,
    contamination="auto",
    random_state=SEED,
    n_jobs=1,
)
model.fit(X_train)

calibration_scores = -model.decision_function(X_calibration)

best_threshold = None
best_f1 = -1

for threshold in np.unique(
    np.percentile(calibration_scores, np.arange(70, 99.6, 0.25))
):
    predictions = (calibration_scores >= threshold).astype(int)
    score = f1_score(y_calibration, predictions, zero_division=0)

    if score > best_f1:
        best_f1 = score
        best_threshold = float(threshold)

test_scores = -model.decision_function(X_test)
ml_predictions = (test_scores >= best_threshold).astype(int)

rule_predictions = np.array([
    int(analyze_rule_event(event)["is_anomaly"])
    for event in test
])

def report(name, actual, predicted):
    tn, fp, fn, tp = confusion_matrix(
        actual, predicted, labels=[0, 1]
    ).ravel()

    print(f"\n{name}")
    print("-" * 42)
    print(f"Accuracy:            {accuracy_score(actual, predicted):.2%}")
    print(f"Precision:           {precision_score(actual, predicted, zero_division=0):.2%}")
    print(f"Recall:              {recall_score(actual, predicted, zero_division=0):.2%}")
    print(f"F1-score:            {f1_score(actual, predicted, zero_division=0):.2%}")
    print(f"False-positive rate:  {fp / max(fp + tn, 1):.2%}")
    print(f"TN={tn}, FP={fp}, FN={fn}, TP={tp}")

def metrics_row(name, actual, predicted):
    tn, fp, fn, tp = confusion_matrix(
        actual, predicted, labels=[0, 1]
    ).ravel()

    return {
        "Detector": name,
        "Accuracy": accuracy_score(actual, predicted),
        "Precision": precision_score(actual, predicted, zero_division=0),
        "Recall": recall_score(actual, predicted, zero_division=0),
        "F1_score": f1_score(actual, predicted, zero_division=0),
        "False_positive_rate": fp / max(fp + tn, 1),
        "True_negatives": tn,
        "False_positives": fp,
        "False_negatives": fn,
        "True_positives": tp,
        "Test_events": len(actual),
        "Suspicious_events": int(actual.sum()),
    }

results = pd.DataFrame([
    metrics_row("Rule-based", y_test, rule_predictions),
    metrics_row("Isolation Forest", y_test, ml_predictions),
])

results.to_csv("cloudsentinel_benchmark.csv", index=False)
print("\nSaved benchmark report: cloudsentinel_benchmark.csv")

print("CLOUDSENTINEL REPRODUCIBLE BENCHMARK")
print(f"Training events: {len(train)}")
print(f"Normal training events: {len(X_train)}")
print(f"Calibration events: {len(calibration)}")
print(f"Test events: {len(test)}")
print(f"Suspicious test events: {y_test.sum()}")
print(f"Selected threshold: {best_threshold:.6f}")
print(f"Calibration F1-score: {best_f1:.2%}")

report("Rule-based detector", y_test, rule_predictions)
report("Isolation Forest", y_test, ml_predictions)
