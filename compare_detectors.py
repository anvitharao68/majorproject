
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
from detector import analyze_event

SEED = 42
N_TRAIN = 3000
N_CALIBRATION = 1000
N_TEST = 2000

random.seed(SEED)
np.random.seed(SEED)

FEATURES = [
    "cpu_percent",
    "memory_percent",
    "network_mb",
    "api_requests",
    "failed_logins",
]

next_id = 1

def make_events(count):
    global next_id
    events = [generate_event(i) for i in range(next_id, next_id + count)]
    next_id += count
    return events

train_events = make_events(N_TRAIN)
calibration_events = make_events(N_CALIBRATION)
test_events = make_events(N_TEST)

normal_train = [
    event for event in train_events
    if event["demo_label"] == "normal"
]

X_train = pd.DataFrame(normal_train)[FEATURES]
X_calibration = pd.DataFrame(calibration_events)[FEATURES]
X_test = pd.DataFrame(test_events)[FEATURES]

def labels(events):
    return np.array([
        int(event["demo_label"] == "simulated_suspicious")
        for event in events
    ])

y_calibration = labels(calibration_events)
y_test = labels(test_events)

model = IsolationForest(
    n_estimators=200,
    contamination="auto",
    random_state=SEED,
    n_jobs=1,
)
model.fit(X_train)

calibration_scores = -model.decision_function(X_calibration)
test_scores = -model.decision_function(X_test)

best_f1 = -1
best_threshold = None

for threshold in np.unique(
    np.percentile(calibration_scores, np.arange(70, 99.6, 0.25))
):
    predictions = (calibration_scores >= threshold).astype(int)
    score = f1_score(y_calibration, predictions, zero_division=0)

    if score > best_f1:
        best_f1 = score
        best_threshold = threshold

rule_predictions = np.array([
    int(analyze_event(event)["is_anomaly"])
    for event in test_events
])

if_predictions = (test_scores >= best_threshold).astype(int)

def report(name, y_true, predictions):
    tn, fp, fn, tp = confusion_matrix(
        y_true, predictions, labels=[0, 1]
    ).ravel()

    print(f"\n{name}")
    print("-" * 40)
    print(f"Accuracy:            {accuracy_score(y_true, predictions):.2%}")
    print(f"Precision:           {precision_score(y_true, predictions, zero_division=0):.2%}")
    print(f"Recall:              {recall_score(y_true, predictions, zero_division=0):.2%}")
    print(f"F1-score:             {f1_score(y_true, predictions, zero_division=0):.2%}")
    print(f"False-positive rate:  {fp / max(fp + tn, 1):.2%}")
    print(f"TN={tn}, FP={fp}, FN={fn}, TP={tp}")

print("CLOUDSENTINEL FAIRER DETECTOR COMPARISON")
print(f"Normal training events: {len(normal_train)}")
print(f"Calibration events: {len(calibration_events)}")
print(f"Final test events: {len(test_events)}")
print(f"Suspicious final test events: {y_test.sum()}")
print(f"Threshold selected on calibration set: {best_threshold:.6f}")
print(f"Calibration F1-score: {best_f1:.2%}")

report("Rule-based detector", y_test, rule_predictions)
report("Isolation Forest", y_test, if_predictions)
