import pandas as pd
from sklearn.metrics import (
    confusion_matrix,
    classification_report,
    accuracy_score
)
from telemetry import generate_event
from detector import analyze_event

events = [generate_event(i) for i in range(1, 1001)]
results = [analyze_event(event) for event in events]

actual = [
    1 if event["demo_label"] == "simulated_suspicious" else 0
    for event in results
]

predicted = [
    1 if event["is_anomaly"] else 0
    for event in results
]

print("\nCLOUDSENTINEL MODEL EVALUATION")
print("=" * 40)

print(f"Total events: {len(results)}")
print(f"Actual suspicious events: {sum(actual)}")
print(f"Predicted anomalies: {sum(predicted)}")
print(f"Accuracy: {accuracy_score(actual, predicted):.2%}")

print("\nClassification Report:")
print(
    classification_report(
        actual,
        predicted,
        labels=[0, 1],
        target_names=["Normal", "Suspicious"],
        zero_division=0
    )
)

tn, fp, fn, tp = confusion_matrix(
    actual, predicted, labels=[0, 1]
).ravel()

print("Confusion Matrix:")
print(f"True Negatives:  {tn}")
print(f"False Positives: {fp}")
print(f"False Negatives: {fn}")
print(f"True Positives:  {tp}")

false_positive_rate = fp / max(fp + tn, 1)

print(f"\nFalse Positive Rate: {false_positive_rate:.2%}")
