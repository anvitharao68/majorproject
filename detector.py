
from pathlib import Path
import joblib
import pandas as pd

MODEL_PATH = Path(__file__).with_name("cloudsentinel_model.joblib")

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        "CloudSentinel model not found. Run: python train_detector.py"
    )

saved = joblib.load(MODEL_PATH)
model = saved["model"]
threshold = saved["threshold"]
FEATURES = saved["features"]

def analyze_event(event: dict) -> dict:
    event = dict(event)

    features = pd.DataFrame(
        [{name: event[name] for name in FEATURES}]
    )

    anomaly_score = float(-model.decision_function(features)[0])
    is_anomaly = anomaly_score >= threshold

    deviations = model.decision_function(features)[0]
    risk_score = int(
        max(0, min(100, round(50 + (anomaly_score - threshold) * 400)))
    )

    reasons = []

    if event["failed_logins"] >= 5:
        reasons.append("elevated failed-login activity")
    if event["api_requests"] >= 250:
        reasons.append("elevated API request volume")
    if event["network_mb"] >= 30:
        reasons.append("elevated network transfer")
    if event["cpu_percent"] >= 75:
        reasons.append("high CPU usage")
    if event["memory_percent"] >= 75:
        reasons.append("high memory usage")

    if is_anomaly and not reasons:
        explanation = (
            "Isolation Forest identified an unusual combination of telemetry features."
        )
    elif is_anomaly:
        explanation = (
            "Anomaly score exceeded the calibrated threshold. "
            "Potential contributing signals: " + ", ".join(reasons) + "."
        )
    else:
        explanation = (
            "Anomaly score is below the calibrated threshold."
            + (
                " Some elevated indicators were observed: "
                + ", ".join(reasons) + "."
                if reasons else ""
            )
        )

    failed_logins = event["failed_logins"]
    api_requests = event["api_requests"]
    network_mb = event["network_mb"]
    cpu = event["cpu_percent"]
    memory = event["memory_percent"]

    if failed_logins >= 5 and api_requests >= 250:
        progression = (
            "Possible credential attack with subsequent API activity; "
            "inspect authentication and request logs."
        )
    elif network_mb >= 30:
        progression = (
            "Possible unusual data transfer; correlate with database "
            "access and outbound network events."
        )
    elif cpu >= 75 or memory >= 75:
        progression = (
            "Possible resource abuse; monitor workload and service activity."
        )
    elif is_anomaly:
        progression = (
            "Unusual telemetry pattern; correlate with nearby events "
            "before inferring attack progression."
        )
    else:
        progression = "No progression inferred by current demo heuristics."

    event["anomaly_score"] = round(anomaly_score, 6)
    event["risk_score"] = risk_score
    event["is_anomaly"] = bool(is_anomaly)
    event["explanation"] = explanation
    event["predicted_progression"] = progression

    return event
