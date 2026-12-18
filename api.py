from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
import sqlite3
import uuid
import os

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from pydantic import BaseModel
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from detector import analyze_event

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "cloudsentinel_alerts.db"

AWS_PROFILE = os.getenv("AWS_PROFILE", "cloudsentinel")
AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")

app = FastAPI(title="CloudSentinel API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5175",
        "http://127.0.0.1:5175",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def get_tables(connection):
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()
    return {row["name"] for row in rows}


def get_columns(connection, table):
    return {
        row["name"]
        for row in connection.execute(
            f'PRAGMA table_info("{table}")'
        ).fetchall()
    }


def create_alert_if_anomalous(connection, event):
    try:
        result = analyze_event(event)
    except (KeyError, TypeError, ValueError):
        return

    if not result.get("is_anomaly"):
        return

    tables = get_tables(connection)
    if "alerts" not in tables:
        return

    columns = get_columns(connection, "alerts")
    event_id = result.get("event_id", event.get("event_id"))

    if event_id is None or "event_id" not in columns:
        return

    existing = connection.execute(
        "SELECT 1 FROM alerts WHERE event_id = ? LIMIT 1",
        (event_id,),
    ).fetchone()

    if existing:
        return

    alert = {
        "alert_id": str(uuid.uuid4()),
        "event_id": event_id,
        "timestamp": result.get(
            "timestamp", datetime.now(timezone.utc).isoformat()
        ),
        "service": result.get("service", "unknown"),
        "source_ip": result.get("source_ip", "unknown"),
        "risk_score": result.get("risk_score", 0),
        "anomaly_score": result.get("anomaly_score", 0),
        "explanation": result.get("explanation", "Anomaly detected."),
        "progression": result.get("predicted_progression", ""),
        "status": "New",
    }

    available = {
        key: value for key, value in alert.items()
        if key in columns
    }

    if "alert_id" not in available or "status" not in available:
        return

    fields = list(available)
    placeholders = ", ".join("?" for _ in fields)
    field_names = ", ".join(f'"{field}"' for field in fields)

    connection.execute(
        f"INSERT INTO alerts ({field_names}) VALUES ({placeholders})",
        [available[field] for field in fields],
    )


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "CloudSentinel API"}


@app.get("/api/events")
def get_events(limit: int = 100):
    limit = max(1, min(limit, 300))

    if not DB_PATH.exists():
        return {"events": [], "count": 0}

    with get_connection() as connection:
        tables = get_tables(connection)

        if "telemetry_events" not in tables:
            return {"events": [], "count": 0}

        rows = connection.execute(
            "SELECT * FROM telemetry_events ORDER BY event_id DESC LIMIT ?",
            (limit,),
        ).fetchall()

        for row in rows:
            item = dict(row)
            payload = item.get("payload")

            if payload:
                try:
                    event = json.loads(payload)
                except (json.JSONDecodeError, TypeError):
                    event = item
            else:
                event = item

            if isinstance(event, dict):
                create_alert_if_anomalous(connection, event)

    events = []

    for row in rows:
        item = dict(row)
        payload = item.get("payload")

        if payload:
            try:
                event = json.loads(payload)
                events.append(event)
                continue
            except (json.JSONDecodeError, TypeError):
                pass

        events.append(item)

    return {"events": events, "count": len(events)}


@app.get("/api/alerts")
def get_alerts():
    if not DB_PATH.exists():
        return {"alerts": [], "count": 0}

    with get_connection() as connection:
        tables = get_tables(connection)

        if "alerts" not in tables:
            return {"alerts": [], "count": 0}

        rows = connection.execute(
            "SELECT * FROM alerts ORDER BY rowid DESC LIMIT 500"
        ).fetchall()

    alerts = [dict(row) for row in rows]
    return {"alerts": alerts, "count": len(alerts)}


@app.post("/api/analyze")
def analyze_telemetry(event: dict):
    try:
        return analyze_event(event)
    except KeyError as error:
        raise HTTPException(
            status_code=422,
            detail=f"Missing required telemetry feature: {error.args[0]}",
        ) from error
    except (TypeError, ValueError) as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@app.get("/api/status")
def get_status():
    return {
        "status": "ok",
        "model": "Isolation Forest",
        "telemetry_source": "existing SQLite history",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/aws/status")
def aws_status():
    try:
        session = boto3.Session(
            profile_name=AWS_PROFILE,
            region_name=AWS_REGION,
        )
        identity = session.client("sts").get_caller_identity()

        return {
            "status": "connected",
            "account": identity["Account"],
            "region": AWS_REGION,
            "profile": AWS_PROFILE,
        }
    except (BotoCoreError, ClientError, NoCredentialsError) as error:
        raise HTTPException(
            status_code=503,
            detail=f"AWS connection failed: {type(error).__name__}",
        ) from error


@app.get("/api/aws/metrics")
def aws_metrics():
    try:
        session = boto3.Session(
            profile_name=AWS_PROFILE,
            region_name=AWS_REGION,
        )
        cloudwatch = session.client("cloudwatch")
        response = cloudwatch.list_metrics()

        metrics = [
            {
                "namespace": metric.get("Namespace"),
                "metric_name": metric.get("MetricName"),
                "dimensions": metric.get("Dimensions", []),
            }
            for metric in response.get("Metrics", [])[:50]
        ]

        return {
            "status": "success",
            "region": AWS_REGION,
            "count": len(metrics),
            "metrics": metrics,
            "message": (
                "No CloudWatch metrics found in this region."
                if not metrics else "CloudWatch metrics retrieved."
            ),
        }
    except (BotoCoreError, ClientError, NoCredentialsError) as error:
        raise HTTPException(
            status_code=503,
            detail=f"CloudWatch request failed: {type(error).__name__}",
        ) from error


@app.get("/api/aws/ec2-telemetry")
def aws_ec2_telemetry():
    try:
        session = boto3.Session(
            profile_name=AWS_PROFILE,
            region_name=AWS_REGION,
        )
        ec2 = session.client("ec2")
        cloudwatch = session.client("cloudwatch")

        response = ec2.describe_instances(
            Filters=[
                {"Name": "instance-state-name", "Values": ["running"]}
            ]
        )

        instances = []
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(hours=1)

        for reservation in response.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                instance_id = instance.get("InstanceId")
                if not instance_id:
                    continue

                name = next(
                    (
                        tag.get("Value")
                        for tag in instance.get("Tags", [])
                        if tag.get("Key") == "Name"
                    ),
                    instance_id,
                )

                metric_response = cloudwatch.get_metric_statistics(
                    Namespace="AWS/EC2",
                    MetricName="CPUUtilization",
                    Dimensions=[
                        {"Name": "InstanceId", "Value": instance_id}
                    ],
                    StartTime=start_time,
                    EndTime=end_time,
                    Period=300,
                    Statistics=["Average"],
                )

                datapoints = sorted(
                    metric_response.get("Datapoints", []),
                    key=lambda point: point["Timestamp"],
                )
                latest = datapoints[-1] if datapoints else None

                instances.append({
                    "instance_id": instance_id,
                    "name": name,
                    "state": instance.get("State", {}).get("Name", "unknown"),
                    "instance_type": instance.get("InstanceType", "unknown"),
                    "availability_zone": instance.get(
                        "Placement", {}
                    ).get("AvailabilityZone", "unknown"),
                    "cpu_utilization": (
                        round(latest["Average"], 2) if latest else None
                    ),
                    "cpu_metric_timestamp": (
                        latest["Timestamp"].isoformat() if latest else None
                    ),
                })

        return {
            "status": "success",
            "region": AWS_REGION,
            "count": len(instances),
            "instances": instances,
            "message": (
                "No running EC2 instances found in this region."
                if not instances
                else "Running EC2 instances retrieved. CPU data may take several minutes to appear."
            ),
        }
    except (BotoCoreError, ClientError, NoCredentialsError) as error:
        raise HTTPException(
            status_code=503,
            detail=f"EC2 telemetry request failed: {type(error).__name__}",
        ) from error


class AlertStatusUpdate(BaseModel):
    status: str


@app.patch("/api/alerts/{alert_id}")
def update_alert_status(alert_id: str, update: AlertStatusUpdate):
    allowed_statuses = {"New", "Acknowledged", "Resolved"}

    if update.status not in allowed_statuses:
        raise HTTPException(
            status_code=422,
            detail="Status must be New, Acknowledged, or Resolved.",
        )

    if not DB_PATH.exists():
        raise HTTPException(status_code=404, detail="Database not found.")

    with get_connection() as connection:
        tables = get_tables(connection)

        if "alerts" not in tables:
            raise HTTPException(status_code=404, detail="Alerts table not found.")

        columns = get_columns(connection, "alerts")

        if not {"alert_id", "status"}.issubset(columns):
            raise HTTPException(
                status_code=500,
                detail="Alerts table is missing required columns.",
            )

        cursor = connection.execute(
            "UPDATE alerts SET status = ? WHERE alert_id = ?",
            (update.status, alert_id),
        )

        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found.")

        row = connection.execute(
            "SELECT * FROM alerts WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()

        return {
            "message": "Alert status updated.",
            "alert": dict(row),
        }
