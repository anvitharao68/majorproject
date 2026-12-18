import json
import time
import sqlite3
import uuid
from pathlib import Path
from collections import deque

import pandas as pd
import plotly.express as px
import streamlit as st

from telemetry import generate_event
from detector import analyze_event

st.set_page_config(page_title="CloudSentinel Live", page_icon="🛡️", layout="wide")

DB_PATH = Path(__file__).with_name("cloudsentinel_alerts.db")


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                event_id INTEGER,
                timestamp TEXT,
                service TEXT,
                source_ip TEXT,
                risk_score INTEGER,
                anomaly_score REAL,
                explanation TEXT,
                progression TEXT,
                status TEXT DEFAULT 'New'
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS telemetry_events (
                event_id INTEGER PRIMARY KEY,
                timestamp TEXT,
                payload TEXT NOT NULL
            )
        """)


def save_telemetry_event(event):
    clean_event = {
        key: value.item() if hasattr(value, "item") else value
        for key, value in event.items()
    }
    payload = json.dumps(clean_event, default=str)

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO telemetry_events (event_id, timestamp, payload)
            VALUES (?, ?, ?)
            """,
            (
                int(clean_event["event_id"]),
                str(clean_event["timestamp"]),
                payload,
            ),
        )


def get_recent_events(limit=300):
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            """
            SELECT payload
            FROM telemetry_events
            ORDER BY event_id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()

    events = [json.loads(row[0]) for row in rows]
    events.reverse()
    return events


def get_next_event_id():
    with sqlite3.connect(DB_PATH) as conn:
        result = conn.execute(
            "SELECT COALESCE(MAX(event_id), 0) + 1 FROM telemetry_events"
        ).fetchone()
    return int(result[0])


def save_alert(event):
    alert_id = f"{st.session_state.session_id}-{event['event_id']}"

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO alerts (
                alert_id, event_id, timestamp, service, source_ip,
                risk_score, anomaly_score, explanation, progression, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'New')
            """,
            (
                alert_id,
                int(event["event_id"]),
                str(event["timestamp"]),
                str(event["service"]),
                str(event["source_ip"]),
                int(event["risk_score"]),
                event.get("anomaly_score"),
                str(event["explanation"]),
                str(event["predicted_progression"]),
            ),
        )


def update_alert_status(alert_id, status):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "UPDATE alerts SET status = ? WHERE alert_id = ?",
            (status, alert_id),
        )


def get_alerts():
    with sqlite3.connect(DB_PATH) as conn:
        return pd.read_sql_query(
            "SELECT * FROM alerts ORDER BY timestamp DESC",
            conn,
        )


init_db()

if "session_id" not in st.session_state:
    st.session_state.session_id = uuid.uuid4().hex

if "events" not in st.session_state:
    st.session_state.events = deque(get_recent_events(), maxlen=300)

if "event_id" not in st.session_state:
    st.session_state.event_id = get_next_event_id()

st.title("🛡️ CloudSentinel — Live Prototype")
st.caption(
    "Streaming simulated cloud telemetry · Isolation Forest anomaly detection · "
    "heuristic explanations · no real cloud actions"
)

with st.sidebar:
    st.header("Stream controls")
    running = st.toggle("Run live stream", value=True)
    interval = st.slider("Seconds between events", 0.5, 3.0, 1.0, 0.5)
    max_display = st.slider("Events to display", 20, 200, 80, 10)
    window_size = st.selectbox(
        "Rolling monitoring window",
        [20, 50, 100, 200, 300],
        index=2,
        format_func=lambda value: f"Last {value} events",
    )

    if st.button("Clear telemetry history"):
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("DELETE FROM telemetry_events")
        st.session_state.events.clear()
        st.session_state.event_id = 1
        st.session_state.session_id = uuid.uuid4().hex
        st.rerun()

if running:
    event = generate_event(st.session_state.event_id)
    analyzed_event = analyze_event(event)

    save_telemetry_event(analyzed_event)
    st.session_state.events.append(analyzed_event)

    if analyzed_event["is_anomaly"]:
        save_alert(analyzed_event)

    st.session_state.event_id = get_next_event_id()

events = get_recent_events()
if events:
    st.session_state.events = deque(events, maxlen=300)

if not events:
    st.info("Turn on Run live stream to begin generating events.")
    st.stop()

df = pd.DataFrame(events)
df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
df = df.sort_values("event_id").tail(window_size).copy()
alerts = df[df["is_anomaly"]].sort_values("risk_score", ascending=False)

st.subheader("Time-series monitoring")
st.caption(
    f"Charts and rolling metrics use the latest {len(df)} retained events. "
    "Full stored telemetry remains in SQLite unless cleared."
)

metric_tabs = st.tabs(["CPU", "Memory", "Network", "API requests", "Failed logins"])

with metric_tabs[0]:
    fig = px.line(
        df, x="event_id", y="cpu_percent", color="service",
        title="CPU utilization over event sequence",
        markers=True,
    )
    anomaly_points = df[df["is_anomaly"]]
    if not anomaly_points.empty:
        fig.add_scatter(
            x=anomaly_points["event_id"],
            y=anomaly_points["cpu_percent"],
            mode="markers",
            name="Isolation Forest anomaly",
            marker={"symbol": "x", "size": 11},
        )
    st.plotly_chart(fig, use_container_width=True)

with metric_tabs[1]:
    fig = px.line(
        df, x="event_id", y="memory_percent", color="service",
        title="Memory utilization over event sequence",
        markers=True,
    )
    anomaly_points = df[df["is_anomaly"]]
    if not anomaly_points.empty:
        fig.add_scatter(
            x=anomaly_points["event_id"],
            y=anomaly_points["memory_percent"],
            mode="markers",
            name="Isolation Forest anomaly",
            marker={"symbol": "x", "size": 11},
        )
    st.plotly_chart(fig, use_container_width=True)

with metric_tabs[2]:
    fig = px.line(
        df, x="event_id", y="network_mb", color="service",
        title="Network traffic over event sequence",
        markers=True,
    )
    anomaly_points = df[df["is_anomaly"]]
    if not anomaly_points.empty:
        fig.add_scatter(
            x=anomaly_points["event_id"],
            y=anomaly_points["network_mb"],
            mode="markers",
            name="Isolation Forest anomaly",
            marker={"symbol": "x", "size": 11},
        )
    st.plotly_chart(fig, use_container_width=True)

with metric_tabs[3]:
    fig = px.line(
        df, x="event_id", y="api_requests", color="service",
        title="API requests over event sequence",
        markers=True,
    )
    anomaly_points = df[df["is_anomaly"]]
    if not anomaly_points.empty:
        fig.add_scatter(
            x=anomaly_points["event_id"],
            y=anomaly_points["api_requests"],
            mode="markers",
            name="Isolation Forest anomaly",
            marker={"symbol": "x", "size": 11},
        )
    st.plotly_chart(fig, use_container_width=True)

with metric_tabs[4]:
    fig = px.line(
        df, x="event_id", y="failed_logins", color="service",
        title="Failed login attempts over event sequence",
        markers=True,
    )
    anomaly_points = df[df["is_anomaly"]]
    if not anomaly_points.empty:
        fig.add_scatter(
            x=anomaly_points["event_id"],
            y=anomaly_points["failed_logins"],
            mode="markers",
            name="Isolation Forest anomaly",
            marker={"symbol": "x", "size": 11},
        )
    st.plotly_chart(fig, use_container_width=True)

st.subheader("Anomaly timeline")
timeline = df[df["is_anomaly"]].sort_values("event_id", ascending=False)
if timeline.empty:
    st.info("No anomalies were flagged in this monitoring window.")
else:
    timeline_columns = [
        column for column in [
            "timestamp", "event_id", "service", "source_ip",
            "risk_score", "anomaly_score", "explanation"
        ] if column in timeline.columns
    ]
    st.dataframe(
        timeline[timeline_columns],
        use_container_width=True,
        hide_index=True,
    )

st.subheader("Model evaluation — simulated data")

if "demo_label" in df.columns:
    actual = df["demo_label"] == "simulated_suspicious"
    predicted = df["is_anomaly"]

    true_positive = int((actual & predicted).sum())
    false_positive = int((~actual & predicted).sum())
    false_negative = int((actual & ~predicted).sum())
    true_negative = int((~actual & ~predicted).sum())

    precision = true_positive / max(true_positive + false_positive, 1)
    recall = true_positive / max(true_positive + false_negative, 1)
    f1 = 2 * precision * recall / max(precision + recall, 1e-9)
    false_positive_rate = false_positive / max(false_positive + true_negative, 1)

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Precision", f"{precision:.1%}")
    m2.metric("Recall", f"{recall:.1%}")
    m3.metric("F1-score", f"{f1:.1%}")
    m4.metric("False-positive rate", f"{false_positive_rate:.1%}")

    st.caption(
        "Metrics are calculated on the currently retained simulated event history. "
        "They are preliminary and do not represent real-world security performance."
    )

c1, c2, c3, c4 = st.columns(4)
c1.metric("Events retained", len(df))
c2.metric("Anomalies flagged", len(alerts))
c3.metric("High-risk events", int((alerts["risk_score"] >= 65).sum()))
c4.metric("Services seen", df["service"].nunique())

st.subheader("Network activity vs failed logins")
fig = px.scatter(
    df,
    x="network_mb",
    y="failed_logins",
    color="is_anomaly",
    hover_data=["service", "source_ip", "risk_score", "event_id"],
    title="Network activity and failed logins",
)
st.plotly_chart(fig, use_container_width=True)

st.subheader("Latest events")
columns = [
    "timestamp", "service", "source_ip", "risk_score", "is_anomaly",
    "cpu_percent", "network_mb", "api_requests", "failed_logins", "event_id"
]
available_columns = [column for column in columns if column in df.columns]

st.dataframe(
    df[available_columns].tail(max_display).sort_values("event_id", ascending=False),
    use_container_width=True,
    hide_index=True,
)

st.subheader("Alert Management")

alert_df = get_alerts()

if alert_df.empty:
    st.info("No alerts have been recorded yet. Keep the live stream running.")
else:
    total_alerts = len(alert_df)
    new_count = int((alert_df["status"] == "New").sum())
    acknowledged_count = int((alert_df["status"] == "Acknowledged").sum())
    resolved_count = int((alert_df["status"] == "Resolved").sum())

    a1, a2, a3, a4 = st.columns(4)
    a1.metric("Total alerts", total_alerts)
    a2.metric("New", new_count)
    a3.metric("Acknowledged", acknowledged_count)
    a4.metric("Resolved", resolved_count)

    search = st.text_input(
        "Search alerts",
        placeholder="Search service, source IP, or explanation",
    )

    status_filter = st.selectbox(
        "Status",
        ["All", "New", "Acknowledged", "Resolved"],
    )

    severity_filter = st.selectbox(
        "Minimum risk score",
        ["All", "Medium (40+)", "High (65+)", "Critical (85+)"],
    )

    filtered = alert_df.copy()

    if search.strip():
        query = search.strip().lower()
        searchable = (
            filtered["service"].fillna("").astype(str).str.lower().str.contains(query, regex=False)
            | filtered["source_ip"].fillna("").astype(str).str.lower().str.contains(query, regex=False)
            | filtered["explanation"].fillna("").astype(str).str.lower().str.contains(query, regex=False)
        )
        filtered = filtered[searchable]

    if status_filter != "All":
        filtered = filtered[filtered["status"] == status_filter]

    minimum_risk = {
        "All": 0,
        "Medium (40+)": 40,
        "High (65+)": 65,
        "Critical (85+)": 85,
    }[severity_filter]
    filtered = filtered[filtered["risk_score"] >= minimum_risk]

    st.caption(f"Showing {len(filtered)} of {total_alerts} recorded alerts")

    display_columns = [
        "timestamp", "event_id", "service", "source_ip", "risk_score", "status"
    ]
    st.dataframe(
        filtered[display_columns],
        use_container_width=True,
        hide_index=True,
    )

    if not filtered.empty:
        selected_alert_id = st.selectbox(
            "Select an alert to investigate",
            filtered["alert_id"].tolist(),
            format_func=lambda alert_id: (
                f"Event {int(filtered.loc[filtered['alert_id'] == alert_id, 'event_id'].iloc[0])} — "
                f"{filtered.loc[filtered['alert_id'] == alert_id, 'service'].iloc[0]} — "
                f"{filtered.loc[filtered['alert_id'] == alert_id, 'status'].iloc[0]}"
            ),
        )

        selected = alert_df[alert_df["alert_id"] == selected_alert_id].iloc[0]

        st.markdown("#### Alert details")
        st.write(f"**Service:** {selected['service']}")
        st.write(f"**Source IP:** {selected['source_ip']}")
        st.write(f"**Risk score:** {selected['risk_score']}/100")

        if pd.notna(selected["anomaly_score"]):
            st.write(
                f"**Isolation Forest anomaly score:** "
                f"{selected['anomaly_score']:.6f}"
            )

        st.write(f"**Status:** {selected['status']}")
        st.write(f"**Explanation:** {selected['explanation']}")
        st.write(f"**Progression hypothesis:** {selected['progression']}")

        b1, b2, b3 = st.columns(3)

        with b1:
            if st.button(
                "Acknowledge",
                disabled=selected["status"] == "Acknowledged",
                use_container_width=True,
            ):
                update_alert_status(selected_alert_id, "Acknowledged")
                st.rerun()

        with b2:
            if st.button(
                "Resolve",
                disabled=selected["status"] == "Resolved",
                use_container_width=True,
            ):
                update_alert_status(selected_alert_id, "Resolved")
                st.rerun()

        with b3:
            if st.button(
                "Reopen",
                disabled=selected["status"] == "New",
                use_container_width=True,
            ):
                update_alert_status(selected_alert_id, "New")
                st.rerun()

        st.warning(
            "Simulation only: no IPs are blocked and no cloud resources are modified."
        )

st.caption(
    "Demo note: telemetry and attack patterns are synthetic. Isolation Forest provides "
    "anomaly scores; explanations and progression hypotheses use transparent heuristics. "
    "Results are not validated on real cloud attacks."
)

if running:
    time.sleep(interval)
    st.rerun()
