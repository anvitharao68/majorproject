
def analyze_rule_event(event):
    failed_logins = event["failed_logins"]
    api_requests = event["api_requests"]
    network_mb = event["network_mb"]
    cpu = event["cpu_percent"]
    memory = event["memory_percent"]

    strong_signal = failed_logins >= 10 or api_requests >= 350
    combined_signal = network_mb >= 55 and (
        cpu >= 80 or memory >= 80
    )

    return {
        "is_anomaly": bool(strong_signal or combined_signal)
    }
