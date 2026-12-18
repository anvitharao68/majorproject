import time
import random
from datetime import datetime, timezone

SERVICES = ["web-api", "auth-service", "database", "worker"]

def generate_event(event_id: int) -> dict:
    suspicious = random.random() < 0.12
    service = random.choice(SERVICES)
    source_ip = f"10.0.{random.randint(1, 8)}.{random.randint(2, 250)}"

    cpu = max(1, min(99, random.gauss(38, 16)))
    memory = max(5, min(98, random.gauss(52, 13)))
    network_mb = random.lognormvariate(2.1, 0.65)
    api_requests = max(1, int(random.gauss(120, 55)))
    failed_logins = random.choices(
        [random.randint(0, 3), random.randint(4, 12)],
        weights=[0.88, 0.12]
    )[0]

    if suspicious:
        attack_type = random.choice([
            "credential_attack",
            "api_abuse",
            "data_exfiltration",
            "resource_abuse"
        ])

        source_ip = "203.0.113.77"

        if attack_type == "credential_attack":
            service = "auth-service"
            failed_logins = random.randint(5, 18)
            api_requests = random.randint(100, 450)
            cpu = random.uniform(25, 85)

        elif attack_type == "api_abuse":
            service = "web-api"
            api_requests = random.randint(220, 650)
            failed_logins = random.randint(0, 8)
            network_mb = random.uniform(10, 75)

        elif attack_type == "data_exfiltration":
            service = "database"
            network_mb = random.uniform(30, 110)
            api_requests = random.randint(60, 280)
            failed_logins = random.randint(0, 5)

        else:
            service = random.choice(["worker", "database"])
            cpu = random.uniform(65, 98)
            memory = random.uniform(65, 96)
            network_mb = random.uniform(10, 75)

        event_type = "simulated_suspicious"
    else:
        event_type = "normal"

    return {
        "event_id": event_id,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "service": service,
        "source_ip": source_ip,
        "cpu_percent": round(cpu, 2),
        "memory_percent": round(memory, 2),
        "network_mb": round(network_mb, 2),
        "api_requests": api_requests,
        "failed_logins": failed_logins,
        "demo_label": event_type,
    }

def event_stream(interval_seconds=1.0):
    event_id = 1
    while True:
        yield generate_event(event_id)
        event_id += 1
        time.sleep(interval_seconds)