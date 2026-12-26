import sys
from collections import defaultdict
from datetime import timedelta

from parser import expand, parse_line

MAX_failures = 5
WINDOW = timedelta(minutes=10)
MAX_users = 4


def detect(lines):
    """Check log lines and return a list of alerts."""
    alerts = []
    recent = defaultdict(list)
    alerted = set()
    users = defaultdict(set)
    user_alerted = set()

    for line in expand(lines):
        event = parse_line(line)
        if event and not event.success:
            times = recent[event.ip]
            times.append(event.time)

            while event.time - times[0] > WINDOW:
                times.pop(0)

            if len(times) >= MAX_failures and event.ip not in alerted:
                alerts.append(f"ALERT: {event.ip} failed {len(times)} times within {WINDOW}")
                alerted.add(event.ip)
            
            users[event.ip].add(event.user)

            if len(users[event.ip]) >= MAX_users and event.ip not in user_alerted:
                alerts.append(f"ALERT: {event.ip} tried {len(users[event.ip])} different usernames")
                user_alerted.add(event.ip)

        if event and event.success and event.ip in alerted:
            alerts.append(f"CRITICAL: [{event.time}] {event.ip} logged in as {event.user} after an attack!")
    return alerts

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python detector.py <log file>")
        sys.exit(1)

    with open(sys.argv[1], encoding="utf-8") as log:
        for alert in detect(log):
            print(alert)