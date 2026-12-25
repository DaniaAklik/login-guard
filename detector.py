from collections import defaultdict
from datetime import timedelta

from parser import parse_line

MAX_failures = 5
WINDOW = timedelta(minutes=10)

recent = defaultdict(list)
alerted = set()

with open("sample_auth.log", encoding="utf-8") as log:
    for line in log:
        event = parse_line(line)
        if event and not event.success:
            times = recent[event.ip]
            times.append(event.time)

            while event.time - times[0] > WINDOW:
                times.pop(0)

            if len(times) >= MAX_failures and event.ip not in alerted:
                print(f"ALERT: {event.ip} failed {len(times)} times within {WINDOW}")
                alerted.add(event.ip)
