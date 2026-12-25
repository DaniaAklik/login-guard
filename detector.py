from collections import Counter

from parser import parse_line

MAX_failures = 5
failures = Counter()

with open("sample_auth.log", encoding="utf-8") as log:
    for line in log:
        event = parse_line(line)
        if event and not event.success:
            failures[event.ip] +=1

for ip, count in failures.items():
    if count >= MAX_failures:
        print(f"ALERT: {ip} failed {count} times")
