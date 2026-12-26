"""Turn raw SSH log lines into structured login events."""
import re
import sys
from dataclasses import dataclass
from datetime import datetime

# store the information extracted from each login attempt as an object
@dataclass
class LoginEvent:
    time: datetime
    user: str
    ip: str
    success: bool

# match the failed SSH login attempt 
FAILED = re.compile(
    r"^(?P<time>\S+) \S+ sshd(?:-session)?\[\d+\]: "
    r"Failed password for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+ ssh2$"
)
# match successful password and public-key login
ACCEPTED = re.compile(
    r"^(?P<time>\S+) \S+ sshd(?:-session)?\[\d+\]: "
    r"Accepted (?:password|publickey) for (?P<user>.*) "
    r"from (?P<ip>\S+) port \d+ ssh2"
)


def parse_line(line: str) -> LoginEvent | None:
    """Return a LoginEvent, or None if the line isn't a login attempt."""
    line = line.strip()

    match = FAILED.match(line)
    if match:
        return LoginEvent(
            time=datetime.fromisoformat(match["time"]),
            user=match["user"],
            ip=match["ip"],
            success=False,
        )

    # checks for successful login attempts
    match = ACCEPTED.match(line)
    if match:
        return LoginEvent(
            time=datetime.fromisoformat(match["time"]),
            user=match["user"],
            ip=match["ip"],
            success= True,
        )

    return None

REPEATED = re.compile(
    r"^(?P<start>.*?: )message repeated (?P<count>\d+) times: \[ (?P<message>.*)\]$"
)


def expand(lines):
    """Turn 'message repeated 2 times' back into 2 normal lines."""
    result = []
    for line in lines:
        match = REPEATED.match(line.strip())
        if match:
            for _ in range(int(match["count"])):
                result.append(match["start"] + match["message"])
        else:
            result.append(line)
    return result

if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8", errors="replace") as log:
        for line in log:
            event = parse_line(line)
            if event:
                print(event)
