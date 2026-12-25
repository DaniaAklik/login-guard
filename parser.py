"""Turn raw SSH log lines into structured login events."""
import re
import sys
from dataclasses import dataclass
from datetime import datetime


@dataclass
class LoginEvent:
    time: datetime
    user: str
    ip: str
    success: bool


FAILED = re.compile(
    r"^(?P<time>\S+) \S+ sshd(?:-session)?\[\d+\]: "
    r"Failed password for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+ ssh2$"
)

# It must match both "Accepted password for ..." and "Accepted publickey for ..."
# Publickey lines have extra text after "ssh2", so they can't end in ssh2$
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

    # TODO (you): do the same for ACCEPTED, with success=True
    match = ACCEPTED.match(line)
    if match:
        return LoginEvent(
            time=datetime.fromisoformat(match["time"]),
            user=match["user"],
            ip=match["ip"],
            success= True,
        )

    return None


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8", errors="replace") as log:
        for line in log:
            event = parse_line(line)
            if event:
                print(event)
