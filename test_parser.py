from parser import parse_line

PREFIX = "2026-12-25T10:30:00+02:00 webserver sshd[4104]: "


def test_failed_login():
    event = parse_line(PREFIX + "Failed password for root from 203.0.113.50 port 41000 ssh2")
    assert (event.user, event.ip, event.success) == ("root", "203.0.113.50", False)


def test_failed_login_unknown_user():
    event = parse_line(PREFIX + "Failed password for invalid user admin from 198.51.100.23 port 52000 ssh2")
    assert event.user == "admin"


def test_unrelated_line_is_ignored():
    assert parse_line(PREFIX + "Connection closed by 203.0.113.77 port 33005") is None


# These two fail until you finish the TODOs in parser.py
def test_accepted_password():
    event = parse_line(PREFIX + "Accepted password for backup from 203.0.113.77 port 33005 ssh2")
    assert (event.user, event.ip, event.success) == ("backup", "203.0.113.77", True)


def test_accepted_publickey():
    event = parse_line(PREFIX + "Accepted publickey for taher from 192.0.2.10 port 50122 ssh2: ED25519 SHA256:abc")
    assert (event.user, event.ip, event.success) == ("taher", "192.0.2.10", True)
