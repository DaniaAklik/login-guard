from detector import detect


def failed(time, user="root"):
    return f"2026-12-25T{time}+02:00 webserver sshd[1]: Failed password for {user} from 203.0.113.50 port 41000 ssh2"


def accepted(time, user="root"):
    return f"2026-12-25T{time}+02:00 webserver sshd[1]: Accepted password for {user} from 203.0.113.50 port 41000 ssh2"


FAST_ATTACK = [failed("10:00:00"), failed("10:00:05"), failed("10:00:10"), failed("10:00:15"), failed("10:00:20")]


def test_fast_attack_gives_one_alert():
    assert len(detect(FAST_ATTACK)) == 1


def test_four_failures_is_not_an_attack():
    assert len(detect(FAST_ATTACK[:4])) == 0


def test_many_usernames():
    lines = [failed("10:00:00", "admin"), failed("10:00:05", "test"), failed("10:00:10", "oracle"), failed("10:00:15", "maria")]
    assert "4 different usernames" in detect(lines)[0]


def test_break_in_is_critical():
    alerts = detect(FAST_ATTACK + [accepted("10:00:25")])
    assert "CRITICAL" in alerts[-1]


def test_slow_user_is_not_an_attack():
    lines = [failed("13:00:00"), failed("14:00:00"), failed("15:00:00"), failed("16:00:00"), failed("17:00:00")]
    assert len(detect(lines)) == 0

def test_repeated_message_is_counted():
    first = failed("10:00:00")
    repeated = "2026-12-25T10:00:10+02:00 webserver sshd[1]: message repeated 4 times: [ Failed password for root from 203.0.113.50 port 41000 ssh2]"
    assert len(detect([first, repeated])) == 1