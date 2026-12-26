# login-guard
![Tests](https://github.com/DaniaAklik/login-guard/actions/workflows/tests.yml/badge.svg)

A Python tool that reads SSH login logs and warns you about attacks.

## Why I built it

I'm a computer science and engineering student, and I want to specialize in cybersecurity.
I wanted to understand how security tools find attackers. So I built a simple
version myself, starting from raw login logs and turning them into clear alerts.

## What it detects

| Alert | Rule |
|---|---|
| Brute force | 5 failed logins from one IP within 10 minutes |
| Many usernames | One IP fails with 4 or more different usernames |
| Possible break-in | A successful login from an IP that already triggered the brute-force alert |

## How to run it

You need Python 3.10 or newer.

```
git clone https://github.com/DaniaAklik/login-guard
cd login-guard
python detector.py sample_auth.log
```

## Example output

```
ALERT: 203.0.113.50 failed 5 times within 0:10:00
ALERT: 198.51.100.23 tried 4 different usernames
ALERT: 198.51.100.23 failed 5 times within 0:10:00
ALERT: 203.0.113.77 failed 5 times within 0:10:00
CRITICAL: [2026-12-25 12:20:36+02:00] 203.0.113.77 logged in as backup after an attack!
```

The sample log is made up. It contains no real IPs or users.

## Tested on a real server

I attacked my own Ubuntu 24.04 server with wrong passwords and ran login-guard on its log.
At first it missed the attack, because Linux shortens identical lines to
"message repeated 2 times". I fixed that and added a test for it.

## Limits

- A patient attacker who waits a few minutes between attempts can avoid the 10-minute rule.
- An attacker who uses many different IPs can avoid the rules.
- It only warns you. It does not block anyone.
- It only reads SSH logs with timestamps like `2026-12-25T10:30:00+02:00`.

## Run the tests

```
python -m pip install pytest
python -m pytest
```
