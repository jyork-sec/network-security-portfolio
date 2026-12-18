# SSH Auth Log Analyzer (`auth_log_analyzer.py`)

A lightweight, standard-library-only Python 3 CLI tool for triaging Linux OpenSSH logs (`/var/log/auth.log`). It summarizes authentication activity, flags potential **brute-force** and **password-spraying / account-enumeration** sources, and elevates severity to **`HIGH`** whenever a flagged IP also logs a successful authentication.

## Features
- **Zero external dependencies** — runs with Python 3 standard library only (`argparse`, `ipaddress`, `json`, `re`, `collections`)
- **Brute-force detection** — flags source IPs exceeding a configurable failure volume (`--threshold`, default `5`)
- **Multi-user spray detection** — flags source IPs targeting multiple distinct usernames (`--spray-users`, default `3`)
- **Compromise triage escalation** — automatically prioritizes IPs (`HIGH` severity) that show both alert-level failures and an `Accepted` login
- **IPv4 & IPv6 validation** via `ipaddress`
- **Human-readable & JSON output** (`--json`) for terminal triage or downstream scripting

## Quick Start

Run against the included synthetic sample log (uses RFC 5737 documentation IPs):

```bash
python3 auth_log_analyzer.py sample_auth.log
```

### Example Output
```text
=== SSH Auth Log Triage Report (sample_auth.log) ===
Lines scanned:        19
Failed auth events:   16 (across 4 IP(s))
Accepted logins:      3
Thresholds:           >= 5 failures OR >= 3 distinct users
Flagged source IPs:   3

SEVERITY  SOURCE IP          FAILS  USERS  DETAILS
------------------------------------------------------------------------------
HIGH      192.0.2.88             5      1  brute-force volume (5 >= 5); successful login observed (1 event(s))
                                    Targeted accounts: svc_net
                                    INVESTIGATE - Accepted login(s): svc_net (password)
MEDIUM    198.51.100.23          6      1  brute-force volume (6 >= 5)
                                    Targeted accounts: root
MEDIUM    203.0.113.45           4      4  multi-user targeting (4 distinct users)
                                    Targeted accounts: admin, backup, deploy, postgres
```

### Custom Thresholds & JSON Mode
```bash
# Stricter threshold (3 failures) and JSON output
python3 auth_log_analyzer.py sample_auth.log --threshold 3 --json

# Run against a real Ubuntu host log (requires read access to /var/log/auth.log)
sudo python3 auth_log_analyzer.py /var/log/auth.log
```

## Running Unit Tests
```bash
python3 -m unittest -v test_auth_log_analyzer.py
```

## Defensive Remediation Notes
When triage flags suspicious SSH authentication activity on a real Linux host:
1. **Investigate `HIGH` alerts immediately** — verify whether the accepted login was authorized; if not, revoke credentials/keys and isolate the host.
2. **Enforce SSH key-only authentication** (`PasswordAuthentication no`, `PermitRootLogin no`) in `/etc/ssh/sshd_config`.
3. **Rate-limit or restrict SSH exposure** with `ufw limit 22/tcp`, IP allowlisting, or Fail2ban.
