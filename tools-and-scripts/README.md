# Tools & Scripts

Small, well-documented Python and Bash utilities built while learning network security and Linux administration. Each tool uses safe lab defaults, clear CLI usage, and automated unit tests where applicable.

## Available Tools
- [**SSH Auth Log Analyzer (`auth-log-analyzer/`)**](auth-log-analyzer/README.md) — Standard-library Python 3 CLI that parses Linux OpenSSH logs (`auth.log`) to detect brute-force attempts, multi-user password spraying, and high-priority post-failure successful logins (with `--json` output and `unittest` coverage).
