# Network Security & Cybersecurity Home Lab Portfolio

**Maintained by Jacob York (`jyork-sec`)**

A structured portfolio documenting my hands-on **Cybersecurity Home Lab** — covering Linux/Ubuntu administration, TCP/IP packet analysis, authentication and access control, system hardening, security monitoring/log analysis, and Python scripting.

## Scope & Responsible Practice
All labs, configurations, and tests in this repository are conducted exclusively in **private, isolated virtualized home lab environments** or authorized learning platforms. Sensitive identifiers (public IPs, personal hostnames, credentials, keys, and raw private traffic) are sanitized before publishing.

## Repository Structure

| Directory | Purpose |
| :--- | :--- |
| [`labs/`](labs/) | Step-by-step home lab write-ups with topology diagrams, investigation logs, findings, and remediation steps |
| [`tools-and-scripts/`](tools-and-scripts/) | Small Python and Bash scripts for log parsing, network diagnostics, and lab automation |
| [`notes/`](notes/) | Reference notes covering TCP/IP, Wireshark/`tcpdump` filters, Linux administration, IAM, and NIST concepts |
| [`templates/`](templates/) | Reusable documentation template to keep every investigation and lab write-up clear and consistent |

## Lab & Project Roadmap

| # | Project | Focus Areas | Status |
| :-: | :--- | :--- | :--- |
| 01 | [Packet Capture & Protocol Analysis](labs/01-packet-capture-protocol-analysis/README.md) | TCP/IP, `tcpdump`, DNS/TCP/TLS 1.3, Wireshark filters | Complete |
| 02 | *Ubuntu Linux Hardening & Host Firewall* | Linux/Ubuntu, `ufw`/`nftables`, SSH key auth, least privilege | Planned |
| 03 | *Isolated Virtual Lab & Network Segmentation* | Virtualized networking, subnets, routing, firewall rules | Planned |
| 04 | *Authentication, IAM & Log Investigation* | Access controls, `auth.log` triage, incident documentation | Planned |
| 05 | *Security Monitoring & SIEM Basics* | Log ingestion, detection rules, alert triage & remediation | Planned |
| 06 | [Python SSH Auth Log Analyzer](tools-and-scripts/auth-log-analyzer/README.md) | Python 3 stdlib, regex log parsing, brute-force & spray triage, unit tests | Complete |

*(Completed projects will link directly to their write-ups in [`labs/`](labs/).)*

## Documentation Standard
Every lab follows [`templates/project-writeup-template.md`](templates/project-writeup-template.md):
1. **Objective** — Security concept, threat, or operational skill being practiced
2. **Environment & Topology** — Isolated virtualized lab layout (RFC 1918 private addressing)
3. **Walkthrough** — Reproducible commands, filters, and configuration baselines
4. **Findings & Analysis** — Evidence from packet captures, system logs, or test outputs
5. **Remediation & Defensive Takeaways** — Practical hardening and monitoring recommendations
