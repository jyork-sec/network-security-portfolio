# Network Security Portfolio

A structured collection of my hands-on network security labs, packet analysis write-ups, Linux hardening exercises, and small networking scripts.

## Scope & Responsible Practice
All labs, packet captures, and tests documented in this repository are performed exclusively in **private, isolated home lab environments** or authorized learning platforms. Any sensitive identifiers (public IPs, personal hostnames, credentials, keys, or private traffic) are sanitized before publishing.

## Repository Structure

| Directory | Purpose |
| :--- | :--- |
| [`labs/`](labs/) | Hands-on lab write-ups with topology diagrams, steps, findings, and defensive takeaways |
| [`tools-and-scripts/`](tools-and-scripts/) | Small Python and Bash scripts for network diagnostics, log parsing, and automation |
| [`notes/`](notes/) | Concise study notes and command cheat sheets (TCP/IP, Wireshark filters, Linux networking) |
| [`templates/`](templates/) | Reusable documentation template to keep every project write-up consistent |

## Project Index

| # | Project | Focus Area | Status |
| :-: | :--- | :--- | :--- |
| 01 | *Packet Capture & Protocol Analysis* | Wireshark, `tcpdump`, TCP/DNS/HTTP | Planned |
| 02 | *Linux Host Firewall & SSH Hardening* | `ufw`/`nftables`, SSH key auth, logging | Planned |
| 03 | *Isolated Home Lab Network & Segmentation* | Virtual networking, subnets, firewall rules | Planned |
| 04 | *Port Scanning Detection & Defense* | `nmap` mechanics, firewall logging, IDS basics | Planned |

*(Each completed project will link directly to its write-up in [`labs/`](labs/).)*

## How I Document Projects
Every lab follows the structure in [`templates/project-writeup-template.md`](templates/project-writeup-template.md):
1. **Objective** — What network security concept or threat is being studied
2. **Environment & Topology** — Isolated lab layout and addressing (RFC 1918 private ranges)
3. **Walkthrough** — Reproducible commands, filters, and configuration snippets
4. **Findings & Defensive Takeaways** — What the traffic/logs show and how to harden against real-world risk
