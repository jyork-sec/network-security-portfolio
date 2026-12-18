# Project Title

**Date:** YYYY-MM-DD  
**Category:** Packet Analysis / Firewalling / Linux Hardening / Monitoring  
**Tools:** Wireshark, `tcpdump`, `ufw`, etc.

---

## 1. Objective
Briefly explain what you set out to build, test, or investigate, and why it matters in network security.

## 2. Lab Environment & Topology
Describe the isolated VMs, containers, or network interfaces used (use private RFC 1918 addresses like `10.0.0.0/24` or `192.168.56.0/24`).

```mermaid
flowchart LR
  Client["Client VM (192.168.56.10)"] --> FW["Firewall / Router (192.168.56.1)"]
  FW --> Server["Target Service VM (192.168.56.20)"]
```

## 3. Walkthrough
Document the exact commands, configuration changes, or capture filters used.

```bash
# Example command
tcpdump -i eth0 -n port 53
```

## 4. Findings & Analysis
Explain what you observed in the packets, logs, or system behavior. Include redacted screenshots or trimmed log excerpts if helpful.

## 5. Defensive Takeaways & Hardening
Summarize how a defender detects, mitigates, or prevents the issue observed in this lab.

## 6. Pre-Publish Sanitization Checklist
- [ ] No real public IP addresses, personal MAC addresses, or real domain names
- [ ] No passwords, API keys, private SSH keys, or session tokens
- [ ] No raw `.pcap`/`.pcapng` files containing personal network traffic
- [ ] Commands and screenshots reviewed for sensitive hostnames or usernames
