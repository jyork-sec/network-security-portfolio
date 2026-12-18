# Lab 01: Packet Capture & Protocol Analysis (DNS, TCP, and TLS 1.3)

**Date:** 2026-12-18  
**Category:** Packet Analysis & Network Fundamentals  
**Tools:** `tcpdump`, `dig`, `curl`, Ubuntu Linux

---

## 1. Objective
Capture and dissect a complete end-to-end web request (`https://example.com`) on Ubuntu Linux using `tcpdump`, `dig`, and `curl`. The goal is to observe how Layer 3–7 protocols interact on the wire — from **UDP/53 DNS resolution** to the **TCP 3-way handshake**, **TLS 1.3 encryption handshake**, **HTTP/2 exchange**, and **TCP connection teardown** — and connect those observations to practical network defense.

---

## 2. Lab Environment & Protocol Flow
- **Host OS:** Ubuntu Linux
- **Target:** `example.com` (IANA documentation domain, IPv4 over HTTPS/443)
- **Capture Filter (BPF):** Scoped strictly to UDP/TCP port 53 and the resolved IPv4 addresses for `example.com` to avoid capturing unrelated host traffic.
- **Sanitization:** Local LAN IP (`192.168.56.10`), wireless interface name (`<WLAN_IFACE>`), and upstream ISP DNS resolver (`<ISP_DNS_RESOLVER>`) were redacted prior to publishing.

```mermaid
sequenceDiagram
  participant Client as Ubuntu Client (192.168.56.10)
  participant DNS as DNS Resolver (1.1.1.1:53)
  participant Server as example.com (104.20.23.154:443)

  Client->>DNS: UDP/53 A? example.com (EDNS0)
  DNS-->>Client: A 104.20.23.154, 172.66.147.243 (DNSSEC AD)

  Client->>Server: TCP [S] SYN (seq=3531245092, mss=1460)
  Server-->>Client: TCP [S.] SYN-ACK (seq=4071012382, ack=3531245093)
  Client->>Server: TCP [.] ACK

  Client->>Server: TLS 1.3 Client Hello (517 B)
  Server-->>Client: TLS 1.3 Server Hello + Cert + Finished (3993 B)
  Client->>Server: TLS Finished + Encrypted HTTP/2 HEAD /
  Server-->>Client: Encrypted HTTP/2 200 OK + NewSessionTicket

  Client->>Server: TCP [F.] FIN-ACK
  Server-->>Client: TCP [F.] FIN-ACK
  Client->>Server: TCP [.] ACK
```

---

## 3. Capture Methodology & Commands

### Packet Capture (`tcpdump`)
```bash
sudo -v
sudo timeout -s INT 6 tcpdump -i <WLAN_IFACE> -n -c 40 \
  'port 53 or host 172.66.147.243 or host 104.20.23.154' > /tmp/lab01_tcpdump.txt 2>&1 &
sleep 1
dig @1.1.1.1 +short example.com
curl -4 -sI https://example.com
wait
```

| Flag / Filter | Purpose |
| :--- | :--- |
| `-i <WLAN_IFACE>` | Captures traffic on the active network interface |
| `-n` | Displays numeric IP addresses and ports without triggering reverse DNS lookups |
| `-c 40` | Stops capture automatically after 40 packets |
| `'port 53 or host ...'` | Berkeley Packet Filter (BPF) restricting capture strictly to test traffic |

### Application-Layer TLS & DNS Verification
```bash
dig example.com A +noall +answer +stats
curl -4 -svo /dev/null https://example.com
```

---

## 4. Sanitized Packet Capture & Analysis

24 packets were captured across ~125 ms (`09:30:47.393` – `09:30:47.518`) with `0 packets dropped by kernel`:

```text
listening on <WLAN_IFACE>, link-type EN10MB (Ethernet), snapshot length 262144 bytes
09:30:47.393555 IP 192.168.56.10.58258 > 1.1.1.1.53: 23255+ [1au] A? example.com. (52)
09:30:47.401696 IP 1.1.1.1.53 > 192.168.56.10.58258: 23255$ 2/0/1 A 104.20.23.154, A 172.66.147.243 (72)
09:30:47.427822 IP 192.168.56.10.40859 > <ISP_DNS_RESOLVER>.53: 42999+ [1au] A? example.com. (40)
09:30:47.436735 IP <ISP_DNS_RESOLVER>.53 > 192.168.56.10.40859: 42999 2/0/1 A 104.20.23.154, A 172.66.147.243 (72)
09:30:47.437553 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [S], seq 3531245092, win 64240, options [mss 1460,sackOK,TS val 3071330665 ecr 0,nop,wscale 10], length 0
09:30:47.446150 IP 104.20.23.154.443 > 192.168.56.10.53104: Flags [S.], seq 4071012382, ack 3531245093, win 65535, options [mss 1400,sackOK,TS val 1571633344 ecr 3071330665,nop,wscale 13], length 0
09:30:47.446180 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [.], ack 1, win 63, options [nop,nop,TS val 3071330674 ecr 1571633344], length 0
09:30:47.450082 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [P.], seq 1:518, ack 1, win 63, options [nop,nop,TS val 3071330678 ecr 1571633344], length 517
09:30:47.458684 IP 104.20.23.154.443 > 192.168.56.10.53104: Flags [.], ack 518, win 16, options [nop,nop,TS val 1571633358 ecr 3071330678], length 0
09:30:47.461868 IP 104.20.23.154.443 > 192.168.56.10.53104: Flags [P.], seq 1:3994, ack 518, win 16, options [nop,nop,TS val 1571633361 ecr 3071330678], length 3993
09:30:47.461889 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [.], ack 3994, win 60, options [nop,nop,TS val 3071330690 ecr 1571633361], length 0
09:30:47.496805 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [P.], seq 518:598, ack 3994, win 60, options [nop,nop,TS val 3071330725 ecr 1571633361], length 80
09:30:47.496988 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [P.], seq 598:684, ack 3994, win 60, options [nop,nop,TS val 3071330725 ecr 1571633361], length 86
09:30:47.497303 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [P.], seq 684:748, ack 3994, win 60, options [nop,nop,TS val 3071330725 ecr 1571633361], length 64
09:30:47.503700 IP 104.20.23.154.443 > 192.168.56.10.53104: Flags [.], ack 748, win 16, options [nop,nop,TS val 1571633403 ecr 3071330725], length 0
09:30:47.503703 IP 104.20.23.154.443 > 192.168.56.10.53104: Flags [P.], seq 3994:4547, ack 748, win 16, options [nop,nop,TS val 1571633403 ecr 3071330725], length 553
09:30:47.504296 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [P.], seq 748:779, ack 4547, win 60, options [nop,nop,TS val 3071330732 ecr 1571633403], length 31
09:30:47.510108 IP 104.20.23.154.443 > 192.168.56.10.53104: Flags [P.], seq 4547:4741, ack 748, win 16, options [nop,nop,TS val 1571633410 ecr 3071330725], length 194
09:30:47.510530 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [P.], seq 779:803, ack 4741, win 60, options [nop,nop,TS val 3071330738 ecr 1571633410], length 24
09:30:47.511476 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [F.], seq 803, ack 4741, win 60, options [nop,nop,TS val 3071330739 ecr 1571633410], length 0
09:30:47.517179 IP 104.20.23.154.443 > 192.168.56.10.53104: Flags [.], ack 803, win 16, options [nop,nop,TS val 1571633416 ecr 3071330732], length 0
09:30:47.518642 IP 104.20.23.154.443 > 192.168.56.10.53104: Flags [F.], seq 4741, ack 803, win 16, options [nop,nop,TS val 1571633417 ecr 3071330732], length 0
09:30:47.518678 IP 192.168.56.10.53104 > 104.20.23.154.443: Flags [.], ack 4742, win 60, options [nop,nop,TS val 3071330746 ecr 1571633417], length 0
09:30:47.518948 IP 104.20.23.154.443 > 192.168.56.10.53104: Flags [.], ack 804, win 16, options [nop,nop,TS val 1571633418 ecr 3071330739], length 0
```

### Stage-by-Stage Breakdown

#### Stage 1 — DNS Resolution (Packets 1–4)
- **Explicit query (`dig @1.1.1.1`):** Client sent an `A?` record query from ephemeral UDP port `58258` to `1.1.1.1:53` with `+` (Recursion Desired) and `[1au]` (EDNS0 OPT record).
- **DNSSEC validation difference:** Cloudflare (`1.1.1.1`) responded in **8.1 ms** with `23255$` — the `$` indicates the **Authenticated Data (`AD`)** bit is set, confirming DNSSEC validation. When `curl` subsequently resolved `example.com` through the OS stub resolver (`systemd-resolved`) forwarding to `<ISP_DNS_RESOLVER>`, the ISP resolver returned the same two IPv4 `A` records (`104.20.23.154`, `172.66.147.243`) **without** the `AD` bit.

#### Stage 2 — TCP 3-Way Handshake (Packets 5–7)
- **SYN (`[S]`):** Client opened ephemeral TCP port `53104` → `104.20.23.154:443` with Initial Sequence Number (ISN) `3531245092`, advertising `mss 1460`, SACK support, timestamps, and window scaling (`wscale 10`).
- **SYN-ACK (`[S.]`):** Server replied **8.6 ms** later with its own ISN `4071012382`, `ack 3531245093` (Client ISN + 1), and `mss 1400`.
- **ACK (`[.]`):** Client acknowledged the server's SYN (`ack 1` relative), completing the handshake and transitioning the socket to `ESTABLISHED`.

#### Stage 3 — TLS 1.3 & Encrypted HTTP/2 Exchange (Packets 8–19)
- **Client Hello (`517 B`, Packet 8)** and **Server Hello + Encrypted Extensions + Certificate Chain + Finished (`3993 B`, Packet 10)** established a **TLS 1.3** session in a single round-trip:
  - **Cipher Suite:** `TLS_AES_256_GCM_SHA384`
  - **Key Exchange:** `X25519` (ephemeral Elliptic Curve Diffie-Hellman — provides forward secrecy)
  - **Certificate:** Leaf cert `CN=example.com` (`EC/prime256v1`, signed with `ecdsa-with-SHA256`), validated against `/etc/ssl/certs/ca-certificates.crt`
  - **ALPN:** Negotiated `h2` (HTTP/2)
- **Encrypted Application Data (Packets 12–19):** Client sent `HEAD / HTTP/2` and received `HTTP/2 200` + TLS 1.3 `NewSessionTicket` frames. Because payloads are encrypted inside TLS 1.3, `tcpdump` sees only packet lengths, sequence/ack progression, and timing — not HTTP headers or body content.

#### Stage 4 — Graceful TCP Teardown (Packets 20–24)
- Client initiated closure with `Flags [F.]` (`FIN-ACK`, `seq 803`), the server responded with its own `Flags [F.]` (`seq 4741`), and both endpoints exchanged final `ACK`s (`ack 4742`, `ack 804`) cleanly releasing the connection.

### Equivalent Wireshark Display Filters
When inspecting the same traffic in Wireshark/tshark:

| Analysis Goal | Wireshark Display Filter |
| :--- | :--- |
| Isolate DNS queries & responses | `dns` |
| Inspect only TCP SYN / SYN-ACK packets | `tcp.flags.syn == 1` |
| Follow a single TCP conversation | `tcp.stream eq 0` |
| View TLS 1.3 handshake messages | `tls.handshake` |
| Spot TCP resets or abrupt disconnects | `tcp.flags.reset == 1` |

---

## 5. Defensive Takeaways & Security Relevance
1. **Plaintext DNS leaks metadata:** Standard UDP/53 DNS queries (`A? example.com.`) are completely visible to any observer on the local network or ISP path. Enabling **DNS over HTTPS (DoH)** or **DNS over TLS (DoT)** protects query confidentiality, while **DNSSEC** helps protect against forged responses.
2. **Baseline TCP state helps detect attacks:** Recognizing normal `SYN → SYN-ACK → ACK → PSH-ACK → FIN-ACK` flows makes anomalies stand out immediately during triage — such as high-volume `SYN` packets without completing `ACK`s (**SYN flood** or **half-open `nmap -sS` port scans**) or repeated `RST` responses indicating probes against closed ports.
3. **Encryption vs. Network Visibility:** TLS 1.3 hides HTTP URLs and payloads from passive sniffers, which is essential for confidentiality — yet defenders can still detect suspicious C2 or exfiltration using **network metadata** (destination IPs, DNS logs, TLS SNI/JA3/JA4 fingerprints, byte counts, and beaconing intervals).
4. **OPSEC when publishing captures:** Even a 6-second filtered capture exposed both the local host IP and the ISP's upstream DNS resolver IP. Always sanitize raw captures and never commit `.pcap`/`.pcapng` files from personal networks to public repositories.

---

## 6. Pre-Publish Sanitization Checklist
- [x] Replaced local LAN IP with documentation/lab IP (`192.168.56.10`)
- [x] Redacted upstream ISP DNS resolver IP (`<ISP_DNS_RESOLVER>`) and hardware interface name (`<WLAN_IFACE>`)
- [x] Verified no credentials, session tokens, private keys, or unrelated host traffic were present
- [x] Removed temporary raw capture file (`/tmp/lab01_tcpdump.txt`) after analysis
