# Network Security Command Reference (Ubuntu Linux)

A practical quick-reference guide for networking fundamentals, packet capture, DNS/TLS inspection, Linux hardening, log triage, and Git portfolio workflows.

---

## 1. Network Interfaces & Routing

| Command | Purpose |
| :--- | :--- |
| `ip -brief addr show` | List interfaces, link states, and assigned IPv4/IPv6 addresses |
| `ip route show` | Display the kernel IP routing table and default gateway |
| `ip route get 1.1.1.1` | Show which interface and gateway will be used to reach a destination |
| `ip neigh show` | Inspect the ARP / neighbor cache (IP-to-MAC mappings on the local LAN) |

---

## 2. Listening Ports & Active Connections

| Command | Purpose |
| :--- | :--- |
| `ss -tulnp` | Show listening TCP (`-t`) and UDP (`-u`) ports numerically (`-n`) with owning processes (`-p`) |
| `ss -tanp` | List all TCP sockets (including `ESTABLISHED`, `SYN-SENT`, `TIME-WAIT`) |
| `ss -s` | Print a high-level summary of socket statistics |

*(Run with `sudo` to reveal process names/PIDs owned by root or system services.)*

---

## 3. DNS Diagnostics

| Command | Purpose |
| :--- | :--- |
| `dig example.com A +noall +answer +stats` | Clean IPv4 (`A`) lookup with TTL, resolver, and query time |
| `dig @1.1.1.1 example.com +short` | Query a specific DNS resolver directly (bypasses local stub cache) |
| `dig example.com MX` / `TXT` / `AAAA` | Query mail, TXT (SPF/DMARC), or IPv6 DNS records |
| `dig +trace example.com` | Trace full iterative DNS resolution from root servers |
| `resolvectl status` | Inspect Ubuntu `systemd-resolved` DNS servers and DNSSEC settings |

---

## 4. Packet Capture (`tcpdump`) & Wireshark Filters

### Common `tcpdump` Commands
```bash
# Capture 40 numeric packets on an interface filtered to DNS + HTTPS to a specific host
sudo tcpdump -i <IFACE> -n -c 40 'port 53 or (host 104.20.23.154 and port 443)'

# Save raw packets to a .pcap file for Wireshark (keep outside Git repos!)
sudo tcpdump -i <IFACE> -n -w /tmp/lab_capture.pcap 'port 53 or port 443'

# Read a saved .pcap file back in the terminal
tcpdump -n -r /tmp/lab_capture.pcap

# Capture only TCP SYN packets (useful for spotting scans or new connections)
sudo tcpdump -i <IFACE> -n 'tcp[tcpflags] & (tcp-syn) != 0'
```

| `tcpdump` Flag | Meaning |
| :--- | :--- |
| `-i <IFACE>` | Interface to capture on (use `any` to listen on all interfaces) |
| `-n` | Do not resolve IPs or port numbers to names |
| `-c <N>` | Stop after capturing `N` packets |
| `-w <file>` | Write raw packets to a `.pcap` file |
| `-r <file>` | Read packets from a `.pcap` file |
| `-v` / `-vv` | Increase protocol decode verbosity |

### TCP Flag Symbols in `tcpdump`
- `[S]` — `SYN` (connection initiation)
- `[S.]` — `SYN-ACK` (server agrees to establish connection)
- `[.]` — `ACK` (acknowledgment)
- `[P.]` — `PSH-ACK` (push application payload)
- `[F.]` — `FIN-ACK` (graceful connection close)
- `[R]` / `[R.]` — `RST` (abrupt reset / closed port)

### Essential Wireshark Display Filters
| Filter | What It Shows |
| :--- | :--- |
| `dns` | All DNS queries and responses |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Initial TCP `SYN` connection attempts |
| `tcp.flags.reset == 1` | Abrupt TCP resets (closed ports, dropped sessions) |
| `tls.handshake` | TLS handshake messages (Client Hello, Server Hello, Certificates) |
| `http.request` | Cleartext HTTP requests (`GET`, `POST`, etc.) |
| `ip.addr == 192.168.56.10` | All traffic to or from a specific IP |
| `tcp.stream eq 0` | Follow a single TCP conversation end-to-end |

---

## 5. TLS, HTTP & Path Inspection

| Command | Purpose |
| :--- | :--- |
| `curl -4 -svo /dev/null https://example.com` | Inspect DNS resolution, TLS handshake, cipher suite, certificate, and HTTP headers |
| `openssl s_client -connect example.com:443 -servername example.com -brief` | Inspect remote TLS protocol version, cipher, and certificate chain |
| `ping -c 4 1.1.1.1` | Test basic ICMP reachability and round-trip latency |
| `tracepath -n example.com` | Trace Layer 3 network hops and discover path MTU |

---

## 6. Ubuntu Firewall (`ufw`) & SSH Hardening

| Command | Purpose |
| :--- | :--- |
| `sudo ufw status verbose` | View firewall state, default policies, and active rules |
| `sudo ufw default deny incoming` | Block unsolicited inbound connections by default |
| `sudo ufw default allow outgoing` | Allow standard outbound traffic |
| `sudo ufw allow 22/tcp` | Permit inbound SSH (enable before turning on `ufw` on remote hosts) |
| `ssh-keygen -t ed25519 -C "email@example.com"` | Generate a modern Ed25519 SSH key pair |
| `ssh-keygen -p -f ~/.ssh/id_ed25519_github` | Add or change the passphrase on an existing private key |
| `sudo sshd -T \| grep -E 'permitrootlogin\|passwordauthentication'` | Verify effective SSH server authentication settings |

---

## 7. Authentication & Security Log Triage

| Command | Purpose |
| :--- | :--- |
| `sudo journalctl -u ssh --since "24 hours ago"` | Review SSH daemon logs over the past 24 hours |
| `sudo grep -i "failed password" /var/log/auth.log` | Find failed authentication attempts on Ubuntu/Debian |
| `last -n 10` | Show the 10 most recent successful user logins |
| `sudo lastb -n 10` | Show the 10 most recent failed login attempts |

---

## 8. Git & GitHub Daily Portfolio Workflow

```bash
# Check which files changed before staging
git status

# Review exact line-by-line diffs (great final sanitization check!)
git diff

# Stage, commit, and push updates to GitHub over SSH
git add .
git commit -m "Clear, descriptive summary of your change"
git push

# Verify GitHub SSH authentication anytime
ssh -T git@github.com
```
