# Network Analysis Commands - ICDC 2026

## Connection Monitoring

### Linux
```bash
# Show all listening ports
ss -tulpn
netstat -tulpn

# Show established connections
ss -tan state established
netstat -tan | grep ESTABLISHED

# Show connections by process
ss -tulpn | grep <process_name>
lsof -i -P -n | grep <process_name>

# Show connection count by state
ss -s

# Show connections to specific port
ss -tan | grep :80
ss -tan | grep :22

# Show connections from specific IP
ss -tan | grep <IP>

# Show routing table
ip route
route -n

# Show ARP table
ip neigh
arp -a
```

### Windows
```powershell
# Show all listening ports
Get-NetTCPConnection -State Listen
netstat -ano | findstr LISTENING

# Show established connections
Get-NetTCPConnection -State Established
netstat -ano | findstr ESTABLISHED

# Show connections by process
Get-NetTCPConnection | Where-Object {$_.OwningProcess -eq <PID>}
netstat -ano | findstr <PID>

# Show connection count
(Get-NetTCPConnection).Count

# Show connections to specific port
Get-NetTCPConnection -LocalPort 80
netstat -ano | findstr :80

# Show routing table
Get-NetRoute
route print

# Show ARP table
Get-NetNeighbor
arp -a
```

---

## Traffic Capture

### tcpdump (Linux)
```bash
# Capture all traffic on interface
sudo tcpdump -i eth0

# Capture specific port
sudo tcpdump -i any port 80
sudo tcpdump -i any port 22

# Capture specific host
sudo tcpdump -i any host <IP>

# Capture to file
sudo tcpdump -i any -w capture.pcap

# Read from file
sudo tcpdump -r capture.pcap

# Capture with verbose output
sudo tcpdump -i any -vvv

# Capture HTTP traffic
sudo tcpdump -i any port 80 -A | grep -E "(GET|POST|Host:|User-Agent:)"

# Capture DNS queries
sudo tcpdump -i any port 53

# Capture ICMP (ping)
sudo tcpdump -i any icmp

# Filter by source/destination
sudo tcpdump -i any src <IP>
sudo tcpdump -i any dst <IP>

# Limit packet count
sudo tcpdump -i any -c 100
```

### Wireshark/tshark
```bash
# Capture with tshark
sudo tshark -i eth0

# Capture specific port
sudo tshark -i eth0 -f "port 80"

# Capture to file
sudo tshark -i eth0 -w capture.pcap

# Read from file
sudo tshark -r capture.pcap

# Display filter
sudo tshark -r capture.pcap -Y "http"
sudo tshark -r capture.pcap -Y "dns"
```

---

## Port Scanning Detection

### Detect Port Scans (Linux)
```bash
# Check for SYN flood
netstat -tan | grep SYN_RECV | wc -l

# Check connection count by IP
ss -tan | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -nr | head -20

# Check for port scan patterns in logs
grep "refused" /var/log/secure | awk '{print $11}' | sort | uniq -c | sort -nr

# Using iptables to log scans
iptables -A INPUT -p tcp --tcp-flags SYN,ACK,FIN,RST SYN -m limit --limit 5/min -j LOG --log-prefix "PORT SCAN: "
```

### Detect Port Scans (Windows)
```powershell
# Check for multiple failed connections from same IP
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=5157} | Group-Object {$_.Properties[1].Value} | Where-Object {$_.Count -gt 10}

# Monitor Windows Firewall logs
# Enable logging first:
netsh advfirewall set allprofiles logging allowedconnections enable
netsh advfirewall set allprofiles logging droppedconnections enable

# Then check logs
Get-Content C:\Windows\System32\LogFiles\Firewall\pfirewall.log | Select-String "DROP"
```

---

## Bandwidth Monitoring

### Linux
```bash
# Real-time bandwidth (iftop)
sudo iftop -i eth0

# Bandwidth by process (nethogs)
sudo nethogs

# Interface statistics
ifconfig eth0
ip -s link show eth0

# Bandwidth usage (vnstat)
vnstat

# Real-time stats (bmon)
bmon

# Simple bandwidth monitor
watch -n 1 'cat /proc/net/dev'
```

### Windows
```powershell
# Get network adapter statistics
Get-NetAdapterStatistics

# Get network counters
Get-Counter '\Network Interface(*)\Bytes Total/sec'

# Monitor bandwidth (requires external tools like PerfMon)
```

---

## DNS Analysis

### Linux
```bash
# Query DNS
dig <domain>
dig +short <domain>
dig @<nameserver> <domain>

# Reverse DNS lookup
dig -x <IP>

# Trace DNS resolution
dig +trace <domain>

# Check DNS cache
systemd-resolve --statistics

# Flush DNS cache
systemd-resolve --flush-caches

# Monitor DNS queries
sudo tcpdump -i any port 53
```

### Windows
```powershell
# Resolve DNS
Resolve-DnsName <domain>
nslookup <domain>

# Check DNS cache
Get-DnsClientCache

# Clear DNS cache
Clear-DnsClientCache

# Flush DNS
ipconfig /flushdns
```

---

## Firewall Management

### iptables (Linux)
```bash
# List rules
iptables -L -n -v
iptables -L --line-numbers

# Default policies
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# Allow loopback
iptables -A INPUT -i lo -j ACCEPT

# Allow established connections
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Allow SSH
iptables -A INPUT -p tcp --dport 22 -j ACCEPT

# Allow HTTP/HTTPS
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -j ACCEPT

# Block IP
iptables -A INPUT -s <IP> -j DROP

# Block port
iptables -A INPUT -p tcp --dport <port> -j DROP

# Delete rule by number
iptables -D INPUT <number>

# Save rules
iptables-save > /etc/iptables/rules.v4

# Restore rules
iptables-restore < /etc/iptables/rules.v4
```

### firewalld (Linux)
```bash
# Check status
firewall-cmd --state

# List all zones
firewall-cmd --get-zones

# Get active zone
firewall-cmd --get-active-zones

# List rules
firewall-cmd --list-all

# Add service
firewall-cmd --permanent --add-service=http
firewall-cmd --permanent --add-service=https

# Add port
firewall-cmd --permanent --add-port=5000/tcp

# Remove service
firewall-cmd --permanent --remove-service=telnet

# Block IP
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<IP>" reject'

# Reload
firewall-cmd --reload
```

### Windows Firewall
```powershell
# Check status
Get-NetFirewallProfile
netsh advfirewall show allprofiles

# Enable firewall
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
netsh advfirewall set allprofiles state on

# Add inbound rule
New-NetFirewallRule -DisplayName "Allow HTTP" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow
netsh advfirewall firewall add rule name="HTTP" dir=in action=allow protocol=tcp localport=80

# Add outbound rule
New-NetFirewallRule -DisplayName "Block IP" -Direction Outbound -RemoteAddress <IP> -Action Block
netsh advfirewall firewall add rule name="Block_IP" dir=out action=block remoteip=<IP>

# Remove rule
Remove-NetFirewallRule -DisplayName "Rule Name"
netsh advfirewall firewall delete rule name="Rule Name"
```

---

## Network Troubleshooting

### Connectivity Tests
```bash
# Ping
ping <host>
ping -c 4 <host>  # Linux: 4 packets
ping -n 4 <host>  # Windows: 4 packets

# Traceroute
traceroute <host>  # Linux
tracert <host>     # Windows

# MTR (combined ping + traceroute)
mtr <host>

# Check DNS resolution
nslookup <domain>
dig <domain>

# Check HTTP
curl -I <url>
wget --spider <url>

# Check HTTPS certificate
echo | openssl s_client -servername <domain> -connect <domain>:443 2>/dev/null | openssl x509 -noout -dates

# Check open ports (from outside)
nmap -p 22,80,443 <host>
```

### Route Analysis
```bash
# Show routing table
ip route
route -n
netstat -rn

# Trace route
 traceroute <host>
 mtr <host>

# Check MTU
ping -M do -s 1472 <host>  # Linux
ping -f -l 1472 <host>     # Windows

# Check path MTU
tracepath <host>
```

---

## Useful Network Tools

| Tool | Purpose | Platform |
|------|---------|----------|
| nmap | Port scanning | Linux/Windows |
| netcat | Network connections | Linux/Windows |
| tcpdump | Packet capture | Linux |
| wireshark | Packet analysis | Linux/Windows |
| ss | Socket statistics | Linux |
| netstat | Network statistics | Linux/Windows |
| lsof | List open files | Linux |
| iftop | Bandwidth monitor | Linux |
| nethogs | Per-process bandwidth | Linux |
| iperf | Bandwidth test | Linux/Windows |
| curl | HTTP client | Linux/Windows |
| wget | File download | Linux/Windows |

---

## Quick Network Diagnostics

```bash
# Full network diagnostic script
#!/bin/bash
echo "=== Network Diagnostics ==="
echo ""
echo "Interfaces:"
ip addr
echo ""
echo "Routes:"
ip route
echo ""
echo "DNS:"
cat /etc/resolv.conf
echo ""
echo "Listening ports:"
ss -tulpn
echo ""
echo "Established connections:"
ss -tan state established | head -20
echo ""
echo "ARP table:"
ip neigh
echo ""
echo "Firewall rules:"
iptables -L -n 2>/dev/null || firewall-cmd --list-all 2>/dev/null
echo ""
echo "Routing table:"
ip route
echo ""
echo "=== End Diagnostics ==="
```
