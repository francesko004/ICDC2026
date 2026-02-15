# Quick Commands Reference - ICDC 2026

## One-Liners for Emergency Response

### Windows Emergency Commands
```powershell
# Kill all suspicious PowerShell processes
Get-Process powershell | Where-Object {$_.Parent.ProcessName -ne "explorer"} | Stop-Process -Force

# Block all inbound except RDP (emergency lockdown)
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
netsh advfirewall firewall add rule name="Emergency_RDP" dir=in action=allow protocol=tcp localport=3389

# Find recently created users
Get-LocalUser | Where-Object {$_.PasswordLastSet -gt (Get-Date).AddDays(-1)}

# Find processes with network connections
Get-NetTCPConnection | Where-Object {$_.State -eq "Established"} | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, @{Name="Process";Expression={(Get-Process -Id $_.OwningProcess).ProcessName}}

# Check for base64 encoded commands in process list
Get-Process | Where-Object {$_.CommandLine -match "[A-Za-z0-9+/]{50,}={0,2}"}

# Find files modified in last hour
Get-ChildItem -Path C:\ -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.LastWriteTime -gt (Get-Date).AddHours(-1)}

# Export all running services
Get-Service | Where-Object {$_.Status -eq 'Running'} | Export-Csv C:\running_services.csv

# Check for WMI persistence
Get-WmiObject -Class __EventFilter | Select-Object Name, Query
Get-WmiObject -Class __EventConsumer | Select-Object Name, CommandLineTemplate
Get-WmiObject -Class __FilterToConsumerBinding
```

### Linux Emergency Commands
```bash
# Kill all processes from specific user
sudo pkill -u <username>

# Block all incoming connections except SSH
sudo iptables -P INPUT DROP
sudo iptables -A INPUT -p tcp --dport 22 -j ACCEPT
sudo iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Find files modified in last hour
sudo find / -mmin -60 -type f 2>/dev/null

# Check for reverse shells
sudo ss -tulpn | grep -E "(nc|netcat|bash|python|perl)"

# Find SUID files created recently
sudo find / -perm -4000 -mtime -1 -type f 2>/dev/null

# Check for new cron jobs
sudo find /etc/cron* -mtime -1 -type f 2>/dev/null
sudo find /var/spool/cron -mtime -1 -type f 2>/dev/null

# Monitor auth log in real-time
sudo tail -f /var/log/secure | grep -E "(Failed|Accepted|session)"

# Check for listening processes
sudo ss -tulpn | grep LISTEN

# Find large files (possible exfiltration)
sudo find / -size +100M -type f 2>/dev/null

# Check for hidden processes
ps aux | wc -l
ls /proc | grep -E "^[0-9]+$" | wc -l
```

---

## Network Analysis Commands

### Windows Network Analysis
```powershell
# Show all network connections with process names
Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, @{Name="PID";Expression={$_.OwningProcess}}, @{Name="Process";Expression={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}}

# Show listening ports only
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, @{Name="Process";Expression={(Get-Process -Id $_.OwningProcess).Name}}

# Show established connections to external IPs
Get-NetTCPConnection -State Established | Where-Object {$_.RemoteAddress -notmatch "^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|::1|fe80)"}

# Show UDP connections
Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, @{Name="Process";Expression={(Get-Process -Id $_.OwningProcess).Name}}

# DNS cache analysis
Get-DnsClientCache | Select-Object Entry, RecordType, Data
Clear-DnsClientCache

# ARP table
Get-NetNeighbor | Where-Object {$_.State -eq "Reachable"}

# Routing table
Get-NetRoute | Where-Object {$_.DestinationPrefix -notmatch "^(224\.|239\.|ff02)"}

# Network adapter info
Get-NetAdapter | Select-Object Name, InterfaceDescription, MacAddress, LinkSpeed
```

### Linux Network Analysis
```bash
# Show all connections with process names
sudo ss -tulpn

# Show established connections
sudo ss -tan state established

# Show listening ports
sudo ss -tulpn state listening

# Show connections by process
sudo lsof -i -P -n

# Show bandwidth usage by process
sudo nethogs

# Monitor network traffic
sudo tcpdump -i any -n

# Capture specific port traffic
sudo tcpdump -i any port 80 -w /tmp/http_traffic.pcap

# Show DNS queries
sudo tcpdump -i any port 53

# Show HTTP traffic
sudo tcpdump -i any port 80 -A | grep -E "(GET|POST|Host:|User-Agent:)"

# Check for port scanning
sudo cat /var/log/secure | grep "Failed password" | awk '{print $11}' | sort | uniq -c | sort -nr

# Check for SYN flood
sudo netstat -tan | grep SYN_RECV | wc -l

# Show connection count by IP
sudo ss -tan | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -nr
```

---

## Log Analysis Commands

### Windows Log Analysis
```powershell
# Search for specific event ID
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 100

# Search for events in time range
Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=(Get-Date).AddHours(-1)}

# Export security events
Get-WinEvent -FilterHashtable @{LogName='Security'} | Export-Csv C:\security_events.csv

# Search for specific string in events
Get-WinEvent -FilterHashtable @{LogName='Security'} | Where-Object {$_.Message -like "*Administrator*"}

# Get failed logins with source IP
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} | Select-Object TimeCreated, @{Name='Account';Expression={$_.Properties[5].Value}}, @{Name='SourceIP';Expression={$_.Properties[19].Value}}

# Check for log clearing (Event ID 1102)
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=1102}

# Check PowerShell execution
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; ID=4104}
```

### Linux Log Analysis
```bash
# Search for failed SSH logins
grep "Failed password" /var/log/secure
grep "Failed password" /var/log/auth.log

# Search for accepted logins
grep "Accepted password" /var/log/secure
grep "Accepted publickey" /var/log/secure

# Show last logins
last
lastb  # Failed logins

# Show sudo usage
grep sudo /var/log/secure
journalctl _COMM=sudo

# Show authentication events
journalctl _COMM=sshd

# Show kernel messages
journalctl -k

# Show events since last boot
journalctl -b

# Show real-time logs
journalctl -f

# Search for specific string
grep -r "suspicious_string" /var/log/

# Count occurrences
grep -c "Failed password" /var/log/secure

# Show unique IPs with failed logins
grep "Failed password" /var/log/secure | awk '{print $11}' | sort | uniq -c | sort -nr

# Show login attempts by hour
awk '/Failed password/ {print $1, $2, $3}' /var/log/secure | uniq -c
```

---

## File System Analysis

### Windows File Analysis
```powershell
# Find files by extension
Get-ChildItem -Path C:\ -Recurse -Include *.exe,*.dll,*.ps1 -ErrorAction SilentlyContinue

# Find large files
Get-ChildItem -Path C:\ -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.Length -gt 100MB} | Select-Object FullName, Length

# Find recently accessed files
Get-ChildItem -Path C:\Users -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.LastAccessTime -gt (Get-Date).AddDays(-1)}

# Find files with alternate data streams
Get-ChildItem -Path C:\ -Recurse -ErrorAction SilentlyContinue | Get-Item -Stream * | Where-Object {$_.Stream -ne ':$DATA'}

# Calculate file hash
Get-FileHash -Path C:\path\to\file -Algorithm SHA256

# Compare file hashes
(Get-FileHash -Path file1 -Algorithm SHA256).Hash -eq (Get-FileHash -Path file2 -Algorithm SHA256).Hash

# Find duplicate files
Get-ChildItem -Path C:\ -Recurse -File -ErrorAction SilentlyContinue | Group-Object Length | Where-Object {$_.Count -gt 1}
```

### Linux File Analysis
```bash
# Find files by extension
sudo find / -type f \( -name "*.exe" -o -name "*.sh" -o -name "*.py" \) 2>/dev/null

# Find large files
sudo find / -type f -size +100M 2>/dev/null

# Find recently modified files
sudo find / -type f -mtime -1 2>/dev/null

# Find recently accessed files
sudo find / -type f -atime -1 2>/dev/null

# Calculate file hash
sha256sum /path/to/file
md5sum /path/to/file

# Find files with specific permissions
sudo find / -perm -4000 -type f 2>/dev/null  # SUID
sudo find / -perm -2000 -type f 2>/dev/null  # SGID
sudo find / -perm -002 -type f 2>/dev/null   # World-writable

# Find files owned by specific user
sudo find / -user <username> -type f 2>/dev/null

# Find empty files/directories
sudo find / -type f -empty 2>/dev/null
sudo find / -type d -empty 2>/dev/null

# Find files with specific content
grep -r "suspicious_string" /path/to/search/
sudo grep -r "password" /etc/ 2>/dev/null
```

---

## Process Analysis Commands

### Windows Process Analysis
```powershell
# List all processes with details
Get-Process | Select-Object Name, Id, Path, Company, Product, StartTime

# Find processes without company info (suspicious)
Get-Process | Where-Object {$_.Company -eq $null -and $_.Path -ne $null} | Select-Object Name, Id, Path

# Find processes running from temp directories
Get-Process | Where-Object {$_.Path -like "*\Temp\*" -or $_.Path -like "*\tmp\*"} | Select-Object Name, Id, Path

# Find processes with network connections
Get-NetTCPConnection | Select-Object OwningProcess, LocalAddress, LocalPort, RemoteAddress, RemotePort | ForEach-Object { $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; if($proc) { "{0} ({1}) - {2}:{3} -> {4}:{5}" -f $proc.Name, $_.OwningProcess, $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort } }

# Get process command line
Get-WmiObject Win32_Process | Select-Object Name, ProcessId, CommandLine

# Find parent-child process relationships
Get-WmiObject Win32_Process | Select-Object Name, ProcessId, ParentProcessId

# Find processes by user
Get-Process -IncludeUserName | Where-Object {$_.UserName -like "*<username>*"}
```

### Linux Process Analysis
```bash
# List all processes
ps aux
ps auxf  # With process tree

# List processes with network connections
sudo ss -tulpn

# Find processes by user
ps aux | grep <username>

# Find processes without parent (orphaned)
ps aux | awk '$3 == 1 {print}'

# Find processes consuming high CPU
top -o %CPU
ps aux --sort=-%cpu | head -20

# Find processes consuming high memory
ps aux --sort=-%mem | head -20

# Get process tree
pstree -p

# Get detailed process info
cat /proc/<PID>/status
cat /proc/<PID>/cmdline
cat /proc/<PID>/environ
ls -la /proc/<PID>/fd/  # Open file descriptors

# Find hidden processes (compare ps with /proc)
ps aux | wc -l
ls /proc | grep -E "^[0-9]+$" | wc -l
```

---

## Memory Analysis Commands

### Windows Memory
```powershell
# List processes using most memory
Get-Process | Sort-Object WorkingSet -Descending | Select-Object -First 10 Name, Id, @{Name="Memory(MB)";Expression={[math]::Round($_.WorkingSet/1MB,2)}}

# Check for unusual memory usage
Get-Process | Where-Object {$_.WorkingSet -gt 500MB} | Select-Object Name, Id, @{Name="Memory(MB)";Expression={[math]::Round($_.WorkingSet/1MB,2)}}

# Check page file usage
Get-WmiObject Win32_PageFileUsage | Select-Object Name, CurrentUsage, PeakUsage
```

### Linux Memory
```bash
# Show memory usage
free -h

# Show detailed memory info
cat /proc/meminfo

# Find processes using most memory
ps aux --sort=-%mem | head -20

# Check for memory exhaustion
vmstat 1 5

# Check swap usage
swapon -s

# Find processes in uninterruptible sleep (D state)
ps aux | awk '$8 == "D" {print}'
```

---

## Registry Analysis (Windows)

```powershell
# Check run keys
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"

# Check Winlogon
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" | Select-Object Shell, Userinit, Notify

# Check services
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\*" | Where-Object {$_.ImagePath -ne $null} | Select-Object PSChildName, ImagePath, Start

# Check for image file execution options (IFEO - persistence)
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\" | Get-ItemProperty | Where-Object {$_.Debugger -ne $null}

# Check for AppInit_DLLs
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" | Select-Object AppInit_DLLs, LoadAppInit_DLLs
```

---

## Scheduled Tasks & Services

### Windows
```powershell
# List all scheduled tasks
Get-ScheduledTask | Where-Object {$_.State -eq 'Ready'}

# List running scheduled tasks
Get-ScheduledTask | Where-Object {$_.State -eq 'Running'}

# Get scheduled task details
Get-ScheduledTaskInfo -TaskName "TaskName"

# List all services
Get-Service | Select-Object Name, Status, StartType

# List running services
Get-Service | Where-Object {$_.Status -eq 'Running'}

# List auto-start services
Get-Service | Where-Object {$_.StartType -eq 'Automatic'}

# Check service details
Get-WmiObject Win32_Service | Select-Object Name, StartMode, State, PathName, StartName
```

### Linux
```bash
# List all cron jobs
sudo crontab -l
sudo cat /etc/crontab
sudo ls -la /etc/cron.d/
sudo cat /etc/cron.d/*
sudo ls -la /etc/cron.daily/
sudo ls -la /etc/cron.hourly/
sudo ls -la /etc/cron.weekly/
sudo ls -la /etc/cron.monthly/
sudo cat /var/spool/cron/*

# List systemd timers
systemctl list-timers --all

# List systemd services
systemctl list-units --type=service
systemctl list-unit-files --state=enabled

# Check service status
systemctl status <service>

# Check service files
ls -la /etc/systemd/system/
cat /etc/systemd/system/<service>.service
```
