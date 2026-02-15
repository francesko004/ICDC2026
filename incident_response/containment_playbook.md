# Containment Playbook - ICDC 2026

## Purpose
This playbook guides you through containing a security incident to prevent further damage.

---

## Containment Levels

### Level 1: Minimal Impact (Single Account/Process)
**Indicators**: Single compromised account, one malicious process

**Actions**:
1. Disable compromised account
2. Kill malicious process
3. Monitor for additional activity

### Level 2: Moderate Impact (Multiple Accounts/System)
**Indicators**: Multiple compromised accounts, persistent malware, lateral movement

**Actions**:
1. Isolate affected systems
2. Disable all compromised accounts
3. Block malicious IPs
4. Preserve evidence

### Level 3: Critical Impact (Domain Compromise)
**Indicators**: Domain admin compromise, Golden Ticket, mass encryption

**Actions**:
1. Emergency network isolation
2. Full incident response
3. Consider competition strategy

---

## Account Containment

### Disable Compromised Account (Linux)
```bash
# Lock the account
passwd -l <username>

# Or set shell to nologin
usermod -s /sbin/nologin <username>

# Check for active sessions
who | grep <username>
pkill -u <username>

# Check for cron jobs
crontab -u <username> -l
# Remove malicious cron entries

# Check for SSH keys
rm /home/<username>/.ssh/authorized_keys

# Review sudo access
grep <username> /etc/sudoers /etc/sudoers.d/*
```

### Disable Compromised Account (Windows)
```powershell
# Disable account
Disable-ADAccount -Identity <username>
# Or: net user <username> /active:no

# Force logoff
logoff <session_id>
# Or: rwinsta <session_id> /server:<servername>

# Check for scheduled tasks
Get-ScheduledTask | Where-Object {$_.Principal.UserId -like "*<username>*"}

# Check for services running as user
Get-WmiObject Win32_Service | Where-Object {$_.StartName -like "*<username>*"}

# Remove from admin groups
Remove-ADGroupMember -Identity "Domain Admins" -Members <username>
Remove-ADGroupMember -Identity "Administrators" -Members <username>
```

---

## Process Containment

### Kill Malicious Process (Linux)
```bash
# Find process
ps aux | grep <process_name>
pidof <process_name>

# Kill process
kill -9 <PID>
killall <process_name>

# If process respawns, find parent
pstree -p | grep <PID>
cat /proc/<PID>/status | grep PPid

# Kill entire process tree
kill -9 -<PGID>  # Kill process group

# Check for associated files
lsof -p <PID>
ls -la /proc/<PID>/fd/

# Remove executable
rm -f /path/to/malicious/executable
```

### Kill Malicious Process (Windows)
```powershell
# Find process
Get-Process | Where-Object {$_.Name -like "*<process_name>*"}
Get-Process -Id <PID>

# Kill process
Stop-Process -Id <PID> -Force
Stop-Process -Name <process_name> -Force

# Kill process tree
function Kill-Tree {
    param($Id)
    Get-CimInstance Win32_Process | Where-Object {$_.ParentProcessId -eq $Id} | ForEach-Object { Kill-Tree $_.ProcessId }
    Stop-Process -Id $Id -Force -ErrorAction SilentlyContinue
}
Kill-Tree <PID>

# Check for associated files
Get-Process -Id <PID> | Select-Object Path
Get-WmiObject Win32_Process -Filter "ProcessId = <PID>" | Select-Object CommandLine
```

---

## Network Containment

### Block Malicious IP (Linux - iptables)
```bash
# Block single IP
iptables -A INPUT -s <IP> -j DROP
iptables -A OUTPUT -d <IP> -j DROP

# Block IP range
iptables -A INPUT -s <IP>/<CIDR> -j DROP

# Block and log
iptables -A INPUT -s <IP> -j LOG --log-prefix "BLOCKED: "
iptables -A INPUT -s <IP> -j DROP

# Save rules
iptables-save > /etc/iptables/rules.v4
```

### Block Malicious IP (Linux - firewalld)
```bash
# Block single IP
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<IP>" reject'
firewall-cmd --reload

# Block IP range
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<IP>/<CIDR>" reject'
firewall-cmd --reload

# List blocked IPs
firewall-cmd --list-all
```

### Block Malicious IP (Windows)
```powershell
# Block inbound
New-NetFirewallRule -DisplayName "Block_<IP>" -Direction Inbound -RemoteAddress <IP> -Action Block

# Block outbound
New-NetFirewallRule -DisplayName "Block_<IP>_Outbound" -Direction Outbound -RemoteAddress <IP> -Action Block

# Using netsh
netsh advfirewall firewall add rule name="Block_<IP>" dir=in action=block remoteip=<IP>
netsh advfirewall firewall add rule name="Block_<IP>_out" dir=out action=block remoteip=<IP>
```

### Network Isolation (Emergency)
```bash
# Linux - Drop all incoming except SSH
iptables -F
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Windows - Block all inbound
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
netsh advfirewall firewall add rule name="Emergency_SSH" dir=in action=allow protocol=tcp localport=22
```

---

## Service Containment

### Stop Malicious Service (Linux)
```bash
# Stop service
systemctl stop <service>

# Disable service
systemctl disable <service>

# Mask service (prevent restart)
systemctl mask <service>

# Remove service file
rm /etc/systemd/system/<service>.service
systemctl daemon-reload
```

### Stop Malicious Service (Windows)
```powershell
# Stop service
Stop-Service -Name <service> -Force

# Disable service
Set-Service -Name <service> -StartupType Disabled

# Delete service
# WARNING: Be careful!
sc.exe delete <service>
# Or: Remove-Service -Name <service>
```

---

## Persistence Containment

### Remove Cron Jobs (Linux)
```bash
# List user cron
crontab -u <user> -l

# Remove all cron for user
crontab -u <user> -r

# Check system cron
ls -la /etc/cron.d/
cat /etc/cron.d/<suspicious_file>
rm /etc/cron.d/<suspicious_file>

# Check cron directories
ls -la /etc/cron.hourly/
ls -la /etc/cron.daily/
ls -la /etc/cron.weekly/
ls -la /etc/cron.monthly/
```

### Remove Scheduled Tasks (Windows)
```powershell
# List tasks
Get-ScheduledTask | Where-Object {$_.TaskName -like "*<suspicious>*"}

# Disable task
Disable-ScheduledTask -TaskName "<task_name>"

# Delete task
Unregister-ScheduledTask -TaskName "<task_name>" -Confirm:$false
```

### Remove Registry Persistence (Windows)
```powershell
# Check run keys
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"

# Remove malicious entry
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "<malicious_entry>"

# Check Winlogon
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
```

### Remove SSH Keys (Linux)
```bash
# Remove authorized_keys
rm /home/<user>/.ssh/authorized_keys
rm /root/.ssh/authorized_keys

# Check for new keys in .ssh directories
find /home -name "authorized_keys" -exec cat {} \;
find /root/.ssh -name "authorized_keys" -exec cat {} \;

# Check SSH config for backdoors
grep -i "authorizedkeysfile\|permitemptypasswords\|permitrootlogin" /etc/ssh/sshd_config
```

---

## Active Directory Containment

### Disable Compromised AD Account
```powershell
# Disable account
Disable-ADAccount -Identity <username>

# Reset password
Set-ADAccountPassword -Identity <username> -Reset -NewPassword (ConvertTo-SecureString -AsPlainText "TempPassword123!" -Force)

# Force password change at next logon
Set-ADUser -Identity <username> -ChangePasswordAtLogon $true

# Revoke Kerberos tickets
# This forces re-authentication
Set-ADUser -Identity <username> -Replace @{userAccountControl=66048}
```

### Contain Domain Admin Compromise
```powershell
# List all Domain Admins
net group "Domain Admins" /domain

# Disable all but known-good admins (BE CAREFUL!)
# Have a backup admin account ready!

# Check for Golden Ticket
# Monitor for TGTs with unusual lifetimes
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624; StartTime=(Get-Date).AddHours(-1)} | Where-Object {$_.Properties[8].Value -eq 3}

# If Golden Ticket suspected:
# 1. Reset krbtgt password (TWICE!)
# 2. This invalidates all existing tickets
net user krbtgt /domain  # Check last password change
# Reset requires Domain Admin and careful execution
```

### Contain DCSync Attack
```powershell
# Find accounts with replication rights
$domain = (Get-ADDomain).DistinguishedName
$acl = Get-Acl "AD:\$domain"
$acl.Access | Where-Object {$_.ObjectType -eq "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" -or $_.ObjectType -eq "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"}

# Remove replication rights from unauthorized accounts
# (Be extremely careful - don't break replication!)
```

---

## Evidence Preservation

### Before Containment Actions
```bash
# Linux - Capture volatile data
mkdir /tmp/evidence_$(date +%Y%m%d_%H%M%S)
cd /tmp/evidence_*

# Running processes
ps aux > processes.txt
ps auxf > process_tree.txt

# Network connections
ss -tulpn > network_connections.txt
netstat - tulpn > netstat.txt 2>/dev/null || true

# Open files
lsof > open_files.txt

# Routing table
ip route > routing.txt

# ARP table
ip neigh > arp.txt

# Logged in users
who > users.txt
w >> users.txt
last >> users.txt

# Copy logs
cp /var/log/secure .
cp /var/log/messages .
cp /var/log/audit/audit.log . 2>/dev/null || true

# Create archive
tar czvf /root/evidence_$(date +%Y%m%d_%H%M%S).tar.gz /tmp/evidence_*
```

### Windows Evidence Collection
```powershell
$EvidenceDir = "C:\Evidence_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
New-Item -ItemType Directory -Path $EvidenceDir

# Running processes
Get-Process | Export-Csv "$EvidenceDir\processes.csv"
Get-WmiObject Win32_Process | Select-Object Name, ProcessId, ParentProcessId, CommandLine | Export-Csv "$EvidenceDir\process_details.csv"

# Network connections
Get-NetTCPConnection | Export-Csv "$EvidenceDir\tcp_connections.csv"
Get-NetUDPEndpoint | Export-Csv "$EvidenceDir\udp_endpoints.csv"

# Services
Get-Service | Export-Csv "$EvidenceDir\services.csv"
Get-WmiObject Win32_Service | Select-Object Name, StartMode, State, PathName, StartName | Export-Csv "$EvidenceDir\service_details.csv"

# Scheduled tasks
Get-ScheduledTask | Export-Csv "$EvidenceDir\scheduled_tasks.csv"

# Event logs
wevtutil epl Security "$EvidenceDir\Security.evtx"
wevtutil epl System "$EvidenceDir\System.evtx"
wevtutil epl Application "$EvidenceDir\Application.evtx"

# Registry
reg export HKLM\Software\Microsoft\Windows\CurrentVersion\Run "$EvidenceDir\run_keys.reg"
reg export HKCU\Software\Microsoft\Windows\CurrentVersion\Run "$EvidenceDir\user_run_keys.reg"

# Compress
Compress-Archive -Path $EvidenceDir -DestinationPath "C:\Evidence_$(Get-Date -Format 'yyyyMMdd_HHmmss').zip"
```

---

## Containment Verification

### Verify Account Disabled
```bash
# Linux
grep <username> /etc/shadow  # Should show ! or * in password field
id <username>  # Should fail

# Windows
Get-ADUser -Identity <username> | Select-Object Enabled  # Should show False
```

### Verify Process Killed
```bash
# Linux
ps aux | grep <process_name>  # Should show no results
pidof <process_name>  # Should return nothing

# Windows
Get-Process | Where-Object {$_.Name -like "*<process_name>*"}  # Should show no results
```

### Verify IP Blocked
```bash
# Linux
iptables -L -n | grep <IP>  # Should show DROP rule

# Windows
Get-NetFirewallRule -DisplayName "*<IP>*" | Get-NetFirewallAddressFilter
```

### Verify Service Stopped
```bash
# Linux
systemctl status <service>  # Should show inactive

# Windows
Get-Service -Name <service> | Select-Object Status  # Should show Stopped
```

---

## Communication During Containment

1. **Notify Team Lead** - Report incident and containment actions
2. **Document Everything** - Log all actions with timestamps
3. **Update White Team** - If required by competition rules
4. **Coordinate with Teammates** - Avoid conflicting actions

---

## Post-Containment Actions

1. **Monitor for Re-infection** - Watch for same indicators
2. **Preserve Evidence** - Don't delete logs or files yet
3. **Plan Eradication** - Prepare for complete cleanup
4. **Document Lessons Learned** - What worked, what didn't
