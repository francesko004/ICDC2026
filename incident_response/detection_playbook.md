# Detection Playbook - ICDC 2026

## Purpose
This playbook helps you detect Red Team activity quickly and accurately.

---

## Detection Categories

### 1. Initial Access Detection

#### Failed Login Monitoring
```bash
# Linux - Check for brute force attempts
grep "Failed password" /var/log/secure | tail -20
grep "Failed password" /var/log/secure | awk '{print $11}' | sort | uniq -c | sort -nr

# Windows PowerShell
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 20 | Select-Object TimeCreated, @{Name='Account';Expression={$_.Properties[5].Value}}, @{Name='SourceIP';Expression={$_.Properties[19].Value}}
```

**Alert Threshold**: >5 failed logins from same IP in 5 minutes

#### Successful Login Monitoring
```bash
# Linux
grep "Accepted password" /var/log/secure | tail -10

# Windows
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624} -MaxEvents 20 | Where-Object {$_.Properties[8].Value -eq 2}
```

**What to Look For**:
- Logins at unusual times
- Logins from unexpected IPs
- New accounts logging in
- Admin accounts logging in from workstations

---

### 2. Persistence Detection

#### New User Accounts
```bash
# Linux
awk -F: '$3 >= 1000 {print $1}' /etc/passwd
lastlog | grep -v "Never"

# Windows
Get-LocalUser | Where-Object {$_.PasswordLastSet -gt (Get-Date).AddDays(-1)}
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4720} -MaxEvents 10
```

#### Scheduled Tasks/Cron Jobs
```bash
# Linux
crontab -l
ls -la /etc/cron.*
find /etc/cron* -mtime -1

# Windows
Get-ScheduledTask | Where-Object {$_.Date -gt (Get-Date).AddDays(-1)}
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4698} -MaxEvents 10
```

#### New Services
```bash
# Linux
systemctl list-units --type=service --state=running
ls -la /etc/systemd/system/

# Windows
Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name, StartType
Get-WinEvent -FilterHashtable @{LogName='System'; ID=7045} -MaxEvents 10
```

#### Registry Run Keys (Windows)
```powershell
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
```

#### SSH Keys (Linux)
```bash
find /home -name "authorized_keys" -exec cat {} \;
find /root/.ssh -name "authorized_keys" -exec cat {} \;
```

---

### 3. Privilege Escalation Detection

#### SUID/SGID Files
```bash
# Linux - Find new SUID files
find / -perm -4000 -type f -mtime -1 2>/dev/null
find / -perm -2000 -type f -mtime -1 2>/dev/null

# Compare with baseline
find / -perm -4000 -type f 2>/dev/null | sort > /tmp/current_suid.txt
diff /tmp/baseline_suid.txt /tmp/current_suid.txt
```

#### Sudoers Changes
```bash
# Linux
cat /etc/sudoers
cat /etc/sudoers.d/*
ls -la /etc/sudoers.d/
```

#### Admin Group Changes
```bash
# Linux
grep sudo /etc/group
getent group sudo
getent group wheel

# Windows
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4732} -MaxEvents 10
net localgroup administrators
```

#### Token/Privilege Abuse (Windows)
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4672} -MaxEvents 20
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4673} -MaxEvents 20
```

---

### 4. Defense Evasion Detection

#### Log Clearing
```bash
# Linux - Check log file sizes
du -sh /var/log/*
ls -la /var/log/*

# Windows
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=1102} -MaxEvents 10
wevtutil gli Security
```

#### Process Injection
```bash
# Linux - Look for unusual process relationships
pstree -p
ps auxf | grep -E "(bash|sh|python|perl)"

# Windows
Get-Process | Where-Object {$_.Parent.Id -eq 4}  # System process
Get-WmiObject Win32_Process | Select-Object Name, ProcessId, ParentProcessId
```

#### Hidden Processes
```bash
# Linux - Compare process lists
ps aux | wc -l
ls /proc | grep -E "^[0-9]+$" | wc -l
```

---

### 5. Credential Access Detection

#### LSASS Access (Windows)
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4656} -MaxEvents 20 | Where-Object {$_.Message -like "*lsass*"}
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4663} -MaxEvents 20 | Where-Object {$_.Message -like "*lsass*"}
```

#### SAM/SECURITY Access (Windows)
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4663} -MaxEvents 20 | Where-Object {$_.Message -match "SAM|SECURITY"}
```

#### Kerberoasting Detection
```powershell
# Event ID 4769 - Service ticket requested
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4769} -MaxEvents 50 | Group-Object {$_.Properties[0].Value} | Where-Object {$_.Count -gt 5}
```

**Alert Threshold**: >5 TGS requests for same SPN in 10 minutes

#### DCSync Detection
```powershell
# Event ID 4662 - Directory service access
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4662} -MaxEvents 20 | Where-Object {$_.Message -match "Replicating Directory Changes"}
```

---

### 6. Lateral Movement Detection

#### Network Connections
```bash
# Linux
ss -tulpn | grep ESTAB
ss -tan | grep ESTAB | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -nr

# Windows
Get-NetTCPConnection -State Established | Where-Object {$_.RemoteAddress -notmatch "^(127\.|::1)"}
```

#### SMB/RDP Connections
```bash
# Linux
smbstatus

# Windows
Get-NetTCPConnection -LocalPort 445 | Where-Object {$_.State -eq 'Established'}
Get-NetTCPConnection -LocalPort 3389 | Where-Object {$_.State -eq 'Established'}
```

#### WMI/PowerShell Remoting
```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; ID=4104} -MaxEvents 20
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WinRM/Operational'; ID=91} -MaxEvents 20
```

---

### 7. Collection Detection

#### File Access Patterns
```bash
# Linux - Monitor sensitive file access
auditctl -w /etc/passwd -p r -k file_access
auditctl -w /etc/shadow -p r -k file_access
ausearch -k file_access

# Windows - Enable object auditing
# Then monitor Event ID 4663
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4663} -MaxEvents 20
```

#### Database Access
```bash
# MySQL/MariaDB
mysql -e "SHOW PROCESSLIST;"
tail -f /var/log/mysql/general.log

# PostgreSQL
tail -f /var/log/postgresql/*.log
```

#### Large File Transfers
```bash
# Linux
find / -size +100M -mtime -1 -type f 2>/dev/null
lsof | grep -E "(REG|DIR)" | awk '{print $7, $1, $2, $9}' | sort -rn | head -20

# Windows
Get-ChildItem -Path C:\ -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.Length -gt 100MB -and $_.LastWriteTime -gt (Get-Date).AddHours(-1)}
```

---

### 8. Impact Detection

#### Service Status
```bash
# Linux
systemctl list-units --failed
systemctl status <service>

# Windows
Get-Service | Where-Object {$_.Status -ne 'Running'}
```

#### File Encryption (Ransomware)
```bash
# Linux - Look for mass file modifications
find /home -mtime -1 -type f 2>/dev/null | head -20
find /var/www -mtime -1 -type f 2>/dev/null | head -20

# Check for ransom notes
find / -name "*README*" -o -name "*DECRYPT*" -o -name "*RECOVER*" 2>/dev/null
```

#### Resource Exhaustion
```bash
# Linux
top -bn1 | head -20
free -h
df -h

# Windows
Get-Process | Sort-Object WorkingSet -Descending | Select-Object -First 10
Get-Counter '\Memory\Available MBytes'
```

---

## Automated Detection Script

### Linux Detection Script
```bash
#!/bin/bash
# detection_check.sh

LOG_FILE="/var/log/icdc_detection.log"
ALERT_FILE="/var/log/icdc_alerts.log"

echo "[$(date)] Detection check started" >> "$LOG_FILE"

# Check for failed logins
FAILED=$(grep "Failed password" /var/log/secure 2>/dev/null | tail -5)
if [ -n "$FAILED" ]; then
    echo "[$(date)] ALERT: Recent failed logins detected" >> "$ALERT_FILE"
    echo "$FAILED" >> "$ALERT_FILE"
fi

# Check for new users
NEW_USERS=$(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd)
echo "[$(date)] Current users: $NEW_USERS" >> "$LOG_FILE"

# Check for new SUID files
find / -perm -4000 -type f -mtime -1 2>/dev/null | while read file; do
    echo "[$(date)] ALERT: New SUID file: $file" >> "$ALERT_FILE"
done

# Check for suspicious processes
SUSPICIOUS=$(ps aux | grep -E "(nc|netcat|ncat|python -m http.server|bash -i)" | grep -v grep)
if [ -n "$SUSPICIOUS" ]; then
    echo "[$(date)] ALERT: Suspicious processes found!" >> "$ALERT_FILE"
    echo "$SUSPICIOUS" >> "$ALERT_FILE"
fi

# Check for reverse shells
REVERSE=$(ss -tan | grep ESTAB | grep -v "127.0.0.1\|::1")
if [ -n "$REVERSE" ]; then
    echo "[$(date)] Current connections:" >> "$LOG_FILE"
    echo "$REVERSE" >> "$LOG_FILE"
fi

# Check service status
if command -v systemctl &> /dev/null; then
    FAILED_SERVICES=$(systemctl list-units --failed --no-legend)
    if [ -n "$FAILED_SERVICES" ]; then
        echo "[$(date)] ALERT: Failed services detected" >> "$ALERT_FILE"
        echo "$FAILED_SERVICES" >> "$ALERT_FILE"
    fi
fi

echo "[$(date)] Detection check completed" >> "$LOG_FILE"
```

### Windows Detection Script
```powershell
# detection_check.ps1
$LogFile = "C:\icdc_detection.log"
$AlertFile = "C:\icdc_alerts.log"

function Write-Log($Message, $IsAlert = $false) {
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $entry = "[$timestamp] $Message"
    
    if ($IsAlert) {
        Add-Content -Path $AlertFile -Value $entry
        Write-Host $entry -ForegroundColor Red
    } else {
        Add-Content -Path $LogFile -Value $entry
    }
}

Write-Log "Detection check started"

# Check for failed logins
$FailedLogins = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625; StartTime=(Get-Date).AddMinutes(-5)} -ErrorAction SilentlyContinue
if ($FailedLogins -and $FailedLogins.Count -gt 5) {
    Write-Log "ALERT: $($FailedLogins.Count) failed logins in last 5 minutes" $true
}

# Check for new users
$NewUsers = Get-LocalUser | Where-Object {$_.PasswordLastSet -gt (Get-Date).AddHours(-1)}
if ($NewUsers) {
    Write-Log "ALERT: New or modified users: $($NewUsers.Name -join ', ')" $true
}

# Check for suspicious processes
$SuspiciousProcs = Get-Process | Where-Object {$_.Name -match "nc|netcat|mimikatz"}
if ($SuspiciousProcs) {
    Write-Log "ALERT: Suspicious processes: $($SuspiciousProcs.Name -join ', ')" $true
}

# Check for new services
$NewServices = Get-WinEvent -FilterHashtable @{LogName='System'; ID=7045; StartTime=(Get-Date).AddHours(-1)} -ErrorAction SilentlyContinue
if ($NewServices) {
    Write-Log "ALERT: New services installed" $true
}

# Check for log clearing
$LogCleared = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=1102; StartTime=(Get-Date).AddHours(-1)} -ErrorAction SilentlyContinue
if ($LogCleared) {
    Write-Log "CRITICAL: Security log was cleared!" $true
}

Write-Log "Detection check completed"
```

---

## Alert Escalation Matrix

| Severity | Criteria | Response Time | Action |
|----------|----------|---------------|--------|
| CRITICAL | Log cleared, mass file encryption, admin compromise | Immediate | Full incident response |
| HIGH | New admin users, DCSync, Kerberoasting, new services | 5 minutes | Investigate and contain |
| MEDIUM | Failed logins (>10), suspicious processes, new connections | 15 minutes | Monitor and investigate |
| LOW | Single failed login, minor config changes | 30 minutes | Log and review |

---

## Daily Detection Checklist

- [ ] Review failed login attempts
- [ ] Check for new user accounts
- [ ] Verify service status
- [ ] Review network connections
- [ ] Check for new scheduled tasks/cron jobs
- [ ] Review file integrity on critical files
- [ ] Check for new SUID/SGID files
- [ ] Review application logs
- [ ] Check for log clearing events
- [ ] Verify admin group membership
