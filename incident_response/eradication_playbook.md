# Eradication Playbook - ICDC 2026

## Purpose
This playbook guides you through completely removing threats from your systems.

**WARNING**: Only proceed with eradication after containment is complete and evidence is preserved.

---

## Pre-Eradication Checklist

- [ ] Incident is contained
- [ ] Evidence has been preserved
- [ ] Root cause is identified
- [ ] Backup is available (if needed)
- [ ] Team is ready for potential service disruption

---

## Malware Eradication

### Identify Malware Components

```bash
# Linux - Find all related files
find / -name "*<malware_name>*" 2>/dev/null
find / -type f -newer /tmp/malware_timestamp 2>/dev/null

# Check file hashes
find / -type f -exec md5sum {} \; 2>/dev/null | grep -f known_bad_hashes.txt

# Check for packed/encrypted files
find /tmp /var/tmp -type f -exec file {} \; | grep -E "executable|ELF"
```

```powershell
# Windows - Find all related files
Get-ChildItem -Path C:\ -Recurse -Filter "*<malware_name>*" -ErrorAction SilentlyContinue
Get-ChildItem -Path C:\ -Recurse -Include *.exe,*.dll -ErrorAction SilentlyContinue | Get-FileHash | Where-Object {$_.Hash -in $KnownBadHashes}
```

### Remove Malware Files

```bash
# Linux
# Stop the malware first!
killall <malware_process>

# Remove executable
rm -f /path/to/malware
rm -f /tmp/malware*
rm -f /var/tmp/malware*

# Remove dropped files
rm -rf /path/to/malware_directory

# Clear temp directories of suspicious files
find /tmp -type f -mtime -1 -exec rm -f {} \;
find /var/tmp -type f -mtime -1 -exec rm -f {} \;
```

```powershell
# Windows
# Stop the malware first!
Stop-Process -Name <malware_process> -Force

# Remove files
Remove-Item -Path "C:\path\to\malware" -Force -Recurse
Remove-Item -Path "C:\Windows\Temp\malware*" -Force

# Clear temp directories
Remove-Item -Path "$env:TEMP\*" -Force -Recurse -ErrorAction SilentlyContinue
Remove-Item -Path "C:\Windows\Temp\*" -Force -Recurse -ErrorAction SilentlyContinue
```

---

## Backdoor Eradication

### Web Shells

```bash
# Linux - Find web shells
find /var/www -type f -name "*.php" -exec grep -l "eval\|system\|exec\|shell_exec\|passthru\|base64_decode" {} \;
find /var/www -type f -name "*.jsp" -exec grep -l "Runtime.getRuntime\|ProcessBuilder" {} \;
find /var/www -type f -name "*.asp" -exec grep -l "CreateObject\|WScript.Shell" {} \;

# Check for recently modified web files
find /var/www -type f -mtime -1

# Remove web shells
rm -f /var/www/html/suspicious_file.php
```

### Reverse Shells

```bash
# Linux - Find and kill
ps aux | grep -E "nc|netcat|ncat|bash -i|python -c.*socket|perl.*socket"
killall nc netcat ncat

# Check for listening backdoors
ss -tulpn | grep -v "127.0.0.1\|::1"
```

### Rootkits

```bash
# Linux - Use rkhunter if available
rkhunter --check --sk

# Check for hidden processes
ps aux | wc -l
ls /proc | grep -E "^[0-9]+$" | wc -l

# Check for hidden files
ls -la /tmp /var/tmp /dev/shm

# Check for kernel modules
lsmod | grep -i suspicious
```

---

## Persistence Eradication

### Cron Jobs

```bash
# Linux - Clean all cron
for user in $(cut -f1 -d: /etc/passwd); do
    crontab -u $user -r 2>/dev/null
done

# Remove system cron files
rm -f /etc/cron.d/suspicious_file
rm -f /etc/cron.hourly/suspicious_script
rm -f /etc/cron.daily/suspicious_script
rm -f /etc/cron.weekly/suspicious_script
rm -f /etc/cron.monthly/suspicious_script

# Verify
ls -la /etc/cron*
```

### Systemd Services

```bash
# Linux - Remove malicious services
systemctl stop <malicious_service>
systemctl disable <malicious_service>
systemctl mask <malicious_service>
rm /etc/systemd/system/<malicious_service>.service
systemctl daemon-reload

# Check for user services
find /home -name "*.service" -type f
find /root -name "*.service" -type f
```

### Registry Persistence (Windows)

```powershell
# Clean run keys
$RunKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)

foreach ($key in $RunKeys) {
    if (Test-Path $key) {
        $values = Get-ItemProperty $key
        $values.PSObject.Properties | Where-Object {$_.Name -notmatch "^PS"} | ForEach-Object {
            Write-Host "Found: $($_.Name) = $($_.Value)"
            # Remove suspicious entries
            # Remove-ItemProperty -Path $key -Name $_.Name
        }
    }
}

# Clean Winlogon
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name "Shell" -Value "explorer.exe"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name "Userinit" -Value "C:\Windows\system32\userinit.exe,"

# Clean IFEO
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\" | Get-ItemProperty | Where-Object {$_.Debugger -ne $null} | Remove-Item -Recurse
```

### Scheduled Tasks (Windows)

```powershell
# List and remove all suspicious tasks
Get-ScheduledTask | Where-Object {$_.Author -notmatch "Microsoft|Adobe|Google" -or $_.TaskPath -ne "\"} | ForEach-Object {
    Write-Host "Suspicious task: $($_.TaskName)"
    # Uncomment to remove:
    # Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false
}

# Check for tasks in unusual locations
Get-ChildItem -Path "C:\Windows\System32\Tasks" -Recurse | Where-Object {$_.LastWriteTime -gt (Get-Date).AddDays(-1)}
```

### SSH Keys

```bash
# Linux - Clean all authorized_keys
find /home -name "authorized_keys" -exec cat {} \;
find /root/.ssh -name "authorized_keys" -exec cat {} \;

# Remove all keys (be careful!)
find /home -name "authorized_keys" -exec rm -f {} \;
rm -f /root/.ssh/authorized_keys

# Check for known_hosts poisoning
cat /home/*/.ssh/known_hosts
cat /root/.ssh/known_hosts
```

### WMI Persistence (Windows)

```powershell
# Check for WMI event subscriptions
Get-WmiObject -Class __EventFilter
Get-WmiObject -Class __EventConsumer
Get-WmiObject -Class __FilterToConsumerBinding

# Remove malicious subscriptions
# BE CAREFUL - don't remove legitimate ones!
Get-WmiObject -Class __EventFilter -Filter "Name like '%malicious%'" | Remove-WmiObject
Get-WmiObject -Class __EventConsumer -Filter "Name like '%malicious%'" | Remove-WmiObject
```

---

## Account Eradication

### Remove Malicious Accounts

```bash
# Linux
userdel -r <malicious_user>  # Remove user and home directory
groupdel <malicious_group>

# Check for backdoor users
awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd
```

```powershell
# Windows
Remove-ADUser -Identity <malicious_user> -Confirm:$false
Remove-LocalUser -Name <malicious_user>

# Check for backdoor admins
net localgroup administrators
Get-ADGroupMember -Identity "Domain Admins"
```

### Reset Compromised Passwords

```bash
# Linux - Reset all non-system passwords
for user in $(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd); do
    echo "$user:NewSecurePassword123!" | chpasswd
done
```

```powershell
# Windows - Reset all admin passwords
$Admins = Get-ADGroupMember -Identity "Domain Admins" | Where-Object {$_.objectClass -eq "user"}
foreach ($admin in $Admins) {
    Set-ADAccountPassword -Identity $admin.SamAccountName -Reset -NewPassword (ConvertTo-SecureString -AsPlainText "TempPassword123!" -Force)
    Set-ADUser -Identity $admin.SamAccountName -ChangePasswordAtLogon $true
}
```

---

## AD Eradication (Critical!)

### Reset KRBTGT Password (Golden Ticket Defense)

```powershell
# WARNING: This will invalidate ALL Kerberos tickets!
# Only do this if you suspect Golden Ticket attack

# Reset twice (required for full effect)
# First reset
Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (ConvertTo-SecureString -AsPlainText "TempPassword1!" -Force)

# Wait for replication (10 minutes minimum)
Start-Sleep -Seconds 600

# Second reset
Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (ConvertTo-SecureString -AsPlainText "TempPassword2!" -Force)

# All users will need to re-authenticate
```

### Remove DCSync Rights

```powershell
# Find and remove unauthorized replication rights
$domain = (Get-ADDomain).DistinguishedName
$acl = Get-Acl "AD:\$domain"

# Review and remove suspicious ACEs
# BE CAREFUL - don't break replication!
```

### Clean Up SID History

```powershell
# Find accounts with SID History
Get-ADUser -Filter * -Properties SIDHistory | Where-Object {$_.SIDHistory -ne $null}

# Remove SID History (DANGEROUS - test first!)
# Set-ADUser -Identity <user> -Clear SIDHistory
```

---

## Service Restoration

### Verify Service Integrity

```bash
# Linux - Check service files
rpm -V <package_name>  # Verify package integrity
dpkg -V <package_name>

# Check for modified binaries
find /usr/bin /usr/sbin -type f -mtime -1
```

```powershell
# Windows - Check system files
sfc /scannow
Dism /Online /Cleanup-Image /RestoreHealth

# Check service binaries
Get-WmiObject Win32_Service | Where-Object {$_.PathName -ne $null} | ForEach-Object {
    $path = $_.PathName -replace '"', '' -replace ' .*$', ''
    if (Test-Path $path) {
        Get-FileHash $path
    }
}
```

### Reinstall Compromised Services

```bash
# Linux - Reinstall packages
yum reinstall <package>
apt-get install --reinstall <package>

# Restore from backup if needed
cp /backup/config.conf /etc/service/config.conf
```

```powershell
# Windows - Reinstall Windows features
Install-WindowsFeature -Name <feature> -IncludeAllSubFeature

# Restore service from backup
sc.exe create <service> binPath= "C:\path\to\service.exe"
```

---

## Verification

### Verify Eradication

```bash
# Linux - Check for malware
find / -name "*<malware>*" 2>/dev/null
ps aux | grep <malware>

# Check persistence
crontab -l
ls -la /etc/cron*
systemctl list-units --type=service --state=running

# Check accounts
id <malicious_user>  # Should fail
```

```powershell
# Windows - Check for malware
Get-Process | Where-Object {$_.Name -like "*<malware>*"}
Get-ChildItem -Path C:\ -Recurse -Filter "*<malware>*" -ErrorAction SilentlyContinue

# Check persistence
Get-ScheduledTask | Where-Object {$_.TaskName -like "*<malware>*"}
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"

# Check accounts
Get-ADUser -Identity <malicious_user>  # Should fail
```

### System Integrity Check

```bash
# Linux
rkhunter --check --sk  # If available
chkrootkit  # If available

# Check for modified system files
rpm -Va  # RHEL/CentOS
dpkg -V  # Debian/Ubuntu
```

---

## Post-Eradication

### Restore from Backup (If Needed)

```bash
# Linux
tar xzvf backup.tar.gz -C /
rsync -av backup/ /etc/
```

### Reapply Hardening

After eradication, reapply all hardening measures:
1. Change all passwords
2. Reconfigure firewall
3. Re-enable monitoring
4. Verify all services

### Monitor for Re-infection

```bash
# Set up enhanced monitoring
# Watch for same indicators
# Check logs frequently
```

---

## Documentation

Document everything:
- What was removed
- When it was removed
- How it was removed
- Any service disruptions
- Lessons learned
