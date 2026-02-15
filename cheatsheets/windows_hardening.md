# Windows Hardening Cheatsheet - ICDC 2026

## Quick Hardening Checklist

### 1. Password & Account Security
```powershell
# Change Administrator password immediately
net user Administrator <STRONG_PASSWORD>

# List all local users
net user

# List all local groups
net localgroup

# Check for hidden/admin accounts
Get-LocalUser | Where-Object {$_.Enabled -eq $true}

# Disable unnecessary accounts (be careful!)
net user <username> /active:no

# Set password policy
net accounts /minpwlen:14 /maxpwage:30 /minpwage:1 /uniquepw:5
```

### 2. Windows Firewall Configuration
```powershell
# Enable firewall on all profiles
netsh advfirewall set allprofiles state on

# Set default inbound to block
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound

# Allow specific ports (example: RDP)
netsh advfirewall firewall add rule name="RDP" dir=in action=allow protocol=tcp localport=3389

# Allow specific program
netsh advfirewall firewall add rule name="MyApp" dir=in action=allow program="C:\path\to\app.exe"

# Block all inbound by default
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound

# View all rules
netsh advfirewall firewall show rule name=all

# Delete a rule
netsh advfirewall firewall delete rule name="RuleName"
```

### 3. Disable Unnecessary Services
```powershell
# List all running services
Get-Service | Where-Object {$_.Status -eq 'Running'}

# List automatic services
Get-Service | Where-Object {$_.StartType -eq 'Automatic'}

# Disable a service
Set-Service -Name "ServiceName" -StartupType Disabled
Stop-Service -Name "ServiceName"

# Common services to consider disabling (BE CAREFUL!)
# - Telnet (if installed)
# - FTP (if installed)
# - Unused print services
# - Unused remote services
```

### 4. Audit & Logging
```powershell
# Enable advanced auditing
auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable
auditpol /set /category:"Account Logon" /success:enable /failure:enable
auditpol /set /category:"Account Management" /success:enable /failure:enable
auditpol /set /category:"Object Access" /success:enable /failure:enable
auditpol /set /category:"Policy Change" /success:enable /failure:enable
auditpol /set /category:"Privilege Use" /success:enable /failure:enable
auditpol /set /category:"System" /success:enable /failure:enable

# View current audit policy
auditpol /get /category:*

# Check event logs
Get-EventLog -LogName Security -Newest 50
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 20
```

### 5. Registry Security Settings
```powershell
# Disable SMBv1 (CRITICAL!)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1" -Type DWORD -Value 0

# Enable UAC
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -Value 1

# Don't enumerate admin accounts on elevation
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI" -Name "EnumerateAdministrators" -Value 0

# Disable autorun
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -Value 255
```

### 6. RDP Security
```powershell
# Change RDP port (optional, security through obscurity)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "PortNumber" -Value 3389

# Require NLA (Network Level Authentication)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -Value 1

# Limit RDP to specific users
net localgroup "Remote Desktop Users" <username> /add

# Check RDP settings
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "PortNumber","UserAuthentication"
```

### 7. File & Permission Auditing
```powershell
# Check file permissions
icacls "C:\path\to\file"

# Set secure permissions
icacls "C:\path\to\file" /grant:r "Administrators:F" /inheritance:r

# Audit critical directories
auditpol /set /subcategory:"File System" /success:enable /failure:enable

# Enable auditing on specific folder
$path = "C:\ImportantFolder"
$auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule("Everyone", "Modify,ChangePermissions,TakeOwnership", "Success,Failure")
$acl = Get-Acl $path
$acl.AddAuditRule($auditRule)
Set-Acl $path $acl
```

### 8. Process & Network Monitoring
```powershell
# List all processes
Get-Process | Select-Object Name, Id, Path, Company

# List network connections
Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess

# Find process by port
Get-Process -Id (Get-NetTCPConnection -LocalPort <PORT>).OwningProcess

# List scheduled tasks
Get-ScheduledTask | Where-Object {$_.State -eq 'Ready'}

# List startup items
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location
```

### 9. Windows Defender (If Available)
```powershell
# Update signatures
Update-MpSignature

# Quick scan
Start-MpScan -ScanType QuickScan

# Full scan
Start-MpScan -ScanType FullScan

# Check status
Get-MpComputerStatus

# Add exclusion (if needed for competition)
Add-MpPreference -ExclusionPath "C:\Path\To\Exclude"
```

### 10. Critical File Locations to Monitor

```
# Startup folders
C:\Users\<username>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup
C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp

# Registry run keys
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce
HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce

# Scheduled tasks
C:\Windows\System32\Tasks

# Service executables
C:\Windows\System32\svchost.exe (legitimate)
Watch for services pointing to unusual locations

# WMI persistence
Get-WmiObject -Class __EventFilter
Get-WmiObject -Class __EventConsumer
Get-WmiObject -Class __FilterToConsumerBinding
```

---

## Event IDs to Monitor

| Event ID | Description | Action |
|----------|-------------|--------|
| 4624 | Successful logon | Monitor for unusual accounts/times |
| 4625 | Failed logon | Alert on multiple failures |
| 4634 | Account logoff | Track session duration |
| 4648 | Explicit credential logon | Watch for pass-the-hash |
| 4672 | Special privileges assigned | Monitor admin logons |
| 4688 | Process creation | Track new processes |
| 4697 | Service installed | Check for malicious services |
| 4698 | Scheduled task created | Monitor for persistence |
| 4720 | User account created | Verify legitimate creation |
| 4728 | Member added to security group | Check privilege escalation |
| 4732 | Member added to local group | Monitor admin group changes |
| 4768 | Kerberos TGT requested | Watch for Kerberoasting |
| 4769 | Kerberos service ticket requested | Monitor for unusual SPNs |
| 4771 | Kerberos pre-auth failed | Failed authentication attempts |
| 4776 | NTLM authentication | Monitor for NTLM relay |
| 7045 | Service installed (System log) | Check new services |
| 1102 | Audit log cleared | CRITICAL - possible attack |

---

## Quick Commands Reference

```powershell
# System info
systeminfo

# List users
net user
net localgroup administrators

# Network config
ipconfig /all
netstat -ano

# Running processes
tasklist /v

# Services
sc query

# Firewall status
netsh advfirewall show allprofiles

# Check patches
wmic qfe get HotFixID,InstalledOn

# Recent files
dir /od /s C:\Users\Administrator\Desktop

# Check for PSExec
Get-ChildItem -Path C:\Windows -Filter PsExec*.exe -Recurse -ErrorAction SilentlyContinue
```

---

## Red Team Indicators on Windows

### Suspicious Processes
- `cmd.exe` or `powershell.exe` spawning from unusual parents
- `wscript.exe`, `cscript.exe`, `mshta.exe` executing scripts
- `regsvr32.exe`, `rundll32.exe` with network connections
- `certutil.exe` downloading files
- `bitsadmin.exe` transferring files

### Suspicious Network Connections
- Outbound connections on unusual ports
- Connections to known C2 IPs
- Beaconing patterns (regular intervals)

### Suspicious Files
- Files in `C:\Windows\Temp` or `C:\Users\Public`
- Executables in user profile directories
- Scripts with encoded commands

---

## Emergency Response Commands

```powershell
# Disable a compromised account
net user <username> /active:no

# Kill a malicious process
Stop-Process -Id <PID> -Force

# Block an IP at firewall
netsh advfirewall firewall add rule name="Block_IP" dir=in action=block remoteip=<IP>

# Disable RDP temporarily (if under attack)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 1

# Export security log for analysis
wevtutil epl Security C:\security_log.evtx
```
