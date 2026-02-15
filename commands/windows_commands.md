# Windows Command Reference - ICDC 2026

## System Information
```powershell
# Basic system info
systeminfo
Get-ComputerInfo

# OS version
Get-WmiObject Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber

# Uptime
Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime

# Installed updates
Get-HotFix | Select-Object HotFixID, InstalledOn

# Running processes
Get-Process | Select-Object Name, Id, CPU, WorkingSet

# Services
Get-Service | Select-Object Name, Status, StartType
```

## User & Group Management
```powershell
# List local users
Get-LocalUser
net user

# List local groups
Get-LocalGroup
net localgroup

# List group members
net localgroup administrators
Get-LocalGroupMember -Group "Administrators"

# Add user
net user <username> <password> /add
New-LocalUser -Name <username> -Password (ConvertTo-SecureString -AsPlainText <password> -Force)

# Add to group
net localgroup administrators <username> /add
Add-LocalGroupMember -Group "Administrators" -Member <username>

# Domain users (if AD)
net user /domain
net group "Domain Admins" /domain
```

## Network Commands
```powershell
# IP configuration
ipconfig /all
Get-NetIPConfiguration

# Network connections
Get-NetTCPConnection
netstat -ano

# Routing table
Get-NetRoute
route print

# DNS
Get-DnsClientCache
Resolve-DnsName <hostname>
nslookup <hostname>

# Test connectivity
Test-NetConnection -ComputerName <host> -Port <port>
ping <host>

# Firewall
Get-NetFirewallRule
netsh advfirewall show allprofiles
```

## File Operations
```powershell
# List files
Get-ChildItem -Path <path> -Recurse
Get-ChildItem -Hidden

# Search files
Get-ChildItem -Path <path> -Recurse -Include *.txt
Select-String -Path <path> -Pattern "search_term"
findstr /s /i "search_term" *.txt

# File hashes
Get-FileHash -Path <file> -Algorithm SHA256
certutil -hashfile <file> SHA256

# Permissions
Get-Acl -Path <path>
icacls <path>

# Set permissions
Set-Acl -Path <path> -AclObject <acl>
icacls <path> /grant <user>:<permissions>
```

## Process Management
```powershell
# List processes
Get-Process
tasklist /v

# Kill process
Stop-Process -Id <PID> -Force
taskkill /PID <PID> /F
taskkill /IM <process_name> /F

# Process details
Get-Process -Id <PID> | Select-Object *
Get-WmiObject Win32_Process -Filter "ProcessId = <PID>"

# Process tree
Get-CimInstance Win32_Process | Select-Object Name, ProcessId, ParentProcessId
```

## Service Management
```powershell
# List services
Get-Service
sc query

# Service status
Get-Service -Name <service>
sc query <service>

# Start/Stop/Restart
Start-Service -Name <service>
Stop-Service -Name <service> -Force
Restart-Service -Name <service>
sc start <service>
sc stop <service>

# Set startup type
Set-Service -Name <service> -StartupType Automatic
sc config <service> start= auto
```

## Event Logs
```powershell
# List logs
Get-WinEvent -ListLog *
wevtutil el

# Read events
Get-WinEvent -LogName Security -MaxEvents 50
wevtutil qe Security /c:50 /f:text

# Filter events
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625}
Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=(Get-Date).AddHours(-1)}

# Export logs
Get-WinEvent -LogName Security | Export-Csv C:\security.csv
wevtutil epl Security C:\Security.evtx

# Clear log (DON'T DO THIS IN COMPETITION!)
Clear-EventLog -LogName Security  # AUDIT EVENT!
```

## Registry
```powershell
# Read key
Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"

# Write key
Set-ItemProperty -Path "HKLM:\..." -Name "KeyName" -Value "Value"
reg add "HKLM\..." /v KeyName /t REG_SZ /d "Value" /f

# Delete key
Remove-ItemProperty -Path "HKLM:\..." -Name "KeyName"
reg delete "HKLM\..." /v KeyName /f
```

## Scheduled Tasks
```powershell
# List tasks
Get-ScheduledTask
schtasks /query

# Task details
Get-ScheduledTask -TaskName <name> | Get-ScheduledTaskInfo

# Create task
New-ScheduledTask -Action <action> -Trigger <trigger> -Settings <settings>
schtasks /create /tn <name> /tr <command> /sc <schedule>

# Delete task
Unregister-ScheduledTask -TaskName <name> -Confirm:$false
schtasks /delete /tn <name> /f
```

## Active Directory
```powershell
# Import module
Import-Module ActiveDirectory

# Domain info
Get-ADDomain
Get-ADForest
Get-ADDomainController

# Users
Get-ADUser -Filter *
Get-ADUser -Identity <username>
New-ADUser -Name <username>
Disable-ADAccount -Identity <username>
Remove-ADUser -Identity <username>

# Groups
Get-ADGroup -Filter *
Get-ADGroupMember -Identity <group>
Add-ADGroupMember -Identity <group> -Members <user>
Remove-ADGroupMember -Identity <group> -Members <user>

# Computers
Get-ADComputer -Filter *
```

## Compression & Archives
```powershell
# Create zip
Compress-Archive -Path <path> -DestinationPath <zipfile>

# Extract zip
Expand-Archive -Path <zipfile> -DestinationPath <path>

# Using .NET
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(<source>, <zipfile>)
```
