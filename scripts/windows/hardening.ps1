# ICDC 2026 - Windows Hardening Script
# Run as Administrator
# WARNING: Test in your environment before competition!

param(
    [string]$NewAdminPassword = "",
    [switch]$EnableFirewall = $true,
    [switch]$ConfigureAuditing = $true,
    [switch]$DisableSMBv1 = $true,
    [switch]$SecureRDP = $true
)

Write-Host "=== ICDC 2026 Windows Hardening Script ===" -ForegroundColor Green
Write-Host "Starting hardening process..." -ForegroundColor Yellow

# Function to log actions
function Log-Action {
    param([string]$Message)
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Host "[$timestamp] $Message"
    Add-Content -Path "C:\hardening_log.txt" -Value "[$timestamp] $Message"
}

# Create log file
"=== ICDC 2026 Hardening Log - Started at $(Get-Date) ===" | Out-File -FilePath "C:\hardening_log.txt"

# 1. Change Administrator Password
if ($NewAdminPassword -ne "") {
    Log-Action "Changing Administrator password..."
    try {
        net user Administrator $NewAdminPassword
        Log-Action "Administrator password changed successfully"
    } catch {
        Log-Action "ERROR: Failed to change Administrator password - $_"
    }
} else {
    Log-Action "WARNING: No password provided. Please change Administrator password manually!"
}

# 2. Configure Windows Firewall
if ($EnableFirewall) {
    Log-Action "Configuring Windows Firewall..."
    try {
        # Enable firewall on all profiles
        netsh advfirewall set allprofiles state on
        
        # Set default inbound to block
        netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
        
        # Allow RDP (required for competition)
        netsh advfirewall firewall add rule name="RDP_Inbound" dir=in action=allow protocol=tcp localport=3389
        
        # Allow required ports based on scenario
        # LDAP/LDAPS (for AD)
        netsh advfirewall firewall add rule name="LDAP" dir=in action=allow protocol=tcp localport=389
        netsh advfirewall firewall add rule name="LDAPS" dir=in action=allow protocol=tcp localport=636
        
        # HTTP/HTTPS (for web services)
        netsh advfirewall firewall add rule name="HTTP" dir=in action=allow protocol=tcp localport=80
        netsh advfirewall firewall add rule name="HTTPS" dir=in action=allow protocol=tcp localport=443
        
        Log-Action "Firewall configured successfully"
    } catch {
        Log-Action "ERROR: Failed to configure firewall - $_"
    }
}

# 3. Configure Auditing
if ($ConfigureAuditing) {
    Log-Action "Configuring security auditing..."
    try {
        # Enable advanced auditing
        auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable
        auditpol /set /category:"Account Logon" /success:enable /failure:enable
        auditpol /set /category:"Account Management" /success:enable /failure:enable
        auditpol /set /category:"Object Access" /success:enable /failure:enable
        auditpol /set /category:"Policy Change" /success:enable /failure:enable
        auditpol /set /category:"Privilege Use" /success:enable /failure:enable
        auditpol /set /category:"System" /success:enable /failure:enable
        auditpol /set /category:"Detailed Tracking" /success:enable /failure:enable
        
        Log-Action "Auditing configured successfully"
    } catch {
        Log-Action "ERROR: Failed to configure auditing - $_"
    }
}

# 4. Disable SMBv1
if ($DisableSMBv1) {
    Log-Action "Disabling SMBv1..."
    try {
        # Disable SMBv1 server
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1" -Type DWORD -Value 0 -Force
        
        # Disable SMBv1 client
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" -Name "SMB1" -Type DWORD -Value 0 -Force
        
        # Disable SMBv1 driver
        Set-Service -Name "LanmanServer" -StartupType Automatic
        sc.exe config lanmanworkstation depend= bowser/mrxsmb20/nsi
        sc.exe config mrxsmb10 start= disabled
        
        Log-Action "SMBv1 disabled successfully"
    } catch {
        Log-Action "ERROR: Failed to disable SMBv1 - $_"
    }
}

# 5. Secure RDP
if ($SecureRDP) {
    Log-Action "Securing RDP..."
    try {
        # Require Network Level Authentication
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -Value 1 -Force
        
        # Set encryption level to high
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "MinEncryptionLevel" -Value 3 -Force
        
        # Disable RDP printer redirection
        Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" -Name "fDisableCdm" -Value 1 -Force
        
        Log-Action "RDP secured successfully"
    } catch {
        Log-Action "ERROR: Failed to secure RDP - $_"
    }
}

# 6. Registry Security Settings
Log-Action "Applying registry security settings..."
try {
    # Enable UAC
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -Value 1 -Force
    
    # Don't enumerate admin accounts on elevation
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI" -Name "EnumerateAdministrators" -Value 0 -Force
    
    # Disable autorun
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -Value 255 -Force
    
    # Enable Windows Defender SmartScreen (if available)
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -Value 1 -Force
    
    Log-Action "Registry security settings applied"
} catch {
    Log-Action "ERROR: Failed to apply registry settings - $_"
}

# 7. Check for and disable unnecessary services
Log-Action "Checking for unnecessary services..."
$servicesToDisable = @(
    "Telnet",
    "ftpsvc",
    "MSFTPUB",
    "SNMP",
    "SNMPTRAP"
)

foreach ($service in $servicesToDisable) {
    try {
        $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') {
            Log-Action "Disabling service: $service"
            Stop-Service -Name $service -Force -ErrorAction SilentlyContinue
            Set-Service -Name $service -StartupType Disabled -ErrorAction SilentlyContinue
        }
    } catch {
        # Service doesn't exist or can't be disabled
    }
}

# 8. Set secure password policy
Log-Action "Setting password policy..."
try {
    net accounts /minpwlen:14
    net accounts /maxpwage:30
    net accounts /minpwage:1
    net accounts /uniquepw:5
    net accounts /lockoutthreshold:5
    net accounts /lockoutduration:30
    net accounts /lockoutwindow:30
    Log-Action "Password policy set"
} catch {
    Log-Action "ERROR: Failed to set password policy - $_"
}

# 9. Audit critical files and directories
Log-Action "Configuring file auditing..."
try {
    # Enable auditing on critical directories
    $auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule("Everyone", "Modify,ChangePermissions,TakeOwnership", "ContainerInherit,ObjectInherit", "None", "Success,Failure")
    
    # Audit Windows directory
    $acl = Get-Acl "C:\Windows"
    $acl.AddAuditRule($auditRule)
    Set-Acl "C:\Windows" $acl
    
    # Audit System32 directory
    $acl = Get-Acl "C:\Windows\System32"
    $acl.AddAuditRule($auditRule)
    Set-Acl "C:\Windows\System32" $acl
    
    Log-Action "File auditing configured"
} catch {
    Log-Action "ERROR: Failed to configure file auditing - $_"
}

# 10. Check for common persistence mechanisms
Log-Action "Checking for persistence mechanisms..."
try {
    # Check run keys
    $runKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    
    foreach ($key in $runKeys) {
        if (Test-Path $key) {
            $values = Get-ItemProperty $key -ErrorAction SilentlyContinue
            if ($values) {
                Log-Action "Found run key entries in $key"
                $values.PSObject.Properties | Where-Object {$_.Name -notmatch "^PS"} | ForEach-Object {
                    Log-Action "  - $($_.Name): $($_.Value)"
                }
            }
        }
    }
    
    # Check scheduled tasks
    $tasks = Get-ScheduledTask | Where-Object {$_.State -eq 'Ready' -and $_.TaskPath -eq '\'}
    Log-Action "Found $($tasks.Count) scheduled tasks in root path"
    
    Log-Action "Persistence check completed"
} catch {
    Log-Action "ERROR: Failed to check persistence - $_"
}

# 11. Create monitoring script
Log-Action "Creating monitoring script..."
$monitorScript = @'
# ICDC 2026 - Quick Monitor Script
$logFile = "C:\monitor_log.txt"

function Write-Log($Message) {
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "[$timestamp] $Message" | Add-Content $logFile
}

# Check for new processes
$processes = Get-Process | Select-Object Name, Id, Path
Write-Log "Process check - Found $($processes.Count) processes"

# Check for network connections
$connections = Get-NetTCPConnection -State Established | Where-Object {$_.RemoteAddress -notmatch "^(127\.|::1)"}
Write-Log "Network check - Found $($connections.Count) external connections"

# Check for failed logins
$failedLogins = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 10 -ErrorAction SilentlyContinue
if ($failedLogins) {
    Write-Log "WARNING: Found $($failedLogins.Count) recent failed logins"
}

# Check for new users
$users = Get-LocalUser | Where-Object {$_.PasswordLastSet -gt (Get-Date).AddDays(-1)}
if ($users) {
    Write-Log "WARNING: Found recently modified user accounts: $($users.Name -join ', ')"
}

Write-Log "Monitor check completed"
'@

$monitorScript | Out-File -FilePath "C:\icdc_monitor.ps1" -Encoding UTF8
Log-Action "Monitoring script created at C:\icdc_monitor.ps1"

# 12. Create scheduled task for monitoring
try {
    $action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument "-ExecutionPolicy Bypass -File C:\icdc_monitor.ps1"
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 1)
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    
    Register-ScheduledTask -TaskName "ICDC_Monitor" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
    Log-Action "Monitoring scheduled task created"
} catch {
    Log-Action "ERROR: Failed to create monitoring task - $_"
}

Write-Host "`n=== Hardening Complete ===" -ForegroundColor Green
Write-Host "Log saved to: C:\hardening_log.txt" -ForegroundColor Yellow
Write-Host "`nNext steps:" -ForegroundColor Cyan
Write-Host "1. Review the hardening log for any errors" -ForegroundColor White
Write-Host "2. Verify all required services are still running" -ForegroundColor White
Write-Host "3. Test connectivity to required ports" -ForegroundColor White
Write-Host "4. Place Blue Flags in specified locations" -ForegroundColor White
Write-Host "5. Run C:\icdc_monitor.ps1 to start monitoring" -ForegroundColor White
