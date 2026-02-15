# ICDC 2026 - Windows Continuous Monitoring Script
# Run as Administrator
# This script continuously monitors for suspicious activity

param(
    [int]$CheckInterval = 30,  # Seconds between checks
    [string]$LogPath = "C:\icdc_monitoring.log",
    [switch]$AlertOnSuspicious = $true
)

# Initialize
$script:BaselineProcesses = @()
$script:BaselineConnections = @()
$script:BaselineUsers = @()
$script:KnownGoodServices = @("lsass", "csrss", "svchost", "services", "winlogon", "explorer", "powershell", "cmd")
$script:SuspiciousProcesses = @("nc", "netcat", "ncat", "mimikatz", "mimilib", "pwdump", "gsecdump", "wce", "procdump", "psExec", "cain", "john", "hashcat", "hydra")

function Write-Log {
    param(
        [string]$Message,
        [string]$Level = "INFO"
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "[$timestamp] [$Level] $Message"
    Write-Host $logEntry -ForegroundColor $(if($Level -eq "ALERT"){"Red"}elseif($Level -eq "WARNING"){"Yellow"}else{"White"})
    Add-Content -Path $LogPath -Value $logEntry
}

function Initialize-Baseline {
    Write-Log "Initializing baseline..."
    
    # Capture baseline processes
    $script:BaselineProcesses = Get-Process | Select-Object Name, Id, Path, Company
    Write-Log "Captured $($script:BaselineProcesses.Count) baseline processes"
    
    # Capture baseline connections
    $script:BaselineConnections = Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
    Write-Log "Captured $($script:BaselineConnections.Count) baseline connections"
    
    # Capture baseline users
    $script:BaselineUsers = Get-LocalUser | Select-Object Name, Enabled, LastLogon
    Write-Log "Captured $($script:BaselineUsers.Count) baseline users"
    
    Write-Log "Baseline initialization complete"
}

function Check-NewProcesses {
    $currentProcesses = Get-Process | Select-Object Name, Id, Path, Company, StartTime
    $newProcesses = @()
    
    foreach ($proc in $currentProcesses) {
        if ($script:BaselineProcesses.Id -notcontains $proc.Id) {
            $newProcesses += $proc
        }
    }
    
    if ($newProcesses.Count -gt 0) {
        foreach ($proc in $newProcesses) {
            $isSuspicious = $false
            $suspiciousReason = ""
            
            # Check for suspicious process names
            foreach ($suspName in $script:SuspiciousProcesses) {
                if ($proc.Name -match $suspName) {
                    $isSuspicious = $true
                    $suspiciousReason = "Known malicious tool name"
                    break
                }
            }
            
            # Check for processes without company info
            if (-not $proc.Company -and $proc.Path) {
                $isSuspicious = $true
                $suspiciousReason = "No company information"
            }
            
            # Check for processes in temp directories
            if ($proc.Path -and ($proc.Path -like "*\Temp\*" -or $proc.Path -like "*\tmp\*" -or $proc.Path -like "*\Windows\Temp\*")) {
                $isSuspicious = $true
                $suspiciousReason = "Running from temp directory"
            }
            
            # Check for PowerShell/Command prompt with suspicious parent
            if (($proc.Name -eq "powershell" -or $proc.Name -eq "cmd") -and $proc.Path) {
                try {
                    $parent = Get-CimInstance Win32_Process | Where-Object {$_.ProcessId -eq $proc.Id} | Select-Object -ExpandProperty ParentProcessId
                    $parentProc = Get-Process -Id $parent -ErrorAction SilentlyContinue
                    if ($parentProc -and $parentProc.ProcessName -notin @("explorer", "powershell", "cmd")) {
                        $isSuspicious = $true
                        $suspiciousReason = "Unusual parent process: $($parentProc.ProcessName)"
                    }
                } catch {}
            }
            
            if ($isSuspicious) {
                Write-Log "ALERT: Suspicious new process detected - $($proc.Name) (PID: $($proc.Id)) - $suspiciousReason" "ALERT"
            } else {
                Write-Log "New process: $($proc.Name) (PID: $($proc.Id)) - Path: $($proc.Path)" "INFO"
            }
        }
    }
}

function Check-NetworkConnections {
    $currentConnections = Get-NetTCPConnection -State Established | Where-Object {$_.RemoteAddress -notmatch "^(127\.|::1|fe80)"}
    $newConnections = @()
    
    foreach ($conn in $currentConnections) {
        $isNew = $true
        foreach ($baseline in $script:BaselineConnections) {
            if ($conn.RemoteAddress -eq $baseline.RemoteAddress -and 
                $conn.RemotePort -eq $baseline.RemotePort -and
                $conn.OwningProcess -eq $baseline.OwningProcess) {
                $isNew = $false
                break
            }
        }
        if ($isNew) {
            $newConnections += $conn
        }
    }
    
    if ($newConnections.Count -gt 0) {
        foreach ($conn in $newConnections) {
            try {
                $process = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
                $procName = if ($process) { $process.ProcessName } else { "Unknown" }
                
                # Check for suspicious ports
                $suspiciousPorts = @(4444, 5555, 6666, 7777, 8888, 9999, 12345, 31337)
                if ($conn.RemotePort -in $suspiciousPorts) {
                    Write-Log "ALERT: Connection to suspicious port - $procName -> $($conn.RemoteAddress):$($conn.RemotePort)" "ALERT"
                } else {
                    Write-Log "New connection: $procName -> $($conn.RemoteAddress):$($conn.RemotePort)" "INFO"
                }
            } catch {
                Write-Log "New connection: PID $($conn.OwningProcess) -> $($conn.RemoteAddress):$($conn.RemotePort)" "INFO"
            }
        }
    }
}

function Check-FailedLogins {
    try {
        $failedLogins = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625; StartTime=(Get-Date).AddMinutes(-1)} -ErrorAction SilentlyContinue
        if ($failedLogins) {
            $grouped = $failedLogins | Group-Object {$_.Properties[5].Value}
            foreach ($group in $grouped) {
                if ($group.Count -gt 3) {
                    Write-Log "ALERT: Multiple failed logins for user '$($group.Name)' - Count: $($group.Count)" "ALERT"
                }
            }
        }
    } catch {}
}

function Check-PrivilegeEscalation {
    try {
        $privUseEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4672; StartTime=(Get-Date).AddMinutes(-1)} -ErrorAction SilentlyContinue
        if ($privUseEvents) {
            foreach ($event in $privUseEvents) {
                $username = $event.Properties[1].Value
                if ($username -notmatch "SYSTEM|NETWORK SERVICE|LOCAL SERVICE") {
                    Write-Log "ALERT: Privilege escalation detected - User: $username" "ALERT"
                }
            }
        }
    } catch {}
}

function Check-NewUsers {
    $currentUsers = Get-LocalUser | Select-Object Name, Enabled, PasswordLastSet
    
    foreach ($user in $currentUsers) {
        $baselineUser = $script:BaselineUsers | Where-Object {$_.Name -eq $user.Name}
        if (-not $baselineUser) {
            Write-Log "ALERT: New user account detected - $($user.Name)" "ALERT"
        } elseif ($user.Enabled -ne $baselineUser.Enabled) {
            $status = if ($user.Enabled) { "enabled" } else { "disabled" }
            Write-Log "ALERT: User account '$($user.Name)' has been $status" "ALERT"
        }
    }
}

function Check-AdminGroupChanges {
    try {
        $adminEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4732; StartTime=(Get-Date).AddMinutes(-1)} -ErrorAction SilentlyContinue
        if ($adminEvents) {
            foreach ($event in $adminEvents) {
                $groupName = $event.Properties[2].Value
                $memberName = $event.Properties[0].Value
                if ($groupName -match "Administrators|Admin") {
                    Write-Log "ALERT: User '$memberName' added to '$groupName' group" "ALERT"
                }
            }
        }
    } catch {}
}

function Check-ServiceChanges {
    try {
        $serviceEvents = Get-WinEvent -FilterHashtable @{LogName='System'; ID=7045; StartTime=(Get-Date).AddMinutes(-1)} -ErrorAction SilentlyContinue
        if ($serviceEvents) {
            foreach ($event in $serviceEvents) {
                $serviceName = $event.Properties[0].Value
                $imagePath = $event.Properties[1].Value
                Write-Log "ALERT: New service installed - Name: $serviceName, Path: $imagePath" "ALERT"
            }
        }
    } catch {}
}

function Check-ScheduledTaskChanges {
    try {
        $taskEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4698; StartTime=(Get-Date).AddMinutes(-1)} -ErrorAction SilentlyContinue
        if ($taskEvents) {
            foreach ($event in $taskEvents) {
                $taskName = $event.Properties[0].Value
                Write-Log "ALERT: New scheduled task created - $taskName" "ALERT"
            }
        }
    } catch {}
}

function Check-LogClearing {
    try {
        $logClearEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=1102; StartTime=(Get-Date).AddMinutes(-1)} -ErrorAction SilentlyContinue
        if ($logClearEvents) {
            foreach ($event in $logClearEvents) {
                $username = $event.Properties[0].Value
                Write-Log "CRITICAL: Security log cleared by $username" "ALERT"
            }
        }
    } catch {}
}

function Check-SuspiciousFiles {
    # Check for files in temp directories
    $tempDirs = @("C:\Windows\Temp", "C:\Users\*\AppData\Local\Temp")
    $suspiciousExtensions = @("*.exe", "*.dll", "*.ps1", "*.bat", "*.vbs", "*.js")
    
    foreach ($dir in $tempDirs) {
        foreach ($ext in $suspiciousExtensions) {
            $files = Get-ChildItem -Path $dir -Filter $ext -ErrorAction SilentlyContinue | Where-Object {$_.CreationTime -gt (Get-Date).AddMinutes(-5)}
            foreach ($file in $files) {
                Write-Log "WARNING: New suspicious file in temp directory - $($file.FullName)" "WARNING"
            }
        }
    }
}

function Check-PowerShellExecution {
    try {
        $psEvents = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; ID=4104; StartTime=(Get-Date).AddMinutes(-1)} -ErrorAction SilentlyContinue
        if ($psEvents) {
            foreach ($event in $psEvents) {
                $scriptBlock = $event.Message
                if ($scriptBlock -match "(Invoke-Expression|IEX|DownloadString|FromBase64String|Hidden|EncodedCommand|bypass)") {
                    Write-Log "ALERT: Suspicious PowerShell command executed" "ALERT"
                }
            }
        }
    } catch {}
}

# Main monitoring loop
Write-Host "=== ICDC 2026 Windows Monitor ===" -ForegroundColor Green
Write-Host "Log file: $LogPath" -ForegroundColor Yellow
Write-Host "Check interval: $CheckInterval seconds" -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop`n" -ForegroundColor Cyan

# Create log file
"=== ICDC 2026 Monitoring Started at $(Get-Date) ===" | Out-File -FilePath $LogPath

# Initialize baseline
Initialize-Baseline

# Main loop
try {
    while ($true) {
        Write-Log "--- Starting check cycle ---"
        
        Check-NewProcesses
        Check-NetworkConnections
        Check-FailedLogins
        Check-PrivilegeEscalation
        Check-NewUsers
        Check-AdminGroupChanges
        Check-ServiceChanges
        Check-ScheduledTaskChanges
        Check-LogClearing
        Check-SuspiciousFiles
        Check-PowerShellExecution
        
        Write-Log "--- Check cycle complete ---"
        Start-Sleep -Seconds $CheckInterval
    }
} catch {
    Write-Log "Monitor stopped: $_" "WARNING"
}
