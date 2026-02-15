# ICDC 2026 - Windows Service Guard
# Ensures critical services remain running and auto-restarts them if they stop
# Run as Administrator

param(
    [int]$CheckInterval = 10,  # Seconds between checks
    [string]$LogPath = "C:\service_guard.log"
)

# Critical services for ICDC 2026 scenario
$CriticalServices = @(
    # Windows core services
    "RpcSs",           # Remote Procedure Call
    "DcomLaunch",      # DCOM Server Process Launcher
    "PlugPlay",        # Plug and Play
    "Power",           # Power
    "LanmanServer",    # Server (for file sharing)
    "LanmanWorkstation", # Workstation
    "Dnscache",        # DNS Client
    "NlaSvc",          # Network Location Awareness
    "netlogon",        # Netlogon (for AD)
    "NTDS",            # Active Directory Domain Services (if DC)
    "ADWS",            # Active Directory Web Services (if DC)
    "CertSvc",         # Active Directory Certificate Services (if CA)
    
    # Web services (adjust based on your scenario)
    "W3SVC",           # IIS
    "HTTP",            # HTTP Service
    
    # Remote access
    "TermService",     # Remote Desktop Services
    
    # Custom application services (add your specific services)
    # "YourCustomService"
)

# Service display names for logging
$ServiceDisplayNames = @{
    "RpcSs" = "Remote Procedure Call"
    "DcomLaunch" = "DCOM Server Process Launcher"
    "PlugPlay" = "Plug and Play"
    "Power" = "Power"
    "LanmanServer" = "Server"
    "LanmanWorkstation" = "Workstation"
    "Dnscache" = "DNS Client"
    "NlaSvc" = "Network Location Awareness"
    "netlogon" = "Netlogon"
    "NTDS" = "Active Directory Domain Services"
    "ADWS" = "Active Directory Web Services"
    "CertSvc" = "Active Directory Certificate Services"
    "W3SVC" = "World Wide Web Publishing Service"
    "HTTP" = "HTTP Service"
    "TermService" = "Remote Desktop Services"
}

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "[$timestamp] [$Level] $Message"
    
    $color = switch ($Level) {
        "ALERT" { "Red" }
        "WARNING" { "Yellow" }
        "SUCCESS" { "Green" }
        default { "White" }
    }
    
    Write-Host $logEntry -ForegroundColor $color
    Add-Content -Path $LogPath -Value $logEntry
}

function Test-ServiceStatus {
    param([string]$ServiceName)
    
    try {
        $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($service) {
            return @{
                Exists = $true
                Status = $service.Status
                StartType = $service.StartType
                DisplayName = $service.DisplayName
            }
        } else {
            return @{ Exists = $false }
        }
    } catch {
        return @{ Exists = $false; Error = $_.Exception.Message }
    }
}

function Start-ServiceSafe {
    param([string]$ServiceName)
    
    try {
        Write-Log "Attempting to start service: $ServiceName" "WARNING"
        Start-Service -Name $ServiceName -ErrorAction Stop
        
        # Wait and verify
        Start-Sleep -Seconds 2
        $service = Get-Service -Name $ServiceName
        
        if ($service.Status -eq 'Running') {
            Write-Log "Successfully started service: $ServiceName" "SUCCESS"
            return $true
        } else {
            Write-Log "Failed to start service: $ServiceName (Status: $($service.Status))" "ALERT"
            return $false
        }
    } catch {
        Write-Log "Error starting service $ServiceName : $_" "ALERT"
        return $false
    }
}

function Set-ServiceAutoStart {
    param([string]$ServiceName)
    
    try {
        $service = Get-Service -Name $ServiceName
        if ($service.StartType -ne 'Automatic') {
            Set-Service -Name $ServiceName -StartupType Automatic
            Write-Log "Set service $ServiceName to Automatic start" "INFO"
        }
    } catch {
        Write-Log "Failed to set $ServiceName to Automatic: $_" "WARNING"
    }
}

function Restart-ServiceSafe {
    param([string]$ServiceName)
    
    try {
        Write-Log "Attempting to restart service: $ServiceName" "WARNING"
        Restart-Service -Name $ServiceName -Force -ErrorAction Stop
        
        Start-Sleep -Seconds 3
        $service = Get-Service -Name $ServiceName
        
        if ($service.Status -eq 'Running') {
            Write-Log "Successfully restarted service: $ServiceName" "SUCCESS"
            return $true
        } else {
            Write-Log "Failed to restart service: $ServiceName" "ALERT"
            return $false
        }
    } catch {
        Write-Log "Error restarting service $ServiceName : $_" "ALERT"
        return $false
    }
}

function Check-ServiceDependencies {
    param([string]$ServiceName)
    
    try {
        $service = Get-WmiObject Win32_Service | Where-Object {$_.Name -eq $ServiceName}
        if ($service -and $service.DependentServices) {
            return $service.DependentServices
        }
    } catch {}
    return @()
}

function Test-NetworkConnectivity {
    param(
        [string]$Target,
        [int]$Port
    )
    
    try {
        $result = Test-NetConnection -ComputerName $Target -Port $Port -WarningAction SilentlyContinue
        return $result.TcpTestSucceeded
    } catch {
        return $false
    }
}

function Test-RequiredPorts {
    $RequiredPorts = @(
        @{Port = 3389; Name = "RDP"; Protocol = "TCP"},
        @{Port = 389; Name = "LDAP"; Protocol = "TCP"},
        @{Port = 636; Name = "LDAPS"; Protocol = "TCP"},
        @{Port = 80; Name = "HTTP"; Protocol = "TCP"},
        @{Port = 443; Name = "HTTPS"; Protocol = "TCP"},
        @{Port = 5000; Name = "Ticketing App"; Protocol = "TCP"}
    )
    
    $results = @()
    foreach ($portInfo in $RequiredPorts) {
        $listener = Get-NetTCPConnection -LocalPort $portInfo.Port -State Listen -ErrorAction SilentlyContinue
        $results += [PSCustomObject]@{
            Port = $portInfo.Port
            Name = $portInfo.Name
            Listening = [bool]$listener
        }
    }
    
    return $results
}

# Initialize
Write-Host "=== ICDC 2026 Windows Service Guard ===" -ForegroundColor Green
Write-Host "Monitoring critical services..." -ForegroundColor Yellow
Write-Host "Log file: $LogPath" -ForegroundColor Yellow
Write-Host "Check interval: $CheckInterval seconds" -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop`n" -ForegroundColor Cyan

# Create log file
"=== Service Guard Started at $(Get-Date) ===" | Out-File -FilePath $LogPath

# Initial service check and configuration
Write-Log "Performing initial service check..."
$serviceStatus = @{}

foreach ($serviceName in $CriticalServices) {
    $status = Test-ServiceStatus -ServiceName $serviceName
    $serviceStatus[$serviceName] = $status
    
    if ($status.Exists) {
        $displayName = if ($ServiceDisplayNames[$serviceName]) { $ServiceDisplayNames[$serviceName] } else { $serviceName }
        Write-Log "Service $displayName`: Status = $($status.Status), StartType = $($status.StartType)"
        
        # Ensure critical services are set to Automatic
        if ($status.Status -eq 'Running') {
            Set-ServiceAutoStart -ServiceName $serviceName
        }
    } else {
        Write-Log "Service $serviceName not found on this system" "WARNING"
    }
}

# Check required ports
Write-Log "Checking required ports..."
$portStatus = Test-RequiredPorts
foreach ($port in $portStatus) {
    if ($port.Listening) {
        Write-Log "Port $($port.Port) ($($port.Name)): LISTENING" "SUCCESS"
    } else {
        Write-Log "Port $($port.Port) ($($port.Name)): NOT LISTENING" "WARNING"
    }
}

Write-Log "Initial check complete. Starting monitoring loop..."

# Main monitoring loop
$consecutiveFailures = @{}

foreach ($service in $CriticalServices) {
    $consecutiveFailures[$service] = 0
}

try {
    while ($true) {
        foreach ($serviceName in $CriticalServices) {
            $status = Test-ServiceStatus -ServiceName $serviceName
            
            if (-not $status.Exists) {
                continue  # Skip services that don't exist on this system
            }
            
            $displayName = if ($ServiceDisplayNames[$serviceName]) { $ServiceDisplayNames[$serviceName] } else { $serviceName }
            
            switch ($status.Status) {
                'Running' {
                    if ($consecutiveFailures[$serviceName] -gt 0) {
                        Write-Log "Service $displayName is now running (recovered from failure)" "SUCCESS"
                        $consecutiveFailures[$serviceName] = 0
                    }
                }
                'Stopped' {
                    Write-Log "Service $displayName is STOPPED - Attempting to start..." "ALERT"
                    $started = Start-ServiceSafe -ServiceName $serviceName
                    
                    if (-not $started) {
                        $consecutiveFailures[$serviceName]++
                        
                        if ($consecutiveFailures[$serviceName] -ge 3) {
                            Write-Log "Service $displayName has failed to start 3 times - Manual intervention required!" "ALERT"
                        }
                    } else {
                        $consecutiveFailures[$serviceName] = 0
                    }
                }
                'Paused' {
                    Write-Log "Service $displayName is PAUSED - Attempting to resume..." "WARNING"
                    try {
                        Resume-Service -Name $serviceName
                        Write-Log "Service $displayName resumed" "SUCCESS"
                    } catch {
                        Write-Log "Failed to resume service $displayName : $_" "ALERT"
                    }
                }
                default {
                    Write-Log "Service $displayName has unexpected status: $($status.Status)" "WARNING"
                }
            }
            
            # Ensure service is set to Automatic
            if ($status.StartType -ne 'Automatic' -and $status.Exists) {
                Set-ServiceAutoStart -ServiceName $serviceName
            }
        }
        
        # Periodically check ports (every 6 iterations = ~1 minute)
        if ((Get-Random -Maximum 6) -eq 0) {
            $portStatus = Test-RequiredPorts
            $closedPorts = $portStatus | Where-Object {-not $_.Listening}
            
            if ($closedPorts) {
                foreach ($port in $closedPorts) {
                    Write-Log "Required port $($port.Port) ($($port.Name)) is not listening!" "ALERT"
                }
            }
        }
        
        Start-Sleep -Seconds $CheckInterval
    }
} catch {
    Write-Log "Service Guard stopped: $_" "WARNING"
}
