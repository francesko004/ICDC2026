#!/bin/bash
# ICDC 2026 - Linux Continuous Monitoring Script
# Run as root

LOG_FILE="/var/log/icdc_monitoring.log"
ALERT_FILE="/var/log/icdc_alerts.log"
PID_FILE="/var/run/icdc_monitor.pid"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Initialize
init() {
    touch "$LOG_FILE" "$ALERT_FILE"
    chmod 640 "$LOG_FILE" "$ALERT_FILE"
    echo "$$" > "$PID_FILE"
}

# Logging functions
log_info() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [INFO] $1" | tee -a "$LOG_FILE"
}

log_alert() {
    echo -e "${RED}[$(date '+%Y-%m-%d %H:%M:%S')] [ALERT] $1${NC}" | tee -a "$ALERT_FILE"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [ALERT] $1" >> "$LOG_FILE"
}

log_warning() {
    echo -e "${YELLOW}[$(date '+%Y-%m-%d %H:%M:%S')] [WARNING] $1${NC}" | tee -a "$LOG_FILE"
}

# Check for failed SSH logins
check_failed_logins() {
    local failed_count
    failed_count=$(grep -c "Failed password" /var/log/secure 2>/dev/null || echo 0)
    
    if [ "$failed_count" -gt 0 ]; then
        local recent_failed
        recent_failed=$(grep "Failed password" /var/log/secure 2>/dev/null | tail -5)
        log_alert "Found $failed_count failed login attempts"
        echo "$recent_failed" >> "$ALERT_FILE"
        
        # Check for brute force (same IP, multiple failures)
        local brute_ips
        brute_ips=$(grep "Failed password" /var/log/secure 2>/dev/null | awk '{print $11}' | sort | uniq -c | sort -nr | head -5)
        if [ -n "$brute_ips" ]; then
            log_alert "Possible brute force attacks from:"
            echo "$brute_ips" >> "$ALERT_FILE"
        fi
    fi
}

# Check for successful logins
check_successful_logins() {
    local recent_logins
    recent_logins=$(grep "Accepted password" /var/log/secure 2>/dev/null | tail -5)
    
    if [ -n "$recent_logins" ]; then
        log_info "Recent successful logins:"
        echo "$recent_logins" | while read line; do
            log_info "  $line"
        done
    fi
}

# Check for new users
check_new_users() {
    local current_users
    current_users=$(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd | sort)
    
    if [ -f /tmp/last_users.txt ]; then
        local new_users
        new_users=$(comm -13 /tmp/last_users.txt <(echo "$current_users"))
        if [ -n "$new_users" ]; then
            log_alert "New user accounts detected: $new_users"
        fi
    fi
    
    echo "$current_users" > /tmp/last_users.txt
}

# Check for new SUID files
check_suid_files() {
    local current_suid
    current_suid=$(find / -perm -4000 -type f 2>/dev/null | sort)
    
    if [ -f /tmp/last_suid.txt ]; then
        local new_suid
        new_suid=$(comm -13 /tmp/last_suid.txt <(echo "$current_suid"))
        if [ -n "$new_suid" ]; then
            log_alert "New SUID files detected:"
            echo "$new_suid" | while read file; do
                log_alert "  $file"
            done
        fi
    fi
    
    echo "$current_suid" > /tmp/last_suid.txt
}

# Check for suspicious processes
check_suspicious_processes() {
    local suspicious
    suspicious=$(ps aux | grep -E "(nc|netcat|ncat|python -m http.server|bash -i|perl.*socket|ruby.*socket)" | grep -v grep)
    
    if [ -n "$suspicious" ]; then
        log_alert "Suspicious processes detected:"
        echo "$suspicious" | while read line; do
            log_alert "  $line"
        done
    fi
}

# Check network connections
check_network_connections() {
    local established
    established=$(ss -tan state established | grep -v "127.0.0.1\|::1")
    
    if [ -n "$established" ]; then
        log_info "Current established connections:"
        echo "$established" | head -10 | while read line; do
            log_info "  $line"
        done
    fi
}

# Check for reverse shells
check_reverse_shells() {
    # Look for common reverse shell patterns
    local reverse_shells
    reverse_shells=$(ss -tulpn 2>/dev/null | grep -E ":(4444|5555|6666|7777|8888|9999|12345|31337)")
    
    if [ -n "$reverse_shells" ]; then
        log_alert "Possible reverse shell ports detected:"
        echo "$reverse_shells" | while read line; do
            log_alert "  $line"
        done
    fi
}

# Check cron jobs
check_cron_jobs() {
    if [ -f /tmp/last_cron.txt ]; then
        local current_cron
        current_cron=$(cat /etc/crontab 2>/dev/null; ls -la /etc/cron.* 2>/dev/null; cat /etc/cron.d/* 2>/dev/null)
        local last_cron
        last_cron=$(cat /tmp/last_cron.txt)
        
        if [ "$current_cron" != "$last_cron" ]; then
            log_alert "Cron configuration has changed!"
        fi
    fi
    
    cat /etc/crontab 2>/dev/null; ls -la /etc/cron.* 2>/dev/null; cat /etc/cron.d/* 2>/dev/null > /tmp/last_cron.txt
}

# Check for recently modified files
check_recent_files() {
    local recent_files
    recent_files=$(find /etc /var/www /home -type f -mtime -1 2>/dev/null | head -20)
    
    if [ -n "$recent_files" ]; then
        log_warning "Recently modified files:"
        echo "$recent_files" | while read file; do
            log_warning "  $file"
        done
    fi
}

# Check service status
check_services() {
    local failed_services
    failed_services=$(systemctl list-units --failed --no-legend --no-pager 2>/dev/null)
    
    if [ -n "$failed_services" ]; then
        log_alert "Failed services detected:"
        echo "$failed_services" | while read line; do
            log_alert "  $line"
        done
    fi
    
    # Check critical services
    local critical_services=("sshd" "httpd" "nginx" "frontend" "backend")
    for service in "${critical_services[@]}"; do
        if systemctl list-unit-files | grep -q "^$service"; then
            if ! systemctl is-active --quiet "$service" 2>/dev/null; then
                log_alert "Critical service $service is not running!"
            fi
        fi
    done
}

# Check for log clearing
check_log_clearing() {
    local log_size
    log_size=$(stat -c%s /var/log/secure 2>/dev/null || echo 0)
    
    if [ -f /tmp/last_log_size.txt ]; then
        local last_size
        last_size=$(cat /tmp/last_log_size.txt)
        if [ "$log_size" -lt "$last_size" ]; then
            log_alert "Security log may have been cleared! (size decreased from $last_size to $log_size)"
        fi
    fi
    
    echo "$log_size" > /tmp/last_log_size.txt
}

# Check for large files (possible exfiltration)
check_large_files() {
    local large_files
    large_files=$(find /tmp /var/tmp -type f -size +100M 2>/dev/null)
    
    if [ -n "$large_files" ]; then
        log_warning "Large files found in temp directories:"
        echo "$large_files" | while read file; do
            log_warning "  $file ($(stat -c%s "$file" 2>/dev/null | numfmt --to=iec))"
        done
    fi
}

# Main monitoring loop
main() {
    init
    
    log_info "=== ICDC 2026 Linux Monitor Started ==="
    log_info "Log file: $LOG_FILE"
    log_info "Alert file: $ALERT_FILE"
    log_info "Press Ctrl+C to stop"
    
    # Trap signals
    trap 'log_info "Monitor stopped"; rm -f "$PID_FILE"; exit 0' INT TERM
    
    while true; do
        log_info "--- Starting check cycle ---"
        
        check_failed_logins
        check_successful_logins
        check_new_users
        check_suid_files
        check_suspicious_processes
        check_network_connections
        check_reverse_shells
        check_cron_jobs
        check_recent_files
        check_services
        check_log_clearing
        check_large_files
        
        log_info "--- Check cycle complete ---"
        sleep 30
    done
}

# Run main function
main "$@"
