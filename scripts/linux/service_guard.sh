#!/bin/bash
# ICDC 2026 - Linux Service Guard
# Ensures critical services remain running
# Run as root

LOG_FILE="/var/log/icdc_service_guard.log"
PID_FILE="/var/run/icdc_service_guard.pid"

# Critical services for ICDC 2026
CRITICAL_SERVICES=("sshd" "httpd" "nginx" "frontend" "backend")

# Initialize
init() {
    touch "$LOG_FILE"
    chmod 640 "$LOG_FILE"
    echo "$$" > "$PID_FILE"
}

# Logging
log_info() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [INFO] $1" | tee -a "$LOG_FILE"
}

log_alert() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [ALERT] $1" | tee -a "$LOG_FILE"
}

log_success() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [SUCCESS] $1" | tee -a "$LOG_FILE"
}

# Check if service exists
check_service_exists() {
    local service=$1
    if systemctl list-unit-files 2>/dev/null | grep -q "^$service"; then
        return 0
    else
        return 1
    fi
}

# Check service status
check_service_status() {
    local service=$1
    
    if ! check_service_exists "$service"; then
        echo "not_exist"
        return
    fi
    
    if systemctl is-active --quiet "$service" 2>/dev/null; then
        echo "running"
    else
        echo "stopped"
    fi
}

# Start service
start_service() {
    local service=$1
    
    log_alert "Attempting to start service: $service"
    
    if systemctl start "$service" 2>/dev/null; then
        sleep 2
        
        if systemctl is-active --quiet "$service" 2>/dev/null; then
            log_success "Service $service started successfully"
            return 0
        else
            log_alert "Service $service failed to start"
            return 1
        fi
    else
        log_alert "Failed to start service $service"
        return 1
    fi
}

# Restart service
restart_service() {
    local service=$1
    
    log_alert "Attempting to restart service: $service"
    
    if systemctl restart "$service" 2>/dev/null; then
        sleep 3
        
        if systemctl is-active --quiet "$service" 2>/dev/null; then
            log_success "Service $service restarted successfully"
            return 0
        else
            log_alert "Service $service failed to restart"
            return 1
        fi
    else
        log_alert "Failed to restart service $service"
        return 1
    fi
}

# Enable service (set to auto-start)
enable_service() {
    local service=$1
    
    if systemctl is-enabled --quiet "$service" 2>/dev/null; then
        return 0
    fi
    
    log_info "Enabling service $service to auto-start"
    systemctl enable "$service" 2>/dev/null || true
}

# Check required ports
check_ports() {
    local required_ports=(22 80 443 5000)
    
    for port in "${required_ports[@]}"; do
        if ! ss -tulpn 2>/dev/null | grep -q ":$port "; then
            log_alert "Required port $port is not listening!"
        fi
    done
}

# Check service health (if applicable)
check_service_health() {
    local service=$1
    
    case $service in
        "frontend"|"backend")
            # Check HTTP endpoint
            if curl -s -o /dev/null -w "%{http_code}" http://localhost:5000/health 2>/dev/null | grep -q "200"; then
                return 0
            else
                return 1
            fi
            ;;
        "httpd"|"nginx")
            # Check if responding
            if curl -s -o /dev/null -w "%{http_code}" http://localhost/ 2>/dev/null | grep -q "200\|403"; then
                return 0
            else
                return 1
            fi
            ;;
        *)
            return 0
            ;;
    esac
}

# Main monitoring loop
main() {
    init
    
    log_info "=== ICDC 2026 Linux Service Guard Started ==="
    log_info "Log file: $LOG_FILE"
    log_info "Monitoring services: ${CRITICAL_SERVICES[*]}"
    log_info "Press Ctrl+C to stop"
    
    # Trap signals
    trap 'log_info "Service Guard stopped"; rm -f "$PID_FILE"; exit 0' INT TERM
    
    # Track consecutive failures
    declare -A failure_count
    for service in "${CRITICAL_SERVICES[@]}"; do
        failure_count[$service]=0
    done
    
    while true; do
        for service in "${CRITICAL_SERVICES[@]}"; do
            local status
            status=$(check_service_status "$service")
            
            case $status in
                "not_exist")
                    # Service doesn't exist on this system, skip
                    ;;
                "running")
                    # Service is running, check health
                    if ! check_service_health "$service"; then
                        log_alert "Service $service is running but not responding"
                        failure_count[$service]=$((failure_count[$service] + 1))
                        
                        if [ ${failure_count[$service]} -ge 3 ]; then
                            log_alert "Service $service has failed health check 3 times, restarting..."
                            restart_service "$service"
                            failure_count[$service]=0
                        fi
                    else
                        # Reset failure count on success
                        failure_count[$service]=0
                    fi
                    
                    # Ensure service is enabled
                    enable_service "$service"
                    ;;
                "stopped")
                    log_alert "Service $service is STOPPED"
                    failure_count[$service]=$((failure_count[$service] + 1))
                    
                    if start_service "$service"; then
                        failure_count[$service]=0
                    else
                        if [ ${failure_count[$service]} -ge 3 ]; then
                            log_alert "Service $service has failed to start 3 times - Manual intervention required!"
                        fi
                    fi
                    ;;
            esac
        done
        
        # Periodically check ports (every 6 iterations = ~1 minute)
        if (( RANDOM % 6 == 0 )); then
            check_ports
        fi
        
        sleep 10
    done
}

# Run main function
main "$@"
