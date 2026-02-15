#!/bin/bash
# ICDC 2026 - Linux Hardening Script
# Run as root
# WARNING: Test in your environment before competition!

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Log file
LOG_FILE="/var/log/icdc_hardening.log"

# Function to log messages
log_msg() {
    local level=$1
    local message=$2
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo -e "${timestamp} [${level}] ${message}" | tee -a "$LOG_FILE"
}

# Function to check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo "This script must be run as root"
        exit 1
    fi
}

# Initialize log
echo "=== ICDC 2026 Linux Hardening Log - Started at $(date) ===" > "$LOG_FILE"

echo -e "${GREEN}=== ICDC 2026 Linux Hardening Script ===${NC}"
log_msg "INFO" "Starting hardening process..."

check_root

# 1. System Updates
log_msg "INFO" "Updating system packages..."
if command -v yum &> /dev/null; then
    yum update -y 2>&1 | tee -a "$LOG_FILE"
    yum upgrade -y 2>&1 | tee -a "$LOG_FILE"
elif command -v apt &> /dev/null; then
    apt update -y 2>&1 | tee -a "$LOG_FILE"
    apt upgrade -y 2>&1 | tee -a "$LOG_FILE"
else
    log_msg "WARNING" "No package manager found (yum/apt)"
fi

# 2. Configure Password Policies
log_msg "INFO" "Configuring password policies..."
if [ -f /etc/security/pwquality.conf ]; then
    cat > /etc/security/pwquality.conf << 'EOF'
minlen = 14
minclass = 3
maxrepeat = 2
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
EOF
    log_msg "SUCCESS" "Password quality configured"
fi

# Set password aging
if command -v chage &> /dev/null; then
    for user in $(awk -F: '$3 >= 1000 {print $1}' /etc/passwd); do
        chage -M 30 -m 7 -W 7 "$user" 2>/dev/null || true
    done
    log_msg "SUCCESS" "Password aging configured"
fi

# 3. SSH Hardening
log_msg "INFO" "Hardening SSH configuration..."
if [ -f /etc/ssh/sshd_config ]; then
    # Backup original
    cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup.$(date +%Y%m%d)
    
    # Apply hardening
    cat >> /etc/ssh/sshd_config << 'EOF'

# ICDC 2026 Hardening
PermitRootLogin no
PasswordAuthentication yes
PubkeyAuthentication yes
PermitEmptyPasswords no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 60
Protocol 2
X11Forwarding no
MaxSessions 2
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
EOF
    
    # Restart SSH
    if command -v systemctl &> /dev/null; then
        systemctl restart sshd || systemctl restart ssh
    else
        service sshd restart || service ssh restart
    fi
    log_msg "SUCCESS" "SSH hardened and restarted"
fi

# 4. Firewall Configuration
log_msg "INFO" "Configuring firewall..."
if command -v firewall-cmd &> /dev/null; then
    # firewalld (AlmaLinux/RHEL/CentOS)
    systemctl enable firewalld
    systemctl start firewalld
    
    # Set default zone to drop
    firewall-cmd --set-default-zone=drop
    
    # Allow required services
    firewall-cmd --permanent --add-service=ssh
    firewall-cmd --permanent --add-service=http
    firewall-cmd --permanent --add-service=https
    
    # Allow specific ports for ICDC
    firewall-cmd --permanent --add-port=5000/tcp
    firewall-cmd --permanent --add-port=5000/udp
    
    # Reload firewall
    firewall-cmd --reload
    
    log_msg "SUCCESS" "firewalld configured"
elif command -v ufw &> /dev/null; then
    # UFW (Ubuntu/Debian)
    ufw --force reset
    ufw default deny incoming
    ufw default allow outgoing
    ufw allow ssh
    ufw allow http
    ufw allow https
    ufw allow 5000/tcp
    ufw --force enable
    log_msg "SUCCESS" "UFW configured"
else
    # iptables fallback
    iptables -F
    iptables -P INPUT DROP
    iptables -P FORWARD DROP
    iptables -P OUTPUT ACCEPT
    iptables -A INPUT -i lo -j ACCEPT
    iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT -p tcp --dport 22 -j ACCEPT
    iptables -A INPUT -p tcp --dport 80 -j ACCEPT
    iptables -A INPUT -p tcp --dport 443 -j ACCEPT
    iptables -A INPUT -p tcp --dport 5000 -j ACCEPT
    
    # Save rules
    if command -v iptables-save &> /dev/null; then
        iptables-save > /etc/iptables/rules.v4 2>/dev/null || iptables-save > /etc/sysconfig/iptables 2>/dev/null || true
    fi
    log_msg "SUCCESS" "iptables configured"
fi

# 5. SELinux Configuration
log_msg "INFO" "Configuring SELinux..."
if command -v getenforce &> /dev/null; then
    setenforce 1 2>/dev/null || true
    if [ -f /etc/selinux/config ]; then
        sed -i 's/SELINUX=permissive/SELINUX=enforcing/' /etc/selinux/config
        sed -i 's/SELINUX=disabled/SELINUX=enforcing/' /etc/selinux/config
    fi
    log_msg "SUCCESS" "SELinux set to enforcing"
fi

# 6. File Permissions
log_msg "INFO" "Setting secure file permissions..."
chmod 644 /etc/passwd
chmod 000 /etc/shadow
chmod 000 /etc/gshadow
chmod 644 /etc/group
chmod 644 /etc/hosts
chmod 700 /root
chmod 700 /root/.ssh 2>/dev/null || true
chmod 600 /root/.ssh/authorized_keys 2>/dev/null || true

# Set sticky bit on temp directories
chmod +t /tmp
chmod +t /var/tmp

log_msg "SUCCESS" "File permissions set"

# 7. Audit Configuration
log_msg "INFO" "Configuring auditd..."
if command -v auditctl &> /dev/null; then
    systemctl enable auditd 2>/dev/null || true
    systemctl start auditd 2>/dev/null || true
    
    # Audit critical files
    auditctl -w /etc/passwd -p wa -k identity 2>/dev/null || true
    auditctl -w /etc/group -p wa -k identity 2>/dev/null || true
    auditctl -w /etc/shadow -p wa -k identity 2>/dev/null || true
    auditctl -w /etc/sudoers -p wa -k sudoers 2>/dev/null || true
    auditctl -w /etc/ssh/sshd_config -p wa -k sshd_config 2>/dev/null || true
    auditctl -w /var/log/ -p wa -k log_files 2>/dev/null || true
    
    log_msg "SUCCESS" "Audit rules configured"
fi

# 8. Kernel Security Parameters
log_msg "INFO" "Configuring kernel security parameters..."
cat >> /etc/sysctl.conf << 'EOF'

# ICDC 2026 Kernel Hardening
kernel.randomize_va_space=2
kernel.kptr_restrict=2
kernel.dmesg_restrict=1
kernel.unprivileged_bpf_disabled=1
net.core.bpf_jit_harden=2
kernel.yama.ptrace_scope=1
fs.suid_dumpable=0
kernel.sysrq=0
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.default.rp_filter=1
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.default.accept_source_route=0
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.secure_redirects=0
net.ipv4.conf.default.secure_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.icmp_ignore_bogus_error_responses=1
net.ipv4.tcp_syncookies=1
net.ipv4.conf.all.log_martians=1
EOF

sysctl -p 2>&1 | tee -a "$LOG_FILE"
log_msg "SUCCESS" "Kernel parameters configured"

# 9. Disable Unnecessary Services
log_msg "INFO" "Disabling unnecessary services..."
UNNECESSARY_SERVICES=(
    "telnet"
    "ftp"
    "vsftpd"
    "proftpd"
    "cups"
    "bluetooth"
    "avahi-daemon"
    "nfs"
    "rpcbind"
)

for service in "${UNNECESSARY_SERVICES[@]}"; do
    if systemctl list-unit-files | grep -q "^$service"; then
        systemctl stop "$service" 2>/dev/null || true
        systemctl disable "$service" 2>/dev/null || true
        log_msg "INFO" "Disabled service: $service"
    fi
done

# 10. Check for SUID/SGID Files
log_msg "INFO" "Checking for SUID/SGID files..."
SUID_FILES=$(find / -perm -4000 -type f 2>/dev/null | head -20)
SGID_FILES=$(find / -perm -2000 -type f 2>/dev/null | head -20)

if [ -n "$SUID_FILES" ]; then
    log_msg "WARNING" "Found SUID files:"
    echo "$SUID_FILES" | tee -a "$LOG_FILE"
fi

if [ -n "$SGID_FILES" ]; then
    log_msg "WARNING" "Found SGID files:"
    echo "$SGID_FILES" | tee -a "$LOG_FILE"
fi

# 11. Check for World-Writable Files
log_msg "INFO" "Checking for world-writable files..."
WW_FILES=$(find / -type f -perm -002 ! -path "/proc/*" ! -path "/sys/*" 2>/dev/null | head -20)

if [ -n "$WW_FILES" ]; then
    log_msg "WARNING" "Found world-writable files:"
    echo "$WW_FILES" | tee -a "$LOG_FILE"
fi

# 12. Check Cron Jobs
log_msg "INFO" "Checking cron jobs..."
echo "=== System Crontab ===" >> "$LOG_FILE"
cat /etc/crontab >> "$LOG_FILE" 2>/dev/null || true

echo "=== Cron Directories ===" >> "$LOG_FILE"
ls -la /etc/cron.* >> "$LOG_FILE" 2>/dev/null || true

echo "=== User Cron Jobs ===" >> "$LOG_FILE"
for user in $(cut -f1 -d: /etc/passwd); do
    crontab -u "$user" -l 2>/dev/null >> "$LOG_FILE" || true
done

log_msg "SUCCESS" "Cron jobs logged"

# 13. Create Monitoring Script
log_msg "INFO" "Creating monitoring script..."
cat > /usr/local/bin/icdc_monitor.sh << 'EOF'
#!/bin/bash
LOG_FILE="/var/log/icdc_monitor.log"

echo "[$(date '+%Y-%m-%d %H:%M:%S')] Monitor check started" >> "$LOG_FILE"

# Check for failed logins
FAILED_LOGINS=$(grep "Failed password" /var/log/secure 2>/dev/null | tail -10)
if [ -n "$FAILED_LOGINS" ]; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Recent failed logins detected" >> "$LOG_FILE"
    echo "$FAILED_LOGINS" >> "$LOG_FILE"
fi

# Check for new users
NEW_USERS=$(awk -F: '$3 >= 1000 {print $1}' /etc/passwd)
echo "[$(date '+%Y-%m-%d %H:%M:%S')] Current users: $NEW_USERS" >> "$LOG_FILE"

# Check listening ports
LISTENING=$(ss -tulpn | grep LISTEN)
echo "[$(date '+%Y-%m-%d %H:%M:%S')] Listening ports:" >> "$LOG_FILE"
echo "$LISTENING" >> "$LOG_FILE"

# Check for suspicious processes
SUSPICIOUS=$(ps aux | grep -E "(nc|netcat|ncat|python -m http.server)" | grep -v grep)
if [ -n "$SUSPICIOUS" ]; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ALERT: Suspicious processes found!" >> "$LOG_FILE"
    echo "$SUSPICIOUS" >> "$LOG_FILE"
fi

echo "[$(date '+%Y-%m-%d %H:%M:%S')] Monitor check completed" >> "$LOG_FILE"
EOF

chmod +x /usr/local/bin/icdc_monitor.sh

# Add to crontab
echo "*/5 * * * * root /usr/local/bin/icdc_monitor.sh" > /etc/cron.d/icdc_monitor
chmod 644 /etc/cron.d/icdc_monitor

log_msg "SUCCESS" "Monitoring script created"

# 14. Create Service Guard Script
log_msg "INFO" "Creating service guard script..."
cat > /usr/local/bin/icdc_service_guard.sh << 'EOF'
#!/bin/bash
# ICDC 2026 Service Guard

LOG_FILE="/var/log/icdc_service_guard.log"
CRITICAL_SERVICES=("sshd" "httpd" "nginx" "frontend" "backend")

echo "[$(date '+%Y-%m-%d %H:%M:%S')] Service guard check" >> "$LOG_FILE"

for service in "${CRITICAL_SERVICES[@]}"; do
    if systemctl list-unit-files | grep -q "^$service"; then
        if ! systemctl is-active --quiet "$service"; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S')] ALERT: $service is down, attempting restart" >> "$LOG_FILE"
            systemctl restart "$service"
            sleep 2
            if systemctl is-active --quiet "$service"; then
                echo "[$(date '+%Y-%m-%d %H:%M:%S')] SUCCESS: $service restarted" >> "$LOG_FILE"
            else
                echo "[$(date '+%Y-%m-%d %H:%M:%S')] ERROR: Failed to restart $service" >> "$LOG_FILE"
            fi
        fi
    fi
done
EOF

chmod +x /usr/local/bin/icdc_service_guard.sh

# Add to crontab
echo "*/2 * * * * root /usr/local/bin/icdc_service_guard.sh" > /etc/cron.d/icdc_service_guard
chmod 644 /etc/cron.d/icdc_service_guard

log_msg "SUCCESS" "Service guard created"

# 15. Summary
echo ""
echo -e "${GREEN}=== Hardening Complete ===${NC}"
log_msg "INFO" "Hardening process completed"
echo ""
echo -e "${YELLOW}Next steps:${NC}"
echo "1. Review the hardening log: $LOG_FILE"
echo "2. Verify all required services are still running"
echo "3. Test connectivity to required ports"
echo "4. Place Blue Flags in specified locations"
echo "5. Review /var/log/icdc_monitor.log for monitoring output"
echo ""
echo -e "${YELLOW}Important:${NC}"
echo "- SSH has been hardened (root login disabled)"
echo "- Firewall is now active with default-deny policy"
echo "- SELinux is set to enforcing mode"
echo "- Monitoring scripts are running via cron"
