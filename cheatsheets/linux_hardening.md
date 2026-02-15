# Linux Hardening Cheatsheet - ICDC 2026

## Quick Hardening Checklist

### 1. Initial System Updates
```bash
# AlmaLinux/RHEL/CentOS
sudo yum update -y
sudo yum upgrade -y

# Enable automatic updates (optional but recommended)
sudo yum install yum-cron -y
sudo systemctl enable yum-cron
sudo systemctl start yum-cron
```

### 2. User & Account Security
```bash
# Change root password
passwd root

# Change current user password
passwd

# List all users
cat /etc/passwd
cut -d: -f1 /etc/passwd

# List users with shells (can login)
grep -E "/bin/(bash|sh|zsh)" /etc/passwd

# List sudo users
cat /etc/sudoers
grep -Po '^sudo.+:\K.*' /etc/group
getent group sudo

# Check for users with UID 0 (root equivalent)
awk -F: '$3 == 0 {print $1}' /etc/passwd

# Lock unnecessary accounts
sudo passwd -l <username>

# Force password change on next login
sudo passwd --expire <username>

# Set password aging
sudo chage -M 30 -m 7 -W 7 <username>

# Check password policy
cat /etc/security/pwquality.conf
```

### 3. SSH Hardening (CRITICAL!)
```bash
# Edit SSH config
sudo nano /etc/ssh/sshd_config

# Recommended settings:
PermitRootLogin no
PasswordAuthentication no  # Use keys if possible
PubkeyAuthentication yes
PermitEmptyPasswords no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 60
Protocol 2
X11Forwarding no
AllowUsers user1 user2  # Whitelist specific users
# Or: AllowGroups ssh-users

# Disable weak algorithms
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512

# Restart SSH
sudo systemctl restart sshd
# Or: sudo service ssh restart

# Check SSH status
sudo systemctl status sshd
```

### 4. Firewall Configuration (firewalld)
```bash
# Enable and start firewalld
sudo systemctl enable firewalld
sudo systemctl start firewalld

# Check status
sudo firewall-cmd --state

# List all zones
sudo firewall-cmd --get-zones

# Get active zone
sudo firewall-cmd --get-active-zones

# List rules in active zone
sudo firewall-cmd --list-all

# Add service (e.g., HTTP)
sudo firewall-cmd --permanent --add-service=http
sudo firewall-cmd --permanent --add-service=https

# Add specific port
sudo firewall-cmd --permanent --add-port=5000/tcp

# Add port for specific IP
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="10.0.0.0/8" port protocol="tcp" port="22" accept'

# Remove service
sudo firewall-cmd --permanent --remove-service=telnet

# Block IP
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.100" reject'

# Reload firewall
sudo firewall-cmd --reload

# List all open ports
sudo firewall-cmd --list-ports
sudo firewall-cmd --list-services
```

### 5. SELinux Configuration
```bash
# Check SELinux status
sestatus
getenforce

# Set to enforcing (if not already)
sudo setenforce 1
# Edit /etc/selinux/config for permanent change
SELINUX=enforcing

# Check for denials
sudo ausearch -m avc -ts recent
sudo cat /var/log/audit/audit.log | grep avc

# View SELinux context
ls -Z
ps auxZ

# Troubleshoot SELinux issues
sudo sealert -a /var/log/audit/audit.log
```

### 6. File Permissions & ACLs
```bash
# Set secure permissions on critical files
sudo chmod 644 /etc/passwd
sudo chmod 000 /etc/shadow
sudo chmod 000 /etc/gshadow
sudo chmod 644 /etc/group

# Secure SSH keys
sudo chmod 700 /home/user/.ssh
sudo chmod 600 /home/user/.ssh/authorized_keys
sudo chown -R user:user /home/user/.ssh

# Set sticky bit on temp directories
sudo chmod +t /tmp
sudo chmod +t /var/tmp

# Check SUID/SGID files (potential privilege escalation)
find / -perm -4000 -type f 2>/dev/null
find / -perm -2000 -type f 2>/dev/null

# Check world-writable files
find / -type f -perm -002 2>/dev/null
find / -type d -perm -002 2>/dev/null

# Check for files owned by deleted users
find / -nouser -o -nogroup 2>/dev/null
```

### 7. System Logging & Auditing
```bash
# Install and configure auditd
sudo yum install audit -y
sudo systemctl enable auditd
sudo systemctl start auditd

# Audit critical files
sudo auditctl -w /etc/passwd -p wa -k identity
sudo auditctl -w /etc/group -p wa -k identity
sudo auditctl -w /etc/shadow -p wa -k identity
sudo auditctl -w /etc/sudoers -p wa -k sudoers
sudo auditctl -w /etc/ssh/sshd_config -p wa -k sshd_config
sudo auditctl -w /var/log/ -p wa -k log_files

# View audit logs
sudo ausearch -k identity
sudo ausearch -ts today

# Monitor failed logins
sudo ausearch -m USER_LOGIN -sv no

# Check auth logs
sudo cat /var/log/secure
grep "Failed password" /var/log/secure
grep "Accepted password" /var/log/secure

# Monitor sudo usage
grep sudo /var/log/secure
cat /var/log/audit/audit.log | grep sudo

# Check last logins
last
lastb  # Failed logins
who
w
```

### 8. Process & Network Monitoring
```bash
# List all processes
ps aux
ps auxf  # With process tree

# List processes with network connections
ss -tulpn
netstat -tulpn  # If available

# List all connections
ss -tan
ss -uan

# Monitor network traffic
sudo tcpdump -i any -n
sudo tcpdump -i any port 22 -n

# List listening ports
sudo lsof -i -P -n
sudo lsof -i :80

# Check open files
lsof | grep <process>

# Monitor processes in real-time
top
htop  # If installed

# Check cron jobs
crontab -l
sudo cat /etc/crontab
sudo ls -la /etc/cron.*
sudo cat /var/spool/cron/*

# Check systemd timers
systemctl list-timers --all
```

### 9. Service Management
```bash
# List all services
systemctl list-units --type=service

# List enabled services
systemctl list-unit-files --state=enabled

# Check service status
systemctl status <service>

# Stop unnecessary service
sudo systemctl stop <service>
sudo systemctl disable <service>

# Mask service (prevent starting)
sudo systemctl mask <service>

# Common services to consider disabling:
# - telnet (if installed)
# - ftp (vsftpd, proftpd)
# - unused network services
# - cups (printing, if not needed)
# - bluetooth (if not needed)

# Check for hidden services
systemctl list-units --type=service --state=running
```

### 10. Kernel & System Security
```bash
# Check kernel version
uname -r
uname -a

# Check for kernel exploits (compare version)
# Common vulnerable kernels to watch for:
# - Dirty COW (CVE-2016-5195): < 4.8.3, < 4.7.9, < 4.4.26
# - Privilege escalation vulnerabilities

# Kernel parameters for security
sudo sysctl -w kernel.randomize_va_space=2  # ASLR
sudo sysctl -w kernel.kptr_restrict=2
sudo sysctl -w kernel.dmesg_restrict=1
sudo sysctl -w kernel.unprivileged_bpf_disabled=1
sudo sysctl -w net.core.bpf_jit_harden=2

# Make permanent
echo "kernel.randomize_va_space=2" | sudo tee -a /etc/sysctl.conf
sudo sysctl -p

# Check core dumps
ulimit -c
cat /proc/sys/fs/suid_dumpable
```

### 11. Application Security (Web Servers)
```bash
# If running Apache/Nginx

# Apache hardening
sudo nano /etc/httpd/conf/httpd.conf
# Or: /etc/apache2/apache2.conf

# Key settings:
ServerTokens Prod
ServerSignature Off
TraceEnable Off
Options -Indexes
Timeout 30
KeepAliveTimeout 5
LimitRequestBody 1048576

# Hide PHP version (if PHP installed)
expose_php = Off

# Nginx hardening
sudo nano /etc/nginx/nginx.conf

# Key settings:
server_tokens off;
client_body_timeout 10s;
client_header_timeout 10s;
limit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;
add_header X-Frame-Options "SAMEORIGIN";
add_header X-Content-Type-Options "nosniff";
add_header X-XSS-Protection "1; mode=block";
```

### 12. Database Security (If Applicable)
```bash
# MySQL/MariaDB hardening
sudo mysql_secure_installation

# Key actions:
# - Set root password
# - Remove anonymous users
# - Disallow root login remotely
# - Remove test database
# - Reload privilege tables

# PostgreSQL hardening
# Edit pg_hba.conf for authentication
# Edit postgresql.conf for listening addresses
```

---

## Critical File Locations to Monitor

```bash
# System configuration
/etc/passwd          # User accounts
/etc/shadow          # Password hashes
/etc/group           # Group information
/etc/sudoers         # Sudo privileges
/etc/ssh/sshd_config # SSH configuration
/etc/crontab         # System cron jobs
/etc/cron.*          # Cron directories
/etc/systemd/        # Systemd configs

# Log files
/var/log/secure      # Authentication logs
/var/log/messages    # System messages
/var/log/audit/      # Audit logs
/var/log/httpd/      # Apache logs
/var/log/nginx/      # Nginx logs

# User directories
/home/*/.ssh/        # SSH keys
/home/*/.bashrc      # Bash config
/home/*/.bash_profile
/root/.ssh/          # Root SSH keys
/root/.bashrc

# Temporary directories
/tmp/
/var/tmp/
/dev/shm/            # Shared memory

# Startup scripts
/etc/rc.local
/etc/init.d/
/etc/profile.d/
```

---

## Quick Security Audit Commands

```bash
# Check for rootkits (if rkhunter installed)
sudo rkhunter --check

# Check for malware (if clamav installed)
sudo freshclam
sudo clamscan -r /

# List all installed packages
rpm -qa  # AlmaLinux/RHEL

# Check for suspicious SUID files
find / -perm -4000 -type f -exec ls -la {} \; 2>/dev/null

# Check for recently modified files
find / -mtime -1 -type f 2>/dev/null
find /etc -mtime -1 -type f 2>/dev/null

# Check for hidden files
find / -name ".*" -type f 2>/dev/null

# Check listening services
ss -tulpn

# Check established connections
ss -tan state established

# Check for unusual processes
ps aux | grep -E "(nc|netcat|ncat|python -m http.server)"
```

---

## Red Team Indicators on Linux

### Suspicious Processes
- Reverse shells (`nc`, `bash -i`, `python -c 'import socket'`)
- Cryptominers (high CPU usage, unknown processes)
- Web shells (PHP/Perl/Python scripts in web directories)
- Processes running from `/tmp`, `/dev/shm`, `/var/tmp`

### Suspicious Network Connections
- Outbound connections on high ports
- Connections to known malicious IPs
- Multiple connections to same IP (C2 beaconing)
- Listening services on unusual ports

### Suspicious Files
- Files with timestamps in the future
- Executable files in `/tmp` or `/var/tmp`
- Hidden files in web directories
- Modified system binaries

### Persistence Mechanisms
- New cron jobs
- New systemd services
- Modified `.bashrc` or `.profile`
- New SSH authorized_keys
- SUID binaries in unusual locations

---

## Emergency Response Commands

```bash
# Kill malicious process
sudo kill -9 <PID>
sudo killall <process_name>

# Block IP at firewall
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<IP>" reject'
sudo firewall-cmd --reload

# Disable compromised account
sudo passwd -l <username>
sudo usermod -s /sbin/nologin <username>

# Check for backdoor users
awk -F: '$3 >= 1000 {print $1}' /etc/passwd

# Remove unauthorized SSH keys
rm /home/<user>/.ssh/authorized_keys

# Check for rootkits
sudo rkhunter --check --sk

# Create forensic copy of logs
sudo tar czvf /tmp/logs_backup_$(date +%Y%m%d_%H%M%S).tar.gz /var/log/
```
