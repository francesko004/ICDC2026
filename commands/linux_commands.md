# Linux Command Reference - ICDC 2026

## System Information
```bash
# Basic info
uname -a
hostnamectl
cat /etc/os-release

# Uptime
uptime
cat /proc/uptime

# Resources
top
htop  # if installed
free -h
df -h

# CPU info
cat /proc/cpuinfo
lscpu

# Memory info
cat /proc/meminfo

# Disk usage
du -sh /path
du -sh /* 2>/dev/null | sort -hr

# Installed packages
rpm -qa  # RHEL/CentOS/AlmaLinux
dpkg -l  # Debian/Ubuntu
```

## User & Group Management
```bash
# List users
cat /etc/passwd
cut -d: -f1 /etc/passwd
getent passwd

# List groups
cat /etc/group
getent group

# User info
id <username>
getent passwd <username>

# Add user
useradd <username>
useradd -m <username>  # with home directory
adduser <username>     # interactive

# Set password
passwd <username>

# Add to group
usermod -aG <group> <username>
gpasswd -a <username> <group>

# Delete user
userdel <username>
userdel -r <username>  # with home directory

# Lock/unlock account
passwd -l <username>
passwd -u <username>

# Check sudo access
cat /etc/sudoers
cat /etc/sudoers.d/*
grep <username> /etc/sudoers
```

## Network Commands
```bash
# IP configuration
ip addr
ip link
ifconfig  # if available

# Routing
ip route
route -n

# DNS
cat /etc/resolv.conf
host <hostname>
nslookup <hostname>
dig <hostname>

# Network connections
ss -tulpn
netstat -tulpn  # if available
lsof -i -P -n

# Test connectivity
ping <host>
curl -I <url>
wget --spider <url>

# Traffic capture
tcpdump -i any -n
tcpdump -i any port 80 -w capture.pcap

# Firewall (firewalld)
firewall-cmd --state
firewall-cmd --list-all
firewall-cmd --list-ports
firewall-cmd --list-services

# Firewall (iptables)
iptables -L -n -v
iptables -L --line-numbers

# Firewall (ufw)
ufw status
ufw status verbose
```

## File Operations
```bash
# List files
ls -la
ls -lah  # human readable sizes
ls -ltr  # sort by time, reverse

# Find files
find /path -name "filename"
find /path -type f -name "*.txt"
find /path -type d -name "dirname"
find /path -mtime -1  # modified in last day
find /path -size +100M  # larger than 100MB

# Search in files
grep "pattern" file
grep -r "pattern" /path
grep -i "pattern" file  # case insensitive
grep -n "pattern" file  # with line numbers

# File info
file filename
stat filename

# File hashes
md5sum file
sha256sum file
sha1sum file

# Compare files
diff file1 file2
cmp file1 file2

# Permissions
ls -la file
stat -c "%a %n" file
chmod 644 file
chmod +x file
chown user:group file

# Archive
tar czvf archive.tar.gz /path
tar xzvf archive.tar.gz
tar tvf archive.tar.gz  # list contents

zip -r archive.zip /path
unzip archive.zip
```

## Process Management
```bash
# List processes
ps aux
ps auxf  # with process tree
ps -ef

# Process info
ps -p <PID> -o pid,ppid,cmd,%mem,%cpu

top
htop  # if installed

# Find process
pgrep <name>
pidof <name>
ps aux | grep <name>

# Kill process
kill <PID>
kill -9 <PID>  # force
killall <name>
pkill <name>

# Process details
cat /proc/<PID>/status
cat /proc/<PID>/cmdline
cat /proc/<PID>/environ
ls -la /proc/<PID>/fd/  # open files

# Process tree
pstree -p
tree -p  # if installed
```

## Service Management
```bash
# systemd
systemctl list-units --type=service
systemctl list-unit-files
systemctl status <service>
systemctl start <service>
systemctl stop <service>
systemctl restart <service>
systemctl enable <service>
systemctl disable <service>
systemctl is-active <service>
systemctl is-enabled <service>

# SysVinit (older systems)
service <service> status
service <service> start
service <service> stop
service <service> restart
chkconfig <service> on
chkconfig <service> off

# List all services
systemctl list-units --type=service --state=running
```

## Log Analysis
```bash
# View logs
cat /var/log/messages
cat /var/log/secure
tail -f /var/log/secure  # follow
less /var/log/secure

# journalctl (systemd)
journalctl
journalctl -u <service>
journalctl -f  # follow
journalctl --since "1 hour ago"
journalctl --since today
journalctl -k  # kernel messages

# Search logs
grep "pattern" /var/log/secure
grep -i "error" /var/log/messages
grep "Failed password" /var/log/secure

# Log rotation
logrotate -d /etc/logrotate.conf  # debug
logrotate -f /etc/logrotate.conf  # force rotation
```

## Cron & Scheduling
```bash
# User crontab
crontab -l  # list
crontab -e  # edit
crontab -r  # remove

# System cron
cat /etc/crontab
ls -la /etc/cron.d/
cat /etc/cron.d/*
ls -la /etc/cron.hourly/
ls -la /etc/cron.daily/
ls -la /etc/cron.weekly/
ls -la /etc/cron.monthly/

# Systemd timers
systemctl list-timers --all
```

## Package Management
```bash
# yum/dnf (RHEL/CentOS/AlmaLinux)
yum update
yum install <package>
yum remove <package>
yum search <keyword>
yum info <package>
yum list installed

# dnf (newer)
dnf update
dnf install <package>
dnf remove <package>

# apt (Debian/Ubuntu)
apt update
apt upgrade
apt install <package>
apt remove <package>
apt search <keyword>
apt show <package>
dpkg -l  # list installed

# rpm
rpm -qa  # list all
rpm -qi <package>  # info
rpm -ql <package>  # list files
rpm -V <package>  # verify
```

## Disk & Storage
```bash
# Disk usage
df -h
du -sh /path
du -sh /* 2>/dev/null | sort -hr

# Disk partitions
fdisk -l
parted -l
lsblk

# LVM
pvs  # physical volumes
vgs  # volume groups
lvs  # logical volumes

# Mounts
cat /proc/mounts
mount
findmnt
```

## Security
```bash
# SELinux
getenforce
sestatus
setenforce 0  # permissive
setenforce 1  # enforcing

# Check file context
ls -Z
ps auxZ

# Audit
auditctl -l  # list rules
ausearch -k <key>
aureport

# Check SUID/SGID
find / -perm -4000 -type f 2>/dev/null
find / -perm -2000 -type f 2>/dev/null

# Check world-writable
find / -type f -perm -002 2>/dev/null
find / -type d -perm -002 2>/dev/null

# Check for rootkits (if installed)
rkhunter --check
chkrootkit
```

## Text Processing
```bash
# cat
cat file
cat file1 file2 > combined

# head/tail
head -20 file
tail -20 file
tail -f file  # follow

# sort
sort file
sort -r file  # reverse
sort -n file  # numeric
sort -k 2 file  # by column

# uniq
sort file | uniq
sort file | uniq -c  # count
sort file | uniq -d  # duplicates only

# cut
cut -d: -f1 /etc/passwd  # delimiter :, field 1
cut -c1-10 file  # characters 1-10

# awk
awk '{print $1}' file  # field 1
awk -F: '{print $1}' /etc/passwd
awk '/pattern/ {print}' file

# sed
sed 's/old/new/g' file  # replace
sed -i 's/old/new/g' file  # in-place
sed '/pattern/d' file  # delete lines

# wc
wc -l file  # lines
wc -w file  # words
wc -c file  # bytes
```

## Compression
```bash
# tar
tar czvf archive.tar.gz files  # create gzip
tar cjvf archive.tar.bz2 files  # create bzip2
tar xzvf archive.tar.gz  # extract gzip
tar xjvf archive.tar.bz2  # extract bzip2
tar tvf archive.tar.gz  # list

# gzip/gunzip
gzip file  # compress
gunzip file.gz  # decompress
gzip -d file.gz  # decompress

# zip/unzip
zip -r archive.zip files
unzip archive.zip
unzip -l archive.zip  # list

# 7z (if installed)
7z a archive.7z files
7z x archive.7z
```

## System Control
```bash
# Reboot
reboot
shutdown -r now
systemctl reboot

# Shutdown
shutdown -h now
poweroff
systemctl poweroff

# Sync filesystems
sync

# Kernel parameters
sysctl -a  # list all
sysctl -w param=value  # set
cat /proc/sys/param  # read
```
