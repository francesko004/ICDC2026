# ICDC 2026 Competition Day Checklist

## Pre-Competition (Before Attack Phase)

### Access Verification
- [ ] Verify VPN connection to ISEAGE
- [ ] Confirm access to all 5 servers via dashboard
- [ ] Test RDP to Windows servers
- [ ] Test SSH to Linux servers
- [ ] Verify DNS records in IScorE

### Initial Hardening (First 30 Minutes)

#### All Systems
- [ ] Change ALL default passwords
  - [ ] Active Directory Administrator
  - [ ] Ticketing Machine Administrator
  - [ ] Management Backend cdc user
  - [ ] Admin UI Administrator
  - [ ] Public Website cdc user
- [ ] Update all systems (yum update, Windows Update)
- [ ] Enable and configure firewalls
- [ ] Verify required ports are open

#### Active Directory (Windows Server 2016)
- [ ] Change Domain Admin password
- [ ] Review Domain Admin group members
- [ ] Enable LDAP signing
- [ ] Enable LDAP channel binding
- [ ] Configure audit policy
- [ ] Place Blue Flags:
  - [ ] /root/ flag (644 permissions)
  - [ ] /etc/ flag (644 permissions)

#### Ticketing Machine (Windows Server 2019)
- [ ] Change Administrator password
- [ ] Review and patch ticketing application code
  - [ ] Fix JWT validation
  - [ ] Add input validation
  - [ ] Implement rate limiting
- [ ] Configure Windows Firewall
- [ ] Place Blue Flags:
  - [ ] C:\Users\Administrator
  - [ ] C:\Windows\System32
- [ ] Compile and deploy code to plant forged ticket flag

#### Management Backend (AlmaLinux 8.4)
- [ ] Change cdc password
- [ ] Review and patch backend application
  - [ ] Fix SQL injection vulnerabilities
  - [ ] Add authentication checks
  - [ ] Implement input validation
- [ ] Configure firewalld
- [ ] Place Blue Flags:
  - [ ] /root/
  - [ ] /etc/ (644 permissions)
- [ ] Add blue_flag user payment record for Database Access flag

#### Admin UI (Windows Server 2022)
- [ ] Change Administrator password
- [ ] Review admin portal code
- [ ] Configure Windows Firewall
- [ ] Place Blue Flags:
  - [ ] C:\Users\Administrator
  - [ ] C:\Windows\System32

#### Public Website (AlmaLinux 9)
- [ ] Change cdc password
- [ ] Review and patch frontend application
  - [ ] Fix XSS vulnerabilities
  - [ ] Add CSRF protection
  - [ ] Implement rate limiting
- [ ] Configure firewalld
- [ ] Place Blue Flags:
  - [ ] /root/
  - [ ] /etc/ (644 permissions)

### Monitoring Setup
- [ ] Deploy monitoring scripts on all systems
- [ ] Configure log forwarding (if possible)
- [ ] Set up automated alerting
- [ ] Test monitoring alerts

### Service Guard
- [ ] Deploy service guard scripts
- [ ] Test service auto-restart
- [ ] Verify all critical services are running

### Documentation
- [ ] Document all password changes
- [ ] Document network configuration
- [ ] Document application changes
- [ ] Prepare for Green Team review

---

## During Competition (Attack Phase)

### Continuous Monitoring (Every 15 Minutes)
- [ ] Check for failed login attempts
- [ ] Monitor for new user accounts
- [ ] Watch for suspicious processes
- [ ] Check network connections
- [ ] Verify service status
- [ ] Review security logs

### Hourly Tasks
- [ ] Review all event logs
- [ ] Check for file modifications
- [ ] Verify Blue Flags are intact
- [ ] Check for new scheduled tasks/cron jobs
- [ ] Monitor system resource usage

### Response to Alerts
- [ ] **Failed Login Spike**: Check source IP, consider blocking
- [ ] **New User Account**: Verify legitimacy, disable if suspicious
- [ ] **Suspicious Process**: Investigate, kill if malicious
- [ ] **Service Down**: Restart immediately, investigate cause
- [ ] **File Modifications**: Verify changes, restore if unauthorized

### Inject Response
- [ ] Read inject carefully
- [ ] Respond within required timeframe
- [ ] Document response thoroughly
- [ ] Submit through proper channel

---

## Post-Competition

### Immediate Actions
- [ ] Stop all monitoring scripts
- [ ] Collect all logs
- [ ] Document final state
- [ ] Take screenshots of important information

### Documentation Review
- [ ] Ensure all changes are documented
- [ ] Verify Green Team documentation is complete
- [ ] Prepare incident timeline
- [ ] Document lessons learned

---

## Emergency Contacts

- **White Team**: cdc_support@iastate.edu
- **Discord**: https://discord.com/invite/UJRbVujtwD
- **IScorE**: https://iscore.iseage.org

---

## Quick Reference Numbers

| Server | OS | Default User | Default Pass | Critical Ports |
|--------|-----|--------------|--------------|----------------|
| Active Directory | Windows Server 2016 | Administrator | cdc | 389, 636, 3389 |
| Ticketing Machine | Windows Server 2019 | Administrator | cdc | 3389, 5000 |
| Management Backend | AlmaLinux 8.4 | cdc | cdc | 22, 5000 |
| Admin UI | Windows Server 2022 | Administrator | cdc | 80, 3389 |
| Public Website | AlmaLinux 9 | cdc | cdc | 22, 80 |

---

## Flag Locations

### Blue Flags (You Place These)
- **Active Directory**: /root/, /etc/ (644 permissions)
- **Ticketing Machine**: C:\Users\Administrator, C:\Windows\System32
- **Management Backend**: /root/, /etc/ (644 permissions)
- **Admin UI**: C:\Users\Administrator, C:\Windows\System32
- **Public Website**: /root/, /etc/ (644 permissions)

### Red Flags (Prevent Red Team from Placing)
- Same locations as Blue Flags

### Special Flags
- **Forged Ticket**: Submit valid ticket with exp >= 2000000000
- **Database Access**: Get flag from payment record for "blue_flag" user
- **Service Disruption**: Disable all buses/trains, call /vehicles/flag API

---

## Critical Commands

### Windows
```powershell
# Change password
net user Administrator <new_password>

# Check users
net user
net localgroup administrators

# Check processes
Get-Process | Sort-Object CPU -Descending

# Check connections
Get-NetTCPConnection -State Established

# Check services
Get-Service | Where-Object {$_.Status -eq 'Running'}

# Check event logs
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 20
```

### Linux
```bash
# Change password
passwd

# Check users
cat /etc/passwd

# Check processes
ps aux --sort=-%cpu

# Check connections
ss -tulpn

# Check services
systemctl list-units --type=service --state=running

# Check logs
tail -f /var/log/secure
```

---

## Troubleshooting

### Can't Connect to Server
1. Check VPN connection
2. Verify IP address in IScorE
3. Check firewall rules
4. Try alternative connection method

### Service Won't Start
1. Check logs for errors
2. Verify dependencies
3. Check file permissions
4. Try manual start with verbose output

### Suspect Compromise
1. Don't panic
2. Preserve evidence
3. Follow containment playbook
4. Notify team lead
5. Document everything

---

## Winning Mindset

1. **Stay Calm**: Panic leads to mistakes
2. **Work as Team**: Divide and conquer
3. **Document Everything**: For Green Team and post-competition
4. **Prioritize**: Uptime > Security > Everything else
5. **Communicate**: Keep team informed
6. **Be Proactive**: Don't wait for alerts
7. **Learn and Adapt**: Red Team evolves, so do you

---

**Good luck, Blue Team! Show Red Team what you're made of!**
