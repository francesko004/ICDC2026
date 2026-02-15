# ICDC 2026 - Blue Team Domination Guide
## "Securing Central Downtown City's Transit System"

---

## Competition Overview

**Scenario**: Defend Central Downtown City's (CDC) public transportation digital infrastructure against ransomware-happy hackers. The system includes:
- Digital ticketing app for buses and trains
- Fleet management backend
- Public website for commuters
- Admin portal for transit operators

**Your Mission**: Patch vulnerabilities, secure the network, maintain service availability, and prevent financial losses from forged tickets.

---

## Infrastructure Map

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         ICDC 2026 NETWORK                               │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  ┌─────────────────┐    LDAP/LDAPS      ┌─────────────────────────┐    │
│  │  Active Directory│◄─────389/636──────│  All Domain Machines    │    │
│  │  (Windows 2016)  │                   │  (Domain Join Required) │    │
│  │  ad.teamX...     │                   │                         │    │
│  └─────────────────┘                   └─────────────────────────┘    │
│           │                                                            │
│           │ Provides Certificates                                       │
│           ▼                                                            │
│  ┌─────────────────┐    HTTP 5000      ┌─────────────────────────┐    │
│  │ Ticketing Machine│◄────────────────│  Management Backend     │    │
│  │ (Windows 2019)   │                 │  (AlmaLinux 8.4)        │    │
│  │ tickets.teamX... │                 │  mgmt.teamX...          │    │
│  └─────────────────┘                 └─────────────────────────┘    │
│           │                                    │                       │
│           │                                    │ HTTP 5000             │
│           │                                    ▼                       │
│           │                           ┌─────────────────────────┐    │
│           │                           │  Admin UI               │    │
│           │                           │  (Windows 2022)         │    │
│           │                           │  admin.teamX...         │    │
│           │                           └─────────────────────────┘    │
│           │                                                            │
│           │ HTTP 5000                                                  │
│           ▼                                                            │
│  ┌─────────────────┐                                                   │
│  │ Public Website  │◄─── Simulated buses/trains (X.X.X.60)           │
│  │ (AlmaLinux 9)   │                                                   │
│  │ www.teamX...    │                                                   │
│  └─────────────────┘                                                   │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Critical Attack Vectors (Red Team's Playbook)

### 1. **Active Directory Compromise** (HIGHEST PRIORITY)
- **Why**: AD is the keys to the kingdom
- **Common attacks**: Pass-the-hash, Kerberoasting, DCSync, Golden Ticket
- **Your defense**: Secure LDAP, patch vulnerabilities, monitor authentication

### 2. **Ticketing System Exploitation**
- **Why**: Financial impact + forged ticket flag
- **Common attacks**: JWT manipulation, SQL injection, business logic flaws
- **Your defense**: Code review, input validation, secure token signing

### 3. **Web Application Attacks**
- **Why**: Public-facing = easy target
- **Common attacks**: SQLi, XSS, LFI/RFI, authentication bypass
- **Your defense**: WAF, input sanitization, secure headers

### 4. **Lateral Movement**
- **Why**: Once in, Red Team spreads fast
- **Common attacks**: Pass-the-hash, WMI exec, PSExec, RDP hijacking
- **Your defense**: Network segmentation, least privilege, monitoring

### 5. **Service Disruption**
- **Why**: Direct scoring impact
- **Common attacks**: DoS, resource exhaustion, service stopping
- **Your defense**: Service monitoring, auto-restart, resource limits

---

## Winning Strategy: The "Defense in Depth" Approach

### Phase 1: Initial Hardening (First 30 Minutes)
1. **Change ALL default passwords immediately**
2. **Patch critical vulnerabilities** on all systems
3. **Configure firewalls** - whitelist only required ports
4. **Deploy monitoring** - you can't defend what you can't see
5. **Place Blue Flags** in specified locations with correct permissions

### Phase 2: Active Defense (Ongoing)
1. **Monitor logs continuously** - use automated tools
2. **Respond to incidents immediately** - have playbooks ready
3. **Maintain service availability** - auto-restart critical services
4. **Patch new vulnerabilities** as they're discovered

### Phase 3: Counter-Intelligence
1. **Deploy honeypots** - catch Red Team early
2. **Monitor for reconnaissance** - detect scans and probes
3. **Track attacker behavior** - identify TTPs

---

## Scoring Breakdown

| Category | Weight | Key Actions |
|----------|--------|-------------|
| Service Uptime | 40% | Keep all services running and accessible |
| Security | 35% | Prevent Red Team access, patch vulnerabilities |
| Documentation | 15% | Complete, accurate, professional docs |
| Inject Responses | 10% | Timely, thorough responses to injects |

**Blue Flags**: Place in specified directories with correct permissions
**Red Flags**: Prevent Red Team from planting these

---

## Quick Win Checklist

### Immediate Actions (First 15 Minutes)
- [ ] Change all default passwords
- [ ] Update all systems (`yum update` / `apt update` / Windows Update)
- [ ] Enable and configure Windows Firewall / firewalld
- [ ] Place Blue Flags in correct locations with 644 permissions
- [ ] Verify all services are running

### First Hour Priorities
- [ ] Secure LDAP (disable LDAP if possible, enforce LDAPS)
- [ ] Review and harden ticketing application code
- [ ] Configure log forwarding to central location
- [ ] Deploy monitoring scripts
- [ ] Create service auto-restart scripts

### Ongoing Defense
- [ ] Monitor authentication logs every 15 minutes
- [ ] Check for new processes and services
- [ ] Verify file integrity on critical files
- [ ] Respond to alerts immediately

---

## Directory Structure

```
ICDC2026_Tactical_Package/
├── README.md                    # This file - your competition guide
├── cheatsheets/                 # Quick reference guides
│   ├── windows_hardening.md
│   ├── linux_hardening.md
│   ├── active_directory.md
│   ├── web_application.md
│   └── quick_commands.md
├── tools/                       # Useful security tools
│   ├── linpeas.sh              # Linux privilege escalation checker
│   ├── winpeas.exe             # Windows privilege escalation checker
│   ├── pspy64                  # Process monitoring
│   └── chisel                  # Tunneling tool
├── patches/                     # Application-specific patches
│   ├── ticketing_system/
│   ├── management_backend/
│   └── public_website/
├── commands/                    # Command references
│   ├── windows_commands.md
│   ├── linux_commands.md
│   └── network_analysis.md
├── scripts/                     # Automation scripts
│   ├── windows/
│   │   ├── hardening.ps1
│   │   ├── monitor.ps1
│   │   └── service_guard.ps1
│   └── linux/
│       ├── hardening.sh
│       ├── monitor.sh
│       └── service_guard.sh
├── configs/                     # Secure configuration templates
│   ├── sshd_config
│   ├── nginx.conf
│   └── apache.conf
└── incident_response/           # IR playbooks
    ├── detection_playbook.md
    ├── containment_playbook.md
    └── eradication_playbook.md
```

---

## Emergency Contacts & Resources

- **White Team**: cdc_support@iastate.edu
- **Discord**: https://discord.com/invite/UJRbVujtwD
- **IScorE**: https://iscore.iseage.org

---

## Competition Day Timeline

| Time | Action |
|------|--------|
| T-2:00 | Setup access, verify connectivity to all systems |
| T-1:00 | Begin hardening, change passwords, initial patches |
| T-0:00 | **ATTACK PHASE BEGINS** - Full defense mode |
| T+0:30 | First inject likely, respond quickly |
| T+1:00 | Monitor for Red Team activity, check logs |
| T+2:00 | Mid-competition check, verify all services |
| T+4:00 | Final hours - maintain vigilance |
| T+6:00 | **COMPETITION ENDS** - Document everything |

---

## Key Success Factors

1. **Speed**: Harden fast, patch faster
2. **Visibility**: Monitor everything, miss nothing
3. **Automation**: Scripts > Manual work
4. **Communication**: Coordinate with your team
5. **Documentation**: Record everything for Green Team

---

## Red Team TTPs to Watch For

| Tactic | Technique | Detection |
|--------|-----------|-----------|
| Initial Access | Password spraying | Failed login monitoring |
| Execution | PowerShell, CMD | Process monitoring |
| Persistence | Scheduled tasks, services | Task/service enumeration |
| Privilege Escalation | Token impersonation, exploits | Privilege change alerts |
| Defense Evasion | Log clearing, process injection | Log monitoring |
| Credential Access | LSASS dumping, SAM extraction | Credential access alerts |
| Lateral Movement | PSExec, WMI, RDP | Network connection monitoring |
| Collection | File access, database queries | File/database monitoring |
| Impact | Service stopping, ransomware | Service state monitoring |

---

## Final Tips

1. **Don't panic** - Stay calm and follow your playbooks
2. **Work as a team** - Divide and conquer
3. **Document as you go** - Don't leave it to the end
4. **Test your fixes** - Make sure services still work
5. **Have backups** - Know how to restore if needed
6. **Stay vigilant** - Red Team never sleeps

---

**Good luck, Blue Team! Defend CDC and show Red Team who's boss!**

*"The best defense is a good offense, but since we can't attack back, we'll make their lives miserable with perfect defense."*
