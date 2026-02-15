# Active Directory Security - ICDC 2026

## Critical: AD is Your Crown Jewel

If Red Team compromises AD, they own your entire network. Protect it at all costs!

---

## Quick AD Security Checklist

### 1. Immediate Password Changes
```powershell
# Change Domain Admin passwords
net user Administrator <STRONG_PASSWORD> /domain

# List all Domain Admins
net group "Domain Admins" /domain

# List all Enterprise Admins
net group "Enterprise Admins" /domain

# List all Administrators
net localgroup Administrators

# Change all privileged account passwords
```

### 2. Secure LDAP (CRITICAL!)
```powershell
# Check current LDAP configuration
# LDAP on port 389 is PLAIN TEXT - vulnerable to MITM attacks!
# LDAPS on port 636 is encrypted

# Force LDAP signing (prevents LDAP relay attacks)
# Via Group Policy or registry:
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LDAPServerIntegrity" -Value 2

# Enable LDAP channel binding (prevents LDAP relay)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LdapEnforceChannelBinding" -Value 2

# Require SSL for LDAP (if possible in competition)
# This may break applications - test first!

# Monitor LDAP traffic for anomalies
# Look for excessive queries, unusual source IPs
```

### 3. Account Security
```powershell
# Enable Account Lockout Policy
net accounts /lockoutthreshold:5
net accounts /lockoutduration:30
net accounts /lockoutwindow:30

# Set password complexity
net accounts /minpwlen:14
net accounts /maxpwage:30

# Find accounts with password never expires
Get-ADUser -Filter {PasswordNeverExpires -eq $true} -Properties PasswordNeverExpires

# Find inactive accounts (90+ days)
Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00

# Disable inactive accounts
Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 | Disable-ADAccount

# Find accounts with SPN (Kerberoasting targets)
Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName

# Check for AS-REP Roasting (DONT_REQ_PREAUTH)
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}

# Remove Kerberos delegation from sensitive accounts
Get-ADUser -Filter * -Properties TrustedForDelegation | Where {$_.TrustedForDelegation -eq $true}
```

### 4. Kerberos Security
```powershell
# Check for Kerberoasting attempts (Event ID 4769)
# Look for unusual TGS requests

# Monitor for Golden Ticket (Event ID 4624 with Logon Type 3)
# Look for TGT lifetime > 10 hours (default)

# Check krbtgt account (Golden Ticket key)
# This account should NEVER be used for login
Get-ADUser krbtgt -Properties *

# Check for Silver Tickets (unusual service tickets)
# Monitor Event ID 4769 for suspicious patterns

# Enable PAC validation
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters" -Name "ValidateKdcPacSignature" -Value 1
```

### 5. Group Policy Security
```powershell
# List all GPOs
Get-GPO -All

# Check GPO permissions
Get-GPO -All | ForEach-Object { Get-GPPermissions -Guid $_.Id -All }

# Find GPOs with weak permissions
# Look for Authenticated Users with Write access

# Monitor GPO changes (Event ID 5136, 5137, 5138, 5139)

# Check for malicious GPOs
Get-GPO -All | Where-Object {$_.DisplayName -match "suspicious|backdoor|malicious"}
```

### 6. Domain Controller Security
```powershell
# Check for DCSync rights (replication rights)
# Anyone with these rights can dump all password hashes:
# - Replicating Directory Changes
# - Replicating Directory Changes All

# Check who has DCSync rights
Get-ADObject -SearchBase "CN=Extended-Rights,$((Get-ADRootDSE).ConfigurationNamingContext)" -Filter {Name -eq "Replicating Directory Changes All"}

# Monitor for DCSync attempts (Event ID 4662)
# Look for GUIDs: 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 (DS-Replication-Get-Changes)
#                 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 (DS-Replication-Get-Changes-All)

# Check for DCShadow attempts (rogue DC registration)
# Monitor for new DCs (Event ID 4742)

# Secure DNS on DC
# Prevent DNS dynamic updates from unauthorized sources
```

### 7. Privilege Escalation Detection
```powershell
# Check for SID History abuse
Get-ADUser -Filter * -Properties SIDHistory | Where {$_.SIDHistory -ne $null}

# Check for nested group membership (privilege escalation path)
# Use BloodHound if available

# Monitor for token impersonation (Event ID 4673, 4674)

# Check for pass-the-hash (Event ID 4624 with Logon Type 9)
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624} | Where-Object {$_.Message -match "Logon Type:\s+9"}
```

### 8. Certificate Services Security
```powershell
# Check CA configuration
certutil -config - -ping

# List certificate templates
# Look for vulnerable templates (ESC1-ESC8)
# - Templates allowing client authentication with weak permissions
# - Templates with CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT

# Check for misconfigured templates
certutil -Template | Select-String "Client Authentication"

# Monitor certificate requests
# Look for unusual certificate requests

# Check for NTLM relay via AD CS (PetitPotam)
# Disable NTLM authentication on CA web enrollment
```

---

## Common AD Attack Vectors

### 1. Kerberoasting
**Attack**: Request service tickets for accounts with SPNs, crack offline
**Defense**: 
- Remove unnecessary SPNs
- Use strong service account passwords (30+ characters)
- Monitor Event ID 4769

### 2. AS-REP Roasting
**Attack**: Request TGT for accounts without pre-auth, crack offline
**Defense**:
- Enable pre-auth for all accounts
- Check: `Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}`

### 3. DCSync
**Attack**: Replicate password hashes from DC
**Defense**:
- Limit replication rights to Domain Controllers
- Monitor Event ID 4662 with specific GUIDs

### 4. Golden Ticket
**Attack**: Forge TGT using krbtgt hash
**Defense**:
- Protect krbtgt account
- Monitor for TGTs with unusual lifetimes
- Reset krbtgt password twice (if possible)

### 5. Silver Ticket
**Attack**: Forge service ticket for specific service
**Defense**:
- Monitor for unusual service tickets
- Enable PAC validation

### 6. Pass-the-Hash
**Attack**: Use NTLM hash directly without cracking
**Defense**:
- Enable NTLMv2 only
- Use Kerberos where possible
- Monitor for NTLM authentication

### 7. LDAP Relay
**Attack**: Relay LDAP authentication to escalate privileges
**Defense**:
- Enable LDAP signing
- Enable LDAP channel binding
- Use LDAPS exclusively

### 8. AD CS Abuse
**Attack**: Request certificates for privilege escalation
**Defense**:
- Review certificate templates
- Restrict enrollment permissions
- Monitor certificate requests

---

## AD Monitoring Commands

```powershell
# Monitor failed logons (brute force)
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 50

# Monitor successful logons
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624} -MaxEvents 50

# Monitor privilege escalation
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4672} -MaxEvents 20

# Monitor group membership changes
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4728,4732,4756} -MaxEvents 20

# Monitor user account changes
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4720,4726,4738} -MaxEvents 20

# Monitor Kerberos events
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4768,4769,4771} -MaxEvents 50

# Monitor directory service access
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4662} -MaxEvents 50

# Export AD events for analysis
Get-WinEvent -FilterHashtable @{LogName='Security'} | Export-Csv C:\AD_Events.csv
```

---

## AD Event IDs to Monitor

| Event ID | Description | Priority |
|----------|-------------|----------|
| 4624 | Successful logon | High |
| 4625 | Failed logon | High |
| 4634 | Account logoff | Medium |
| 4648 | Explicit credential logon | High |
| 4672 | Special privileges assigned | High |
| 4673 | Privileged service called | Medium |
| 4674 | Operation on privileged object | Medium |
| 4688 | Process creation | High |
| 4697 | Service installed | High |
| 4720 | User account created | High |
| 4726 | User account deleted | High |
| 4728 | Member added to global group | High |
| 4732 | Member added to local group | High |
| 4738 | User account changed | Medium |
| 4756 | Member added to universal group | High |
| 4768 | Kerberos TGT requested | High |
| 4769 | Kerberos service ticket requested | High |
| 4771 | Kerberos pre-auth failed | High |
| 4776 | NTLM authentication | High |
| 5136 | Directory service object modified | High |
| 5137 | Directory service object created | High |
| 5138 | Directory service object undeleted | High |
| 5139 | Directory service object moved | Medium |

---

## Quick AD Commands Reference

```powershell
# Domain info
Get-ADDomain
Get-ADForest
Get-ADDomainController

# User management
Get-ADUser -Filter *
Get-ADUser -Identity <username> -Properties *
New-ADUser -Name "TestUser" -SamAccountName "testuser"
Disable-ADUser -Identity <username>

# Group management
Get-ADGroup -Filter *
Get-ADGroupMember -Identity "Domain Admins"
Add-ADGroupMember -Identity "GroupName" -Members "UserName"
Remove-ADGroupMember -Identity "GroupName" -Members "UserName"

# Computer management
Get-ADComputer -Filter *
Get-ADComputer -Identity <computername> -Properties *

# Search
Get-ADObject -Filter {Name -like "*admin*"}
Get-ADObject -LDAPFilter "(name=*admin*)"

# Replication
Get-ADReplicationPartnerMetadata -Target <DC>
Sync-ADObject -Object <DN> -Source <DC1> -Destination <DC2>

# Trusts
Get-ADTrust -Filter *
```

---

## AD Hardening Checklist

- [ ] Change all privileged account passwords
- [ ] Enable LDAP signing and channel binding
- [ ] Remove unnecessary SPNs
- [ ] Enable pre-auth for all accounts
- [ ] Review and secure certificate templates
- [ ] Limit DCSync rights
- [ ] Enable comprehensive auditing
- [ ] Monitor for Golden/Silver tickets
- [ ] Check for SID History abuse
- [ ] Review GPO permissions
- [ ] Disable NTLMv1
- [ ] Enable NTLMv2 only
- [ ] Secure DNS dynamic updates
- [ ] Monitor for DCShadow
- [ ] Check for AS-REP roastable accounts
