# Invoke-LDAPSentry

**A native, lightweight PowerShell script for auditing Active Directory security via LDAP – no modules, no dependencies.**  
Ideal for red team, blue team, and hybrid use in restricted environments.


## Overview

`Invoke-LDAPSentry` is a standalone PowerShell script that performs LDAP-based Active Directory enumeration to detect common misconfigurations, legacy settings, and exposure risks.

It operates **without requiring any external modules**, making it highly suitable for use on hardened systems, jump hosts, or initial footholds with minimal tooling.


## Key Features

- Kerberoastable accounts (users with SPNs)
- AS-REP roastable users (`DONT_REQ_PREAUTH`)
- Unconstrained and constrained delegation (KCD)
- Resource-Based Constrained Delegation (RBCD)
- Legacy encryption usage (DES, missing AES)
- Members of `Pre-Windows 2000 Compatible Access`
- AdminSDHolder-protected objects
- Shadow credentials (`msDS-KeyCredentialLink`)
- SID history entries
- Stale accounts (no logon > 90 days)
- Password flags:
  - Password never expires
  - Password not required
- Optional CSV output for reporting or triage


## Why use Invoke-LDAPSentry?

Unlike many AD audit tools, this script:

- **Requires no installation**
- **Uses only .NET & ADSI** (LDAP over native PowerShell)
- **Works without RSAT / AD PowerShell modules**
- **Leaves a minimal footprint**
- **Supports alternate credentials and DC targeting**

Perfect for:

- Red team post-exploitation
- Blue team hardening validation
- Purple team exercises
- Forensic triage during IR
- Scheduled internal audits

## 🚀 Usage

### Basic scan (current domain context)
```powershell
PS> . .\Invoke-LDAPSentry
PS> Invoke-LDAPSentry
```
### Scan specific domain or DC
```
PS> Invoke-LDAPSentry -Domain corp.local -Server dc1.corp.local
```

### Save results to CSV
```
PS> Invoke-LDAPSentry -SaveOutput
```

## Support / Buy Me a Coffee

If you find Invoke-LDAPSentry helpful in your work, research, or operations, feel free to show appreciation:

[!["Buy Me A Coffee"](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/klau5t4ler0x90)

