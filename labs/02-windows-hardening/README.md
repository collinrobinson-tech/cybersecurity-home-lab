# Lab 02 — Windows hardening

## Objective

Apply a CIS-style baseline to the lab Windows client and, where noted, the domain controller: local security policy, Windows Firewall, BitLocker, and audit policy. Capture a before-and-after snapshot of settings with the read-only helper script.

This lab uses CIS Benchmarks as a **reference for control ideas**. It is not a claim of full CIS certification or Level 1/Level 2 compliance.

## Prerequisites

- Lab 01 completed: `WIN-DC` and `WIN-CLIENT` on the isolated network
- Local or domain administrator access on the lab VMs
- A snapshot named `clean-install` or equivalent
- Optional: TPM or virtual TPM if your hypervisor supports BitLocker in a VM

## Procedure

Work on `WIN-CLIENT` unless a step says otherwise. Repeat selected checks on `WIN-DC` after the client baseline is in place.

### 1. Record the starting state

From an elevated PowerShell prompt on the lab VM:

```powershell
powershell -ExecutionPolicy Bypass -File \\path\to\repo\scripts\windows_hardening_check.ps1
```

Copy the output into your notes. Do not commit recovery keys or password hashes.

### 2. Local security policy

Open `secpol.msc` or use Group Policy on the domain.

Set a lab baseline similar to:

| Setting | Lab starting value |
| --- | --- |
| Enforce password history | 24 |
| Maximum password age | 60 days |
| Minimum password length | 14 |
| Password must meet complexity requirements | Enabled |
| Account lockout threshold | 5 invalid attempts |
| Account lockout duration | 15 minutes |
| Reset account lockout counter after | 15 minutes |
| Accounts: Guest account status | Disabled |

On a domain-joined client, prefer a Group Policy Object linked to the lab OU so the setting is repeatable.

### 3. Windows Firewall

1. Open `wf.msc`.
2. Confirm Domain, Private, and Public profiles are **On**.
3. Set inbound defaults to **Block**.
4. Allow only the management rules you need (for example RDP from the lab subnet if you administer the VM that way).
5. Disable unused inbound rules that expose file sharing or remote assistance if you do not need them in the lab.

PowerShell check:

```powershell
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction
```

### 4. BitLocker

1. Confirm the VM can use BitLocker (virtual TPM on Hyper-V, or a password/USB protector if TPM is unavailable).
2. Enable BitLocker on the OS volume.
3. Store the recovery key **offline**, outside this repository.
4. Reboot and confirm the volume is protected.

```powershell
Get-BitLockerVolume
```

If the hypervisor cannot support BitLocker, document that limitation in the findings template and continue with the other controls.

### 5. Audit policy

Enable success and failure auditing for the events later labs depend on:

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Account Lockout" /success:enable /failure:enable
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
auditpol /set /category:"Account Management" /success:enable /failure:enable
auditpol /get /category:*
```

Confirm Security log size is large enough for a lab session (`eventvwr.msc` → Windows Logs → Security → Properties).

### 6. Extra baseline items worth checking

- SMBv1 disabled
- Remote Desktop requires Network Level Authentication if RDP is enabled
- Built-in Guest account disabled
- Screen lock after inactivity
- Windows Update applied from a temporary NAT adapter, then NAT removed

### 7. Re-run the helper script

Run `scripts/windows_hardening_check.ps1` again and compare it with the starting snapshot.

## Verification

- [ ] Password and lockout settings match the values you chose.
- [ ] All firewall profiles are enabled and inbound default is Block.
- [ ] BitLocker reports protection on, or you documented why the VM cannot support it.
- [ ] `auditpol` shows Logon success and failure enabled.
- [ ] A failed lab logon creates Event ID `4625` in the Security log.
- [ ] Five failed lab logons lock `labuser` and create Event ID `4740` on the domain controller.

Generate a lockout only with a lab account you own:

```powershell
# From WIN-CLIENT, against a lab account — never a real account
1..6 | ForEach-Object { net use \\WIN-DC\IPC$ /user:LAB\labuser WrongPassword! }
```

Then unlock the account from Active Directory Users and Computers before you continue.

## What I learned / findings

> **Template — fill this in after you complete the lab.**  
> Do not paste recovery keys, passwords, or password hashes here.

- Date completed:
- VM(s) hardened:
- Password / lockout values applied:
- Firewall profile state:
- BitLocker status or hypervisor limitation:
- Audit policy changes:
- Event IDs observed during the lockout test:
- Differences between the first and second helper-script runs:
- What I learned:
- Evidence filenames (optional, local only):

## References

- [CIS Microsoft Windows Benchmarks](https://www.cisecurity.org/benchmark/microsoft_windows_desktop)
- [Windows security baselines](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines)
- [BitLocker overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/)
- [auditpol](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol)
- [Windows Firewall with Advanced Security](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/)
