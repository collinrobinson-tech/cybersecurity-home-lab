# Lab 04 — Log analysis

## Objective

Review Windows Security events and Linux `auth.log` entries for logon success, failure, and lockout. Run the included parser against the **synthetic sample dataset**, then repeat the process with logs you export from your own lab VMs.

## Prerequisites

- Labs 01–03 completed, including Windows audit policy and Linux SSH logging
- Python 3.10 or later on the host or on `UBUNTU-SRV`
- Lab accounts that can generate failed logons (`labuser`, `labadmin`)
- Optional: `scripts/export_windows_events.ps1` on a Windows lab VM

## Key events

| Source | ID or message | Meaning |
| --- | --- | --- |
| Windows Security | `4624` | Successful logon |
| Windows Security | `4625` | Failed logon |
| Windows Security | `4740` | Account locked out |
| Linux `/var/log/auth.log` | `Failed password` | SSH authentication failure |
| Linux `/var/log/auth.log` | `Accepted password` / `Accepted publickey` | SSH authentication success |

Useful Windows fields: `TargetUserName`, `IpAddress`, `LogonType`, `WorkstationName`, `Status`, `SubStatus`.  
Useful Linux fields: timestamp, hostname, username, source IP.

## Procedure

### 1. Practice on the synthetic sample data

The files in `data/` are **made-up lab samples** for the parser and tests. They are not exports from a finished investigation.

From the repository root:

```bash
python3 -m pip install -r requirements-dev.txt
python3 scripts/parse_logs.py \
  --linux labs/04-log-analysis/data/sample-auth.log \
  --windows labs/04-log-analysis/data/sample-windows-security.json \
  --year 2026
python3 -m pytest -q
```

Read the sample files and match each flagged pattern to the lines that caused it.

Default parser rules:

- **Brute force:** 5 or more failed authentications from the same source IP to the same host within 10 minutes
- **Success after failures:** a successful logon from that same source/host pair during or shortly after the brute-force window
- **Account lockout:** Windows Event ID `4740`

Change `--threshold` and `--window-minutes` and note how the flags change.

### 2. Generate lab authentication noise

On the isolated network only:

**Linux**

```bash
# From KALI, against UBUNTU-SRV
for i in 1 2 3 4 5 6; do
  ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no labuser@192.168.56.30
done
sudo grep sshd /var/log/auth.log | tail -n 50
```

**Windows**

```powershell
1..6 | ForEach-Object { net use \\WIN-DC\IPC$ /user:LAB\labuser WrongPassword! }
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625, 4740 } -MaxEvents 20 |
  Select-Object TimeCreated, Id, Message
```

Unlock `labuser` after the test.

### 3. Export your own logs

Linux:

```bash
sudo cp /var/log/auth.log ./ubuntu-auth.log
```

Windows:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\export_windows_events.ps1 -OutFile .\windows-security-export.json
```

Keep exports off the public repository if they contain real usernames, hostnames, or addresses you do not want to publish.

### 4. Parse your exports

```bash
python3 scripts/parse_logs.py --linux ./ubuntu-auth.log --year 2026
python3 scripts/parse_logs.py --windows ./windows-security-export.json
```

Compare parser flags with what you see in Event Viewer and `auth.log`. The parser is a study aid. It does not replace reading the original events.

### 5. Manual review questions

Answer these from **your** logs:

1. Which source IP produced the failures?
2. Which usernames were targeted?
3. Did a lockout (`4740`) follow the Windows failures?
4. Did a success (`4624` or `Accepted`) occur after the failures?
5. Were the events from the attacker VM, the client, or a mistyped admin logon?

## Verification

- [ ] `pytest` passes on the sample dataset.
- [ ] The sample parser run flags brute force in both the Linux and Windows samples.
- [ ] You can point to the sample lines that caused each flag.
- [ ] You generated failed logons on lab VMs you own.
- [ ] You exported and reviewed your own Windows and Linux logs.
- [ ] You recorded findings in the template below.

## What I learned / findings

> **Template — fill this in after you complete the lab.**  
> Sample-data parser output is not a substitute for notes from your own VMs.

- Date completed:
- Sample parser output reviewed? (yes/no):
- Lab traffic generated from / against:
- Windows Event IDs observed (`4624`, `4625`, `4740`):
- Linux `auth.log` messages observed:
- Parser flags on **my** exports:
- False positives or missed events:
- What I learned:
- Evidence filenames (optional, local only):

## References

- [4624: An account was successfully logged on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [4625: An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [4740: A user account was locked out](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4740)
- [Ubuntu OpenSSH logging](https://ubuntu.com/server/docs/service-openssh)
- [NIST SP 800-92 Guide to Computer Security Log Management](https://csrc.nist.gov/pubs/sp/800/92/final)
