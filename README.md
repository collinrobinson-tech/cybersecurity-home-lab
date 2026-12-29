# Cybersecurity Home Lab

Documented, reproducible home lab for **Collin Robinson**  
B.S. in Information Technology, Cybersecurity specialization, Colorado Technical University, 2024  
IT support background

This repository is a **lab guide plus templates**. It describes how to build an isolated virtual lab, harden Windows and Linux systems, review authentication logs, run basic vulnerability scans, and practice phishing triage and incident response. Findings sections are blank on purpose. Complete each lab on systems you own, then fill in the templates with your own notes.

## Lab goals

- Build a small, isolated virtual network that can be snapshotted, broken, and rebuilt.
- Apply a CIS-style baseline to a Windows client and a Linux server.
- Read Windows Security events and Linux `auth.log` entries that show logon success, failure, and lockout.
- Run `nmap` and OpenVAS/Greenbone against lab VMs only, then prioritize findings by exposure and impact.
- Practice a phishing triage checklist and an incident-response playbook mapped to NIST SP 800-61.
- Keep helper scripts, sample data, and tests in version control so the work can be repeated.

## Architecture

Use VirtualBox or Hyper-V on a host you control. Place every lab VM on a **host-only** (VirtualBox) or **Internal** / **Private** (Hyper-V) network so the lab cannot scan or attack anything outside that segment. Give VMs a temporary NAT adapter only when you need updates, then remove or disable it before offensive exercises.

Suggested addressing on `192.168.56.0/24` (change the range if it conflicts with your host):

| VM | Role | Example IP |
| --- | --- | --- |
| `WIN-DC` | Windows Server with Active Directory Domain Services | `192.168.56.10` |
| `WIN-CLIENT` | Domain-joined Windows 10/11 client | `192.168.56.20` |
| `UBUNTU-SRV` | Ubuntu Server (SSH, logs, Linux hardening) | `192.168.56.30` |
| `KALI` | Kali Linux or another attacker workstation | `192.168.56.40` |

```mermaid
flowchart TB
    subgraph Host["Host machine you own"]
        HV["Hypervisor: VirtualBox or Hyper-V"]
        Admin["Host admin session<br/>optional management only"]
    end

    subgraph Lab["Isolated host-only / internal network<br/>192.168.56.0/24"]
        DC["WIN-DC<br/>Windows Server + AD DS<br/>192.168.56.10"]
        Client["WIN-CLIENT<br/>Windows 10/11<br/>192.168.56.20"]
        Ubuntu["UBUNTU-SRV<br/>Ubuntu Server<br/>192.168.56.30"]
        Kali["KALI<br/>Kali Linux attacker VM<br/>192.168.56.40"]
    end

    HV --> Lab
    Admin -.-> DC
    DC --- Client
    DC --- Ubuntu
    Kali --- DC
    Kali --- Client
    Kali --- Ubuntu
```

Take a clean snapshot of each VM after install and again after each lab. Revert instead of troubleshooting a half-broken baseline when you are learning.

## Skills practiced

- Virtualization, host-only networking, and snapshot hygiene
- Windows local security policy, firewall profiles, BitLocker, and audit policy
- Active Directory basics: domain join, users, and lockout behavior
- Linux SSH hardening, UFW, fail2ban, updates, and sudo hygiene
- Windows Event IDs `4624`, `4625`, and `4740`; Linux `auth.log` review
- Writing and testing a small log parser that flags brute-force patterns
- Host discovery and service scanning with `nmap`
- Vulnerability scanning with OpenVAS/Greenbone and finding prioritization
- Phishing triage and incident response using NIST SP 800-61 phases

## Lab index

| Lab | Folder | Focus |
| --- | --- | --- |
| 01 | [labs/01-lab-setup](labs/01-lab-setup/README.md) | Hypervisor, isolated network, VM roles, snapshots |
| 02 | [labs/02-windows-hardening](labs/02-windows-hardening/README.md) | CIS-style Windows baseline, firewall, BitLocker, audit policy |
| 03 | [labs/03-linux-hardening](labs/03-linux-hardening/README.md) | SSH, UFW, fail2ban, updates, users and sudo |
| 04 | [labs/04-log-analysis](labs/04-log-analysis/README.md) | Event IDs, `auth.log`, sample data, brute-force parser |
| 05 | [labs/05-vulnerability-scanning](labs/05-vulnerability-scanning/README.md) | `nmap`, OpenVAS/Greenbone, reading and prioritizing findings |
| 06 | [labs/06-phishing-and-incident-response](labs/06-phishing-and-incident-response/README.md) | Phishing triage checklist and NIST SP 800-61 playbook |

Work through the labs in order. Lab 01 is the foundation for every later exercise.

Each lab folder contains:

- Objective
- Prerequisites
- Step-by-step procedure
- Verification
- A **What I learned / findings** template for you to fill in
- References

A blank findings sheet also lives in [templates/findings.md](templates/findings.md).

## Helper scripts and tests

| Path | Purpose |
| --- | --- |
| `labtools/log_parser.py` | Parse Linux `auth.log` text and Windows Security JSON; flag brute-force, lockout, and success-after-failure patterns |
| `scripts/parse_logs.py` | CLI wrapper for the parser |
| `scripts/linux_hardening_check.sh` | Read-only Linux baseline snapshot |
| `scripts/windows_hardening_check.ps1` | Read-only Windows policy, firewall, BitLocker, and audit snapshot |
| `scripts/export_windows_events.ps1` | Export Event IDs 4624/4625/4740 to JSON for the parser |
| `labs/04-log-analysis/data/` | Synthetic sample logs for practice and tests |
| `tests/` | Parser and script tests |

Run the sample parser from the repository root:

```bash
python3 -m pip install -r requirements-dev.txt
python3 scripts/parse_logs.py \
  --linux labs/04-log-analysis/data/sample-auth.log \
  --windows labs/04-log-analysis/data/sample-windows-security.json \
  --year 2026
python3 -m pytest -q
python3 -m ruff check .
```

The sample logs are synthetic. They exist so the parser and tests can run before you export anything from your own VMs.

GitHub Actions runs the same tests and lints on push and pull request.

## Ethics and scope

- Scan, probe, and generate failed logons **only** against VMs and accounts you own in this lab.
- Keep the attacker VM on the isolated host-only or internal network. Do not bridge it to a home, school, employer, or public network.
- Do not scan addresses you do not own, including cloud lab ranges, neighbor Wi-Fi, or production systems.
- Do not reuse lab passwords, recovery keys, or exported logs that contain secrets in this public repository.
- Get written authorization before any testing outside this lab. Curiosity is not authorization.

If a step would touch a system you do not own, stop and redesign the exercise so it stays inside the lab.

## Repository status

This repository currently holds the lab design, procedures, templates, sample data, and helper scripts. Lab completion notes, screenshots, and scan results belong in the findings templates **after** the work is done on the isolated VMs.

## License

MIT License. See [LICENSE](LICENSE). Copyright (c) 2026 Collin Robinson.
