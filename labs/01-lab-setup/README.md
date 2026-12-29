# Lab 01 — Lab setup

## Objective

Build an isolated virtual lab with a Windows Server / Active Directory VM, a Windows client, an Ubuntu server, and a Kali (or similar) attacker VM on a host-only network. Confirm the VMs can reach each other and cannot be used to scan systems outside the lab.

## Prerequisites

- A host computer you own, with enough RAM and disk for four VMs (16 GB RAM is comfortable; 8 GB can work if you run two VMs at a time)
- VirtualBox **or** Hyper-V
- ISO images you are licensed to use:
  - Windows Server (evaluation ISOs are fine for a lab)
  - Windows 10 or Windows 11
  - Ubuntu Server LTS
  - Kali Linux
- Local administrator rights on the host
- A note of the host-only range you will use (this guide uses `192.168.56.0/24`)

## Procedure

### 1. Install the hypervisor

1. Install VirtualBox or enable Hyper-V.
2. Confirm you can create a VM and attach an ISO.
3. Create a folder for VM disks that is **not** synced to a public cloud folder.

### 2. Create the isolated network

**VirtualBox**

1. Open **File → Tools → Network Manager** (or **Preferences → Network** on older builds).
2. Create a host-only adapter, or use the default `vboxnet0`.
3. Set IPv4 to `192.168.56.1` / `255.255.255.0`.
4. Leave DHCP on if you want automatic addresses during install, then switch lab VMs to static addresses before later labs.

**Hyper-V**

1. Open **Virtual Switch Manager**.
2. Create an **Internal** or **Private** switch named `Lab-Internal`.
3. Do not attach this switch to a physical NIC.

### 3. Create the four VMs

Create each VM with the isolated adapter only. Use NAT temporarily if the installer needs updates, then remove NAT before Lab 05.

| VM name | OS | vCPU | RAM | Disk | Role |
| --- | --- | --- | --- | --- | --- |
| `WIN-DC` | Windows Server | 2 | 4 GB | 60 GB | AD DS, DNS |
| `WIN-CLIENT` | Windows 10/11 | 2 | 4 GB | 60 GB | Domain client |
| `UBUNTU-SRV` | Ubuntu Server LTS | 1 | 2 GB | 25 GB | SSH and Linux logs |
| `KALI` | Kali Linux | 2 | 2 GB | 40 GB | Scanning and attack simulation |

Suggested static addresses:

- `WIN-DC`: `192.168.56.10`
- `WIN-CLIENT`: `192.168.56.20`
- `UBUNTU-SRV`: `192.168.56.30`
- `KALI`: `192.168.56.40`

Use a lab-only local account on each VM. Do not reuse a personal or work password.

### 4. Promote the domain controller

On `WIN-DC`:

1. Set the hostname to `WIN-DC` and the static IP above.
2. Install the **Active Directory Domain Services** role.
3. Promote the server to a new forest. A lab name such as `lab.local` is fine.
4. Set DNS to itself (`192.168.56.10`).
5. Create lab users, for example `labadmin` and `labuser`. Do not use these names or passwords outside the lab.

### 5. Join the Windows client

On `WIN-CLIENT`:

1. Set hostname `WIN-CLIENT` and IP `192.168.56.20`.
2. Set DNS to `192.168.56.10`.
3. Join `lab.local`.
4. Sign in with a domain lab account.

### 6. Prepare Ubuntu and Kali

On `UBUNTU-SRV`:

1. Set hostname `ubuntu-srv` and IP `192.168.56.30`.
2. Install OpenSSH Server.
3. Confirm you can SSH from the host or from another lab VM.

On `KALI`:

1. Set hostname `kali` and IP `192.168.56.40`.
2. Leave the VM powered off until a lab needs it.
3. Confirm it has **no** bridged adapter.

### 7. Snapshot the clean lab

1. Shut down or save each VM.
2. Take a snapshot named `clean-install`.
3. Record the snapshot names in your findings template.

## Verification

Run these checks from inside the lab and record **your** output in the findings template. This guide does not include completed results.

- [ ] Each VM has only the isolated adapter, or NAT is disabled.
- [ ] `WIN-CLIENT` resolves `lab.local` and can sign in with a domain account.
- [ ] `ping 192.168.56.10` from `UBUNTU-SRV` and `KALI` succeeds.
- [ ] `KALI` cannot reach a public address while it is on host-only only (for example `ping 1.1.1.1` fails).
- [ ] SSH to `192.168.56.30` works from another lab VM.
- [ ] Snapshots exist for all four VMs.

Useful commands:

```powershell
# Windows
ipconfig /all
nltest /dsgetdc:lab.local
```

```bash
# Linux
ip -br addr
ping -c 3 192.168.56.10
ssh labadmin@192.168.56.30
```

## What I learned / findings

> **Template — fill this in after you complete the lab.**  
> The prompts below are blank on purpose. They are not completed results.

- Date completed:
- Hypervisor used:
- Host-only / internal range:
- VM names and IPs actually assigned:
- Domain name:
- Snapshot names:
- Isolation check (could Kali reach the internet?):
- Problems encountered:
- What I learned:
- Evidence filenames (optional, local only):

## References

- [VirtualBox host-only networking](https://www.virtualbox.org/manual/ch06.html)
- [Hyper-V virtual switch types](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/plan/plan-hyper-v-networking-in-windows-server)
- [Install Active Directory Domain Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/install-active-directory-domain-services--level-100-)
- [Ubuntu Server documentation](https://ubuntu.com/server/docs)
- [Kali Linux documentation](https://www.kali.org/docs/)
