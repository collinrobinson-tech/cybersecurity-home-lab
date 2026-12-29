# Lab 03 — Linux hardening

## Objective

Harden `UBUNTU-SRV` with SSH restrictions, UFW, fail2ban, updates, and a least-privilege sudo user. Use the read-only checker script to record the before and after state.

## Prerequisites

- Lab 01 completed: `UBUNTU-SRV` at `192.168.56.30` on the isolated network
- Console or SSH access with a lab admin account
- Snapshot of the Ubuntu VM
- This repository cloned or copied onto the Ubuntu VM, or the checker script copied over

## Procedure

Keep a console session open while you change SSH. A bad SSH setting can lock you out of a remote session.

### 1. Record the starting state

```bash
sudo bash scripts/linux_hardening_check.sh --report-only
```

Save the output in your notes.

### 2. Updates

Temporarily attach NAT if the isolated network has no package mirror, then:

```bash
sudo apt update
sudo apt upgrade -y
sudo apt install -y unattended-upgrades ufw fail2ban
sudo dpkg-reconfigure -plow unattended-upgrades
```

Remove NAT again when updates finish.

### 3. Users and sudo

1. Create a named admin user if you are still using a shared install account.
2. Add that user to the `sudo` group.
3. Confirm `sudo` asks for a password.
4. Avoid `NOPASSWD` rules unless you document why the lab needs one.

```bash
sudo adduser labadmin
sudo usermod -aG sudo labadmin
id labadmin
sudo -l -U labadmin
```

### 4. SSH

Edit `/etc/ssh/sshd_config` or a drop-in under `/etc/ssh/sshd_config.d/`:

```text
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication yes
MaxAuthTries 3
X11Forwarding no
```

Leave `PasswordAuthentication yes` until key login works. Then:

1. Generate a key on your admin workstation or another lab VM: `ssh-keygen -t ed25519`
2. Copy it: `ssh-copy-id labadmin@192.168.56.30`
3. Confirm key login works in a **second** terminal.
4. Set `PasswordAuthentication no`.
5. Reload SSH: `sudo systemctl reload ssh`

Never disable password login until you have a working key and a console fallback.

### 5. UFW

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 192.168.56.0/24 to any port 22 proto tcp
sudo ufw enable
sudo ufw status verbose
```

Allow only the lab subnet to SSH. Do not expose SSH to a bridged or public interface.

### 6. fail2ban

Create `/etc/fail2ban/jail.local`:

```ini
[sshd]
enabled = true
port = ssh
maxretry = 5
findtime = 10m
bantime = 15m
```

```bash
sudo systemctl enable --now fail2ban
sudo fail2ban-client status sshd
```

### 7. Re-run the checker

```bash
sudo bash scripts/linux_hardening_check.sh --report-only
```

Compare the output with the starting snapshot.

## Verification

- [ ] Root cannot SSH in (`PermitRootLogin no`).
- [ ] Key-based SSH as `labadmin` works.
- [ ] Password SSH fails after you disable it.
- [ ] UFW is active and SSH is limited to `192.168.56.0/24`.
- [ ] fail2ban `sshd` jail is active.
- [ ] `unattended-upgrades` is installed.
- [ ] The named admin user can `sudo`; a non-sudo lab user cannot.

Optional lockout test from `KALI` (lab only):

```bash
for i in 1 2 3 4 5 6; do
  ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no baduser@192.168.56.30
done
sudo fail2ban-client status sshd
```

Unban the Kali address afterward if you still need it:

```bash
sudo fail2ban-client set sshd unbanip 192.168.56.40
```

## What I learned / findings

> **Template — fill this in after you complete the lab.**  
> Paste your own checker output if you want. Do not paste private keys.

- Date completed:
- Ubuntu version:
- Starting checker summary:
- SSH settings applied:
- UFW rules:
- fail2ban jail settings:
- Update / unattended-upgrades state:
- Users and sudo notes:
- Ending checker summary:
- What I learned:
- Evidence filenames (optional, local only):

## References

- [Ubuntu Server security](https://ubuntu.com/server/docs/security-introduction)
- [OpenSSH sshd_config](https://man.openbsd.org/sshd_config)
- [UFW documentation](https://help.ubuntu.com/community/UFW)
- [fail2ban](https://github.com/fail2ban/fail2ban)
- [CIS Ubuntu Linux Benchmark](https://www.cisecurity.org/benchmark/ubuntu_linux)
