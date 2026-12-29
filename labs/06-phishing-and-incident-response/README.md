# Lab 06 — Phishing and incident response

## Objective

Practice a phishing triage checklist and write an incident-response playbook that follows NIST SP 800-61 phases. Use lab mail, screenshots you create, or a written scenario. Do not send phishing messages to real people.

NIST SP 800-61 Revision 2 describes Preparation; Detection and Analysis; Containment, Eradication, and Recovery; and Post-Incident Activity. Revision 3 aligns incident response with the NIST Cybersecurity Framework 2.0 functions. This lab uses the Rev. 2 phases because they map cleanly to a home-lab playbook, and it notes the CSF 2.0 functions beside each phase.

## Prerequisites

- Labs 01–04 completed so you can collect Windows and Linux logs if the scenario needs them
- A written phishing scenario, or a message you send **to your own lab mailbox only**
- The findings template in this file
- Optional: Lab 05 scan notes if the scenario includes a vulnerable lab host

## Ethics

- Do not phish classmates, coworkers, family, or anyone else.
- Do not register look-alike domains or send mail outside accounts you own.
- If you build a sample message, keep it in the lab and label it as a training sample.

## Procedure

### 1. Prepare a lab scenario

Write a short scenario, for example:

> A lab user reports an email that asks them to reset a `lab.local` password on a look-alike page. The user is unsure whether they typed a password.

Create a training message in a local text file or a lab-only mailbox. Include headers you invent for the exercise, and mark the file `TRAINING SAMPLE`.

### 2. Triage checklist

Work the checklist in order. Stop and escalate in the playbook if any high-risk answer is yes.

**Message**

- [ ] Who reported it, and when?
- [ ] Sender display name vs. actual From address
- [ ] Reply-To or Return-Path different from From?
- [ ] Look-alike domain, unexpected TLD, or misspelling?
- [ ] Urgent language, secrecy, or a threat?
- [ ] Unexpected attachment or link?
- [ ] Link text vs. actual URL
- [ ] Does the message ask for a password, MFA code, or payment?

**Recipient actions**

- [ ] Did the user open the message only?
- [ ] Did the user click a link?
- [ ] Did the user enter credentials or an MFA code?
- [ ] Did the user open an attachment or enable macros?
- [ ] Did the user grant an OAuth / app consent prompt?

**Technical checks (lab systems you own)**

- [ ] Windows `4624` / `4625` / `4740` around the reported time
- [ ] Linux `auth.log` around the reported time
- [ ] Mail headers if you have a lab mail store
- [ ] Browser history or download folder on the lab client, if the scenario includes a click

**Triage decision**

- [ ] Benign / spam — close with a note
- [ ] Suspicious — contain and investigate
- [ ] Confirmed incident — follow the playbook

### 3. IR playbook (NIST SP 800-61 phases)

Copy this playbook into your notes and fill it for the scenario.

#### Phase 1 — Preparation (CSF: Govern, Identify, Protect)

- Lab contacts: who is the reporter, who is the admin
- Asset list: `WIN-DC`, `WIN-CLIENT`, `UBUNTU-SRV`, mail store
- Log sources: Windows Security, Linux `auth.log`, firewall
- Snapshots and backups
- Out-of-band communication method if email is untrusted

#### Phase 2 — Detection and Analysis (CSF: Detect)

- Record the report time and the first observed artifact
- Preserve the original message and headers
- Determine whether credentials, malware, or only a click occurred
- Correlate logon events with the reported time
- Assign a severity: low / medium / high
- Decide whether this is an incident

#### Phase 3 — Containment, Eradication, and Recovery (CSF: Respond, Recover)

**Containment**

- Disable or reset the affected lab account
- Revoke sessions if the lab identity provider supports it
- Isolate the lab client from other VMs if malware is suspected
- Block the training URL or sender on the lab mail path

**Eradication**

- Remove the message from the lab mailbox
- Delete dropped files if the scenario includes them
- Patch or reconfigure the issue that made the lure believable, if any

**Recovery**

- Restore the account with a new lab password and MFA if you enabled it
- Return the client to the network after checks
- Watch logs for repeat logons or lockouts

#### Phase 4 — Post-incident activity (CSF: Identify, Govern)

- Timeline
- What worked and what slowed you down
- Control gaps (MFA, mail filtering, user reporting path)
- Playbook updates
- A short lessons-learned note

### 4. Tabletop the scenario

Walk the checklist and playbook out loud or in writing. If the scenario includes a credential entry, generate a lab logon from `KALI` or another VM and use Lab 04 skills to find it. Keep every action inside the lab.

## Verification

- [ ] The scenario and any sample message are labeled as training material.
- [ ] No message was sent to a real third party.
- [ ] The triage checklist is filled for the scenario.
- [ ] The playbook has notes under all four NIST SP 800-61 phases.
- [ ] Severity and incident / not-incident decision are recorded.
- [ ] Lessons learned name at least one control you would add to the lab.

## What I learned / findings

> **Template — fill this in after you complete the lab.**  
> Do not paste real personal email, credentials, or messages from other people.

- Date completed:
- Scenario summary:
- Training sample location:
- Triage decision and severity:
- User actions (opened / clicked / entered credentials / opened attachment):
- Logs reviewed:
- Containment actions:
- Eradication and recovery:
- Lessons learned:
- Playbook changes:
- What I learned:
- Evidence filenames (optional, local only):

## References

- [NIST SP 800-61 Rev. 2, Computer Security Incident Handling Guide](https://csrc.nist.gov/pubs/sp/800/61/r2/final)
- [NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
- [CISA phishing guidance](https://www.cisa.gov/topics/cybersecurity-best-practices/phishing)
- [Microsoft: event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft: event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
