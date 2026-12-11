# SOC Monitoring & Threat Detection Lab (Wazuh)

A hands-on Security Operations Center (SOC) lab built on **Wazuh 4.7.5**. It covers agent deployment, file integrity monitoring, brute force detection, VirusTotal and Windows Defender integration, Windows Registry monitoring, and beginner threat hunting, with an incident response write-up.

**Author:** Badamasi Muntaka Muhammad
**Program:** Spectrazex SOC Analyst Training (Tasks 2 to 4)

---

## Table of Contents

1. [Objectives](#objectives)
2. [Lab Architecture](#lab-architecture)
3. [Setup](#setup)
4. [Detection Use Cases](#detection-use-cases)
5. [MITRE ATT&CK Mapping](#mitre-attck-mapping)
6. [Alert Summary](#alert-summary)
7. [Incident Response Case Study](#incident-response-case-study)
8. [SOC Concepts Reference](#soc-concepts-reference)
9. [Lessons Learned](#lessons-learned)
10. [Future Improvements](#future-improvements)

---

## Objectives

- Deploy a Wazuh manager and connect a Windows endpoint agent
- Monitor file and registry changes with File Integrity Monitoring (FIM)
- Detect brute force logon attempts from Windows Security events
- Enrich file alerts using the VirusTotal integration
- Collect Windows Defender events into Wazuh
- Perform basic threat hunting using MITRE ATT&CK data
- Document an incident following a SOC investigation workflow

## Lab Architecture

| Component | Details |
|---|---|
| SIEM / XDR | Wazuh 4.7.5 (manager name: `vm99`, `192.168.0.105`) |
| Endpoint | Windows 11 agent, `192.168.0.179` (agent name `MB`) |
| Integrations | VirusTotal (file hash lookups), Windows Defender (Operational event channel) |
| Data sources | Windows Event Logs, syscheck (FIM and registry), SCA, Defender logs |

```
 Windows 11 Endpoint (Wazuh Agent)
   |-- Windows Security / System events
   |-- Syscheck (files + registry)
   |-- Windows Defender Operational log
              |
              v
      Wazuh Manager (vm99)  ----> VirusTotal API
              |
              v
      Wazuh Dashboard (alerts, MITRE, threat hunting)
```

## Setup

1. Installed the Wazuh manager and dashboard on a Linux VM.
2. Deployed the Wazuh agent on a Windows 11 machine and confirmed the status is **active**.
3. Reviewed the default Security Configuration Assessment (SCA), which ran the CIS Microsoft Windows 11 Enterprise Benchmark.
4. Configured syscheck to monitor a test folder and a registry key.
5. Enabled the VirusTotal integration on the manager.
6. Added the Windows Defender Operational channel to the agent's `ossec.conf`.

<!-- TODO: add the exact config snippets you used (syscheck directories, registry_key, VirusTotal integration block, Defender localfile). -->

<img src="screenshots/agent-status.png" alt="Agent Status" width="800">

<img src="screenshots/dashboard.png" alt="Dashboard" width="800">

---

## Detection Use Cases

### 1. Brute Force Detection

| Field | Value |
|---|---|
| Windows Event ID | 4625 (failed logon) |
| Wazuh rule | 60122, "Logon failure - Unknown user or bad password" |
| Level | 5 (medium) |
| Account | `Muntaka/pc` |
| Source IP | `127.0.0.1` (local test, simulated by repeated bad-password logons) |
| Window | Jun 30, 2026, 22:47:30 to 22:48:56 (4 failures) |

**Analysis:** Repeated failed logons against the same account in a short window match the brute force pattern. The source being loopback confirms this was a controlled local test rather than a real external attacker. The dashboard recorded 6 authentication failures against 321 successes in the monitored period.

<img src="screenshots/brute-force.png" alt="Brute Force" width="800">

### 2. File Integrity Monitoring (FIM)

| Rule | Level | Meaning |
|---|---|---|
| 554 | 5 | File added to the system |
| 550 | 7 | Integrity checksum changed (modified) |
| 553 | 7 | File deleted |

**Monitored path:** `C:\Users\PC\Desktop\project\no access\kakasi\`
**Files tested:** `gh.txt`, `gsn.txt`, `new text document.txt`
**Timeframe:** Jun 29, 2026, 21:57 to 21:58

**Analysis:** FIM captured the full file lifecycle (create, modify, delete) with timestamps, file paths and the acting user. This is the same telemetry used to detect ransomware encryption, tampering with sensitive files and data staging.

<img src="screenshots/fim.png" alt="Fim" width="800">

### 3. VirusTotal Integration

The Wazuh VirusTotal module looks up file hashes whenever syscheck detects a new or changed file.

| Field | Value |
|---|---|
| File | `eicar.com.txt` / `eicar_com.zip` |
| Hash looked up | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| Result | 0 / 59 engines flagged the file |

> **Important finding:** This hash is the SHA-256 of an **empty (zero-byte) file**, not the real EICAR test string. The "clean" verdict is therefore correct for what was scanned, but it means the test file was not created properly. A genuine EICAR file (68 bytes) should be flagged by nearly every engine. See [Lessons Learned](#lessons-learned).

<!-- TODO: re-run this test with a valid EICAR file (real SHA-256 starts with 275a021b...), then replace the table above with the real detection ratio and add a new screenshot. -->

<img src="screenshots/virustotal.png" alt="Virustotal" width="800">

### 4. Windows Defender Integration

| Field | Value |
|---|---|
| Source | Windows Defender Operational log, collected through the Windows Event Channel |
| Rule 62123 (level 12) | Antimalware platform detected potentially unwanted software |
| Rule 62124 (level 3) | Antimalware platform performed an action to protect the system |
| Rule 62138 (level 3) | Antimalware engine used Dynamic Signature Service for definitions |
| Defender status | Threats quarantined and blocked, severity "Severe" |
| First alert | Jul 18, 2026, 06:28:21 |

**Analysis:** Defender detections reached Wazuh within seconds, giving the SOC a central view of endpoint protection events alongside other telemetry. Level 12 alerts like rule 62123 are the ones a triage queue should surface first.

<!-- TODO: the alert shows "software ()" with an empty name. Open the full log (data.win.eventdata) and add the actual threat name here. -->

<img src="screenshots/defender-detection.png" alt="Defender Detection" width="800">

<img src="screenshots/defender-wazuh-alert.png" alt="Defender Wazuh Alert" width="800">

### 5. Windows Registry Monitoring

| Field | Value |
|---|---|
| Key created | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Muntaka` |
| Values added | `skill = SOC`, `specialization = digital forensics` (REG_SZ) |
| Rule | 598, "Registry Key Entry Added to the System" |
| Level | 5 |
| Decoder | `syscheck_registry_key_added` |
| Timestamp | Jul 24, 2026, 15:25:45 |
| Compliance tags | PCI DSS 11.5, NIST 800-53 SI.7, HIPAA 164.312.c.1 |

**Analysis:** Registry changes are a common persistence and defense evasion vector (Run keys, services, security settings). Monitoring a test key proved the pipeline works end to end, from the change on the endpoint to the alert with full context.

<img src="screenshots/registry-editor.png" alt="Registry Editor" width="800">

<img src="screenshots/registry-alert.png" alt="Registry Alert" width="800">

### 6. Threat Hunting

Used the Wazuh **MITRE ATT&CK** dashboard with filters on `agent.id: 003` and `rule.mitre.id: exists`, plus free-text searches (for example `eicar.com`) over a defined time range, to pivot from alerts to related activity.

| Field | Value |
|---|---|
| Rule ID | 62123 |
| Description | Windows Defender: potentially unwanted software detected |
| Agent | MB |
| Severity | Severe |

<!-- TODO: confirm the MITRE technique shown in the alert's rule.mitre.* fields before listing one. T1204 (User Execution) was used in the original report; only keep it if the alert displays it. -->

<img src="screenshots/threat-hunting-filter.png" alt="Threat Hunting Filter" width="800">

<img src="screenshots/alert-details.png" alt="Alert Details" width="800">

---

## MITRE ATT&CK Mapping

| Use case | Tactic | Technique (typical mapping) | Status |
|---|---|---|---|
| Brute force logons | Credential Access | T1110 Brute Force | Reference mapping (rule 60122 itself shows no technique) |
| FIM file changes | Impact / Defense Evasion | T1485 Data Destruction, T1070 Indicator Removal | Reference mapping |
| Registry key creation | Persistence / Defense Evasion | T1112 Modify Registry | Reference mapping |
| Defender PUA detection | Execution | T1204 User Execution | **Verify** against the alert |

## Alert Summary

| Use case | Rule ID | Level | Event / source |
|---|---|---|---|
| Failed logon | 60122 | 5 | Windows Security 4625 |
| File added | 554 | 5 | Syscheck |
| File modified | 550 | 7 | Syscheck |
| File deleted | 553 | 7 | Syscheck |
| Registry key added | 598 | 5 | Syscheck (registry) |
| Defender PUA detected | 62123 | 12 | Defender Operational log |
| SCA benchmark score below 50% | 19004 | 7 | CIS Windows 11 benchmark |

---

## Incident Response Case Study

**Title:** Suspicious file detected on endpoint `MB`
**Detection source:** Wazuh FIM + VirusTotal
**Severity:** Medium (initial triage)

**Investigation workflow:**

1. **Alert triggered:** syscheck flagged a new file (`eicar.com.txt`) and the VirusTotal module queried its hash.
2. **Triage:** identified the affected host, user and path.
3. **Log analysis:** reviewed the FIM event and the VirusTotal response fields.
4. **Threat validation:** the hash returned 0/59 detections. Comparing the hash with known values showed it was the zero-byte file hash, so the sample was not a valid EICAR file.
5. **Containment:** none required, since the file was benign.
6. **Documentation:** recorded the finding, and corrected the test procedure.

**Outcome:** False positive from a malformed test file. No compromise.

---

## SOC Concepts Reference

### Alert investigation process

Alert triggered → Initial triage → Log analysis → Threat validation → IOC and behavior analysis → Containment → Escalation → Documentation and improvement

### Event vs. alert vs. incident

| | Definition | Example |
|---|---|---|
| **Event** | Anything that happens on a system | A successful login |
| **Alert** | A security tool flags an event as suspicious | Multiple failed logins in a short time |
| **Incident** | A confirmed security issue needing response | A compromised user account |

### SOC vs. SIEM

A **SIEM** is the platform that collects, correlates and analyzes log data. A **SOC** is the team, processes and technology that use it to monitor, detect, analyze and respond to threats.

### Key Windows Security Event IDs

| ID | Meaning |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4634 | Logoff |
| 4648 | Logon with explicit credentials |
| 4672 | Special (admin) privileges assigned |
| 4688 / 4689 | Process created / exited |
| 4720 | User account created |
| 4722 / 4725 | User account enabled / disabled |

### Brute force vs. credential stuffing

- **Brute force:** trial and error to guess a password (simple, dictionary, hybrid, reverse, rainbow table).
- **Credential stuffing:** automated reuse of stolen username and password pairs across services.

---

## Lessons Learned

- **Validate test samples.** The EICAR test returned a clean result because the file was empty. Always verify a sample's size and hash before trusting a detection result.
- **Context matters in triage.** A loopback source IP and a handful of failures indicate a test, not an attack. Thresholds and source context drive severity.
- **Layer your telemetry.** FIM, registry monitoring, Defender and threat intelligence each show a different part of the picture.
- **Keep reporting consistent.** Hosts, agents, dates and conclusions should match across screenshots and write-ups.

## Future Improvements

- [ ] Re-run the VirusTotal test with a valid EICAR file and document the detection
- [ ] Write a custom brute force rule using frequency and timeframe (for example 5 failures in 60 seconds), and include the XML
- [ ] Configure Active Response to block repeated offenders automatically
- [ ] Add email or Slack alerting for level 10+ alerts
- [ ] Monitor additional persistence keys (`Run`, `RunOnce`, services)
- [ ] Add Sysmon for richer process and network telemetry
- [ ] Build a custom dashboard for authentication and FIM activity

---

## Repository Structure

```
.
├── README.md
├── screenshots/
├── config/        # ossec.conf snippets
└── rules/         # custom Wazuh rules
```

## Disclaimer

This lab was performed in an isolated environment for educational purposes only.
