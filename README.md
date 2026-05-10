# Windows-Event-Log-Threat-Hunting# 🔎 Windows Event Log Threat Hunting Lab

> **SOC Analysis Lab** | Splunk SIEM · Windows Event Logs · Advanced SPL · Threat Hunting

---

## 📌 Overview

In this lab, I performed **advanced threat hunting** using Splunk against Windows Event Logs. The goal was to identify malicious activity hidden within 30,000+ events by developing complex SPL queries and building detection logic around critical Windows Event IDs.

---

## 🎯 Objectives

- Ingest and index Windows Security Event Logs in Splunk
- Develop advanced SPL queries to hunt for malicious activity
- Investigate suspicious PowerShell executions and process creations
- Detect unauthorized access and privilege escalation attempts
- Monitor audit policy changes and permission modifications
- Build dashboards to visualize anomalies in user behavior

---

## 🧰 Tools Used

| Tool | Purpose |
|------|---------|
| **Splunk Enterprise** | SIEM platform for log analysis and threat hunting |
| **SPL** | Advanced Search Processing Language queries |
| **Windows Event Logs** | Primary log source (Security, System, PowerShell) |
| **MITRE ATT&CK** | Framework for mapping detected techniques |

---

## 🔬 Key Windows Event IDs Monitored

| Event ID | Description | Why It Matters |
|----------|-------------|----------------|
| **4624** | Successful Logon | Detect unauthorized access and lateral movement |
| **4625** | Failed Logon | Detect brute-force attempts |
| **4688** | Process Creation | Detect malicious process execution |
| **4698** | Scheduled Task Created | Detect persistence mechanisms |
| **4907** | Audit Policy Changed | Detect tampering with security logging |
| **4720** | User Account Created | Detect unauthorized account creation |

---

## 🚀 Step-by-Step Walkthrough

### Step 1: Log Ingestion

Configured Splunk to ingest Windows Security Event Logs from multiple sources:

```ini
[WinEventLog://Security]
index = windows_logs
disabled = false

[WinEventLog://System]
index = windows_logs
disabled = false

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
index = windows_logs
disabled = false
```

---

### Step 2: Advanced SPL Threat Hunting

#### 🔍 Hunt 1 — Suspicious Logon Activity (Event ID 4624)

```spl
index=windows_logs EventCode=4624
| stats count by Account_Name, Logon_Type, src_ip
| where count > 20 AND Logon_Type=3
| sort - count
```

Detected accounts with unusual numbers of network logons — indicator of lateral movement.

---

#### 🔍 Hunt 2 — Malicious Process Creation (Event ID 4688)

```spl
index=windows_logs EventCode=4688
| search Process_Command_Line="*powershell*" OR Process_Command_Line="*cmd*" OR Process_Command_Line="*wscript*"
| stats count by Account_Name, New_Process_Name, Process_Command_Line
| sort - count
```

Identified suspicious PowerShell executions and distinguished malicious commands from legitimate Windows Update processes.

---

#### 🔍 Hunt 3 — Audit Policy Tampering (Event ID 4907)

```spl
index=windows_logs EventCode=4907
| stats count by Account_Name, Object_Name, New_Sd
| sort - count
```

Detected unauthorized modifications to object audit policies — a common attacker technique to cover tracks.

---

#### 🔍 Hunt 4 — Brute Force Detection (Event ID 4625)

```spl
index=windows_logs EventCode=4625
| stats count by Account_Name, src_ip, Failure_Reason
| where count > 5
| sort - count
```

Identified accounts with repeated failed logon attempts from the same source IP.

---

### Step 3: Filtering Through 30,000+ Events

Developed complex SPL to filter signal from noise across a massive dataset:

```spl
index=windows_logs EventCode=4688
| search NOT (Process_Command_Line="*MoUsoCoreWorker*" OR Process_Command_Line="*Windows Update*")
| search Process_Command_Line="*-enc*" OR Process_Command_Line="*bypass*" OR Process_Command_Line="*hidden*"
| table _time, Account_Name, New_Process_Name, Process_Command_Line
| sort - _time
```

This query filters out known legitimate processes and surfaces only suspicious encoded or obfuscated commands.

---

### Step 4: Dashboard & Visualization

Built interactive Splunk dashboards including:

- **Login anomaly timechart** — spikes in logon activity by hour
- **Top processes** — most executed processes by user
- **Failed logon map** — source IPs with most failures
- **Audit change tracker** — timeline of security policy modifications

---

## 🧠 MITRE ATT&CK Mapping

| Technique | ID | Event ID | Description |
|-----------|----|----------|-------------|
| Brute Force | T1110 | 4625 | Repeated failed logon attempts |
| Lateral Movement | T1021 | 4624 | Unusual network logons |
| PowerShell Execution | T1059.001 | 4688 | Suspicious PowerShell commands |
| Scheduled Task | T1053 | 4698 | Persistence via scheduled tasks |
| Indicator Removal | T1070 | 4907 | Audit policy modifications |

---

## 🔍 Key Findings

| Finding | Details |
|---------|---------|
| Total events analyzed | 30,000+ |
| Suspicious PowerShell executions | Encoded commands with `-enc` flag |
| Logon anomalies detected | Unusual Logon Type 3 (Network) spikes |
| Audit tampering detected | Event 4907 modifications outside business hours |
| False positives filtered | Windows Update, MoUsoCoreWorker excluded |

---

## 📚 What I Learned

- Writing complex SPL queries to analyze high-volume Windows event logs
- Distinguishing malicious activity from legitimate system processes
- Using Event IDs as detection primitives for threat hunting
- Building Splunk dashboards for security operations visibility
- Mapping detected behaviors to MITRE ATT&CK techniques
- Reducing false positives through targeted exclusion filters

---

## 👤 Author

**Abdelrahman Mohamed Hussein** — SOC Analyst  
[LinkedIn](https://www.linkedin.com/in/abd-el-rahman-mohamed-hussein-a6071b256) | [GitHub](https://github.com/abdelrahman-28m)
