# Windows Hardening & CIS Blueprints

Production-tested **AppLocker policies**, **GPO hardening templates**, and **PowerShell SecOps tooling** aligned with **CIS Controls v8.1** -- engineered with a Policy-as-Code mindset.

> **Why this repo exists:** Most public hardening repositories dump strict allowlist XMLs that immediately break real corporate environments. This project focuses on **pragmatic, staged enforcement** -- starting with surgical, inverted baselines (`Allow All + Targeted Deny`) and maturing safely toward strict CIS allowlisting.

## Operational Workflow (Audit-to-Enforce)

```mermaid
flowchart LR
    A[Select Blueprint XML] --> B[Deploy in AuditOnly<br/>Deploy-AppLockerPolicy.ps1]
    B --> C[Collect Event IDs 8003/8004<br/>Get-AppLockerAuditEvents.ps1]
    C --> D{False Positives?}
    D -- Yes --> E[Add Publisher FQBN<br/>to Exceptions]
    E --> B
    D -- No --> F[Switch to Enabled<br/>with -Merge]
```

## Available Blueprints

### 1. AppLocker -- Inverted Baseline: Block `pip` (`applocker/allow-all-deny-pip`)
* **Use Case:** Curb shadow IT and unauthorized Python package installations without deploying a disruptive workstation-wide allowlist on Day 1.
* **Design Choice:** Denies `pip.exe`, `pip3.exe`, and `pip3.*.exe` strictly for `BUILTIN\Users` (`S-1-5-32-545`), preserving `SYSTem` and admin operations.
* **Known Limitation (Defense-in-Depth Note):** Blocking `pip*.exe` stops casual CLI usage, but does not prevent `python -m pip`. Pair this control with Script/DLL rules or outbound proxy/EDR controls for full coverage.

### 2. AppLocker -- Block User-Writable `AppData` (`applocker/allow-all-deny-appdata`)
* **Use Case:** Stop infostealers, ransomware droppers, and portable shadow IT executing out of `%OSDRIV%\Users**\AppData\*`.
* **Design Choice:** Uses `<Exceptions>` validated by **digital signature (Publisher)** rather than folder path so legitimate apps (OneDrive, Teams, VS Code) keep running without opening path-spoofing holes.

## Quick Start

Simulate a safe `AuditOnly` deployment (requires an elevated PowerShell prompt):

```powershell
.\applocker\scripts\Deploy-AppLockerPolicy.ps1 `
    -XmlPath ".\applocker\allow-all-deny-appdata\applocker-allow-all-deny-appdata.xml" `
    -Mode AuditOnly `
    -Merge `
    -WhatIf
```

Summarize the last 48 hours of Audit (`8003`) and Block (`8004`) events to extract Publisher FQBNs for tuning:

```powershell
.\applocker\scripts\Get-AppLockerAuditEvents.ps1 -Hours 48 -ExportCsv ".\triage.csv"
```

## Compliance Mapping

See [CIS Controls v8.1 Mapping Matrix](cis-mapping/controls-matrix.md) for safeguard alignment and roadmap status.

## Disclaimer

All policies default to **`AuditOnly`**. Always validate against your endpoint inventory and ensure the `AppIDSvc` service is running before enabling enforcement.
