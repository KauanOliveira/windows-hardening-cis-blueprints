# CIS Controls v8.1 Mapping Matrix

This matrix maps each blueprint and operational script in this repository to **CIS Critical Security Controls v8.1** safeguards, tracking the real-world maturity path from zero-friction controls to strict allowlisting.

| Artifact | Focus | CIS v8.1 Safeguard | Implementation Group | Status |
| :--- | :--- | :--- | :--- | :--- |
| `applocker/allow-all-deny-pip` | Surgical block on unauthorized `pip` binaries | **2.5** Allowlist Authorized Software (Transitional) | IG2 / IG3 | Ready |
| `applocker/allow-all-deny-appdata` | Block user-writable `AppData` execution with Publisher exceptions | **2.5** Allowlist Authorized Software / **10.5** Anti-Exploitation | IG2 / IG3 | Ready |
| `applocker/scripts/Deploy-AppLockerPolicy.ps1` | Safe `AuditOnly` / `Enabled` rollout with `-WhatIf` and `-Merge` | **4.1** Establish and Maintain a Secure Configuration Process | IG1 / IG2 / IG3 | Ready |
| `applocker/scripts/Get-AppLockerAuditEvents.ps1` | Aggregate Event IDs `8003`/`8004` and extract FQBNs | **8.2** Collect Audit Logs / **8.5** Detailed Audit Logs | IG1 / IG2 / IG3 | Ready |
| `applocker/cis-workstation-baseline` | Strict CIS allowlist baseline for corporate workstations | **2.5** / **2.7** Allowlist Authorized Software & Scripts | IG2 / IG3 | Planned |
| `gios/cis-hardening-templates` | Sanitized Windows GPO hardening templates (CIS Benchmarks) | **4.1** / **4.8** Secure Configuration & Service Hardening | IG1 / IG2 / IG3 | Planned |
