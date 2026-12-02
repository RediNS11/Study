## Exercise 3: Off-Hours Logon & Privilege Escalation (`PC-FIN-02`)

### Context
- `carlos` is a finance clerk (`PC-FIN-02`), normal working hours `08:00–18:00`.
- `svc_backup` is the automated nightly backup service account.
- `10.10.30.x` is the internal network; `185.220.101.4` is an external IP address.

### Log Sequence
1. `22:00` | `SRV-BACKUP` | `svc_backup` | Incremental backup job completed: `SUCCESS`
2. `23:14` | `PC-FIN-02` | `carlos` | Logon from external IP `185.220.101.4`: `SUCCESS`
3. `23:16` | `PC-FIN-02` | `carlos` | Process spawned: `powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...`
4. `23:18` | `DC-CORP` | `carlos` | Added user `carlos` to group `Domain Admins`: `SUCCESS`

### Analysis & Containment
- **Normal noise vs. attack chain:** Event **1** is normal automated backup noise. Events **2, 3, and 4** form the attack chain: an anomalous off-hours logon from an external IP, followed by an encoded PowerShell script execution and privilege escalation on the Domain Controller (`DC-CORP`).
- **Impact of Event 4:** Adding `carlos` to `Domain Admins` grants unrestricted administrative privileges across the entire corporate network.
- **Containment steps:** Block `185.220.101.4` on the firewall, immediately remove `carlos` from `Domain Admins` and disable the account (and audit for any newly created persistence accounts), and isolate `PC-FIN-02` for malware/forensic cleanup.
