# Active Directory & Identity Management Analysis

## Case 2: Repeated Service Ticket Requests & Service Account Abuse (`svc_sql_report`)

### Context
- `jramirez` is an IT support technician (`Soporte_IT` OU).
- `svc_sql_report` is a service account used by the reporting server (`SRV-SQL-01`).
- `DC-01` is the corporate Domain Controller.
- Windows Event IDs: `4625` (Failed logon), `4728` (Member added to a global security group), `4769` (Kerberos service ticket `TGS` requested).

### Active Directory & Security Log Sequence
1. `11:02:10` | `DC-01` | `Event 4625` | User `jramirez` failed logon from `PC-SOP-02` (Wrong password)
2. `11:02:15` | `DC-01` | `Event 4625` | User `jramirez` failed logon from `PC-SOP-02` (Wrong password)
3. `11:03:00` | `DC-01` | `Event 4728` | User `jramirez` was added to group `Local_Admins_Soporte` by `sysadmin_lead`
4. `14:20:05` | `DC-01` | `Event 4769` | Account `jramirez` requested Kerberos service ticket for `svc_sql_report` from `PC-SOP-02`
5. `14:20:06` | `DC-01` | `Event 4769` | Account `jramirez` requested Kerberos service ticket for `svc_sql_report` from `PC-SOP-02`
6. `14:20:07` | `DC-01` | `Event 4769` | Account `jramirez` requested Kerberos service ticket for `svc_sql_report` from `PC-SOP-02`

### Analysis & Remediation
- **Events 1–3 (Logon Noise & Scoped Group Assignment):** Two failed logon attempts (`4625`) from `PC-SOP-02` are routine noise. Adding `jramirez` to `Local_Admins_Soporte` (`4728`) is a scoped group assignment aligned with least privilege for support tasks (unlike `Domain Admins`), though it does not fix mistyped passwords.
- **Events 4–6 (Suspicious Rapid TGS Requests / Kerberoasting):** Rapid, repeated Kerberos service ticket requests (`4769`) within seconds for service account `svc_sql_report` from a workstation indicate potential **Kerberoasting** or enumeration against a service account.
- **Remediation:** Isolate `PC-SOP-02`, review `jramirez`'s session/activity, immediately rotate `svc_sql_report` with a strong password (updating the SQL reporting service configuration accordingly), and audit for unauthorized access.
