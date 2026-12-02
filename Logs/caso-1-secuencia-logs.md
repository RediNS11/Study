# Log Analysis Practice — Blue Team / IT Support

Practical exercises focused on separating operational noise from anomalies, identifying attack chains, and defining logical containment steps.

---

## Exercise 1: Phishing & Reverse Shell (`PC-RRHH-03`)

### Context
- `ana` is an HR analyst (`PC-RRHH-03`).
- `soporte_it` is the shared Help Desk account.
- `10.10.20.x` is the internal office network; `45.33.12.88` is an external IP address.

### Log Sequence
1. `14:02` | `PC-RRHH-03` | User `ana` | Logon from `10.10.20.15`: SUCCESS
2. `14:05` | `SRV-CORREO` | User `ana` | Opened attachment `CV_Postulante_2026.pdf.exe` from Outlook: SUCCESS
3. `14:05` | `PC-RRHH-03` | User `ana` | Process spawned: `cmd.exe` (Parent: `CV_Postulante_2026.pdf.exe`)
4. `14:06` | `PC-RRHH-03` | User `ana` | Outbound connection to `45.33.12.88:4444`: SUCCESS
5. `14:15` | `SRV-IMPRESION` | User `ana` | Print job sent `Nomina_Noviembre.pdf`: SUCCESS
6. `14:22` | `PC-RRHH-03` | User `soporte_it` | Remote logon from `10.10.10.5` (Help Desk): SUCCESS

### Analysis & Containment
- **Where normality breaks & attack chain:** Starts at event **2** with a double extension disguised as a PDF (`CV_Postulante_2026.pdf.exe`), spawns a command shell (`cmd.exe`) at event **3**, and opens an outbound connection to an external IP on port `4444` at event **4**.
- **Normal noise (false positives):** Events **1** (routine internal logon), **5** (normal HR print job), and **6** (internal Help Desk remote support).
- **First logical containment step:** Terminate/block the outbound connection to `45.33.12.88` on the firewall, isolate `PC-RRHH-03` and `ana`'s session for malware analysis/cleanup without disrupting company-wide services, and remove the malicious email.

---

## Exercise 2: Potential Data Exfiltration (`PC-DEV-01`)

### Context
- `lucas` is a developer (`PC-DEV-01`).
- `actualizador_auto` is a normal scheduled maintenance task every Monday at `08:00`.
- `192.168.1.50` is an internal file server; `91.214.x.x` is an external IP address.

### Log Sequence
1. `08:00` | `PC-DEV-01` | `actualizador_auto` | Software update installed: SUCCESS
2. `08:15` | `PC-DEV-01` | `lucas` | Local logon: SUCCESS
3. `08:20` | `192.168.1.50` | `lucas` | Bulk read of 4,500 files in shared folder: SUCCESS
4. `08:22` | `PC-DEV-01` | `lucas` | Outbound connection to `91.214.x.x` (large data transfer): SUCCESS

### Analysis
- **Normal noise:** Events **1** (scheduled Monday update) and **2** (routine morning logon).
- **Anomalous behavior:** Events **3** and **4** show a sudden bulk read of 4,500 internal files followed two minutes later by a large outbound transfer to an external IP (`91.214.x.x`), a classic pattern of data exfiltration.

### Key Takeaway
"Noise" is any activity that aligns with the normal role of the host, the user's duties, and the expected time/context.
