# Active Directory & Identity Management Analysis

## Case 3: Password Spraying & Privilege Persistence (`dfernandez` / `backup_sys`)

### Context
- `DC-01` is the corporate Domain Controller.
- `185.220.101.44` is an external IP address.
- Windows Event IDs: `4625` (Failed logon), `4624` (Successful logon), `4720` (User account created), `4732` (Member added to a security-enabled local group).

### Active Directory & Security Log Sequence
1. `03:14:01` | `DC-01` | `Event 4625` | User `alopez` failed logon from `185.220.101.44` (Wrong password)
2. `03:14:03` | `DC-01` | `Event 4625` | User `bmartinez` failed logon from `185.220.101.44` (Wrong password)
3. `03:14:05` | `DC-01` | `Event 4625` | User `cgomez` failed logon from `185.220.101.44` (Wrong password)
4. `03:14:07` | `DC-01` | `Event 4624` | User `dfernandez` **successful** logon from `185.220.101.44`
5. `03:18:22` | `DC-01` | `Event 4720` | New user account `backup_sys` created by `dfernandez`
6. `03:18:45` | `DC-01` | `Event 4732` | User `backup_sys` added to `Administrators` group by `dfernandez`

### Analysis & Containment
- **Events 1–4 (Password Spraying & Compromise):** Single failed login attempts across multiple accounts (`alopez`, `bmartinez`, `cgomez`) at `03:14` from an external IP indicate **password spraying**—evading per-user lockout thresholds (`4740`) until succeeding with `dfernandez` (`4624`).
- **Events 5–6 (Persistence & Privilege Escalation):** Four minutes after logging in, the attacker created a stealthy-named account (`backup_sys`, `4720`) and added `backup_sys` to `Administrators` (`4732`) to establish privileged persistence.
- **Containment:** Block `185.220.101.44` at the perimeter/VPN firewall, immediately disable `dfernandez` and `backup_sys` (removing `backup_sys` from `Administrators`), force password resets/MFA review, and audit further activity on `DC-01`.
