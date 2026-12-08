# Email Security & Phishing Analysis

## Case 1: Display Name Spoofing & Credential Harvesting Link (`mrodriguez`)

### Context
- `mrodriguez@corp.local` (Accounting) reported a suspicious email claiming to be from IT Helpdesk (`corp-global.com`).

### Indicators Observed
1. `Display From:` `IT Helpdesk <it-support@corp-global.com>`
2. `Return-Path:` `<bounce-9921@mail-secure-verify.net>`
3. `Authentication-Results:` `spf=fail (sender IP 198.51.100.77 is not authorized) | dkim=none | dmarc=fail`
4. `Subject:` `URGENT: Password expires in 1 hour - Action Required`
5. `Body Link:` Displays `https://portal.corp-global.com/reset`, points to `http://198.51.100.77/login/microsoft365.php`

### Analysis & Response
- **Spoofing & Authentication Failure:** While the display name mimics `corp-global.com`, the `Return-Path` domain and failing `SPF`/`DMARC` checks show `198.51.100.77` is unauthorized to send on its behalf.
- **Social Engineering & Deceptive Link:** The subject creates artificial **urgency** (`1 hour`), while the link uses **deceptive link text** masking a raw `http://` IP address hosting a credential-harvesting login page.
- **Immediate Actions (Credential Entered):** Force an immediate password reset, revoke active sessions/tokens, review MFA logs and recent sign-ins for `mrodriguez`, and block `198.51.100.77` / the phishing URL at email/web security controls.
