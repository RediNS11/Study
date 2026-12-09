# Email Security & Phishing Analysis

## Case 2: Typosquatting Domain & Malicious `.lnk` Attachment (`jsanchez`)

### Context
- `jsanchez@corp.local` (Purchasing) received an invoice email supposedly from a supplier (`acme-supplies.com`).

### Indicators Observed
1. `Display From:` `ACME Billing <billing@acrne-supplies.com>`
2. `Return-Path:` `<billing@acrne-supplies.com>`
3. `Authentication-Results:` `spf=pass (sender IP 203.0.113.88 is authorized for acrne-supplies.com) | dkim=pass | dmarc=pass`
4. `Subject:` `Overdue Invoice #INV-8841 - Payment Receipt Attached`
5. `Attachment:` `Invoice_8841_Details.pdf.lnk` (`14 KB`)

### Analysis & Response
- **Typosquatting despite passing auth:** `acrne-supplies.com` mimics `acme-supplies.com` (`rn` vs. `m`). Passing SPF, DKIM, and DMARC only proves the sender is authorized for the spoofed domain, not that it is the real vendor.
- **Deceptive attachment (`.pdf.lnk`):** The double extension disguises a Windows shortcut (`.lnk`) as a PDF document (`14 KB`), a common vector for triggering hidden commands or malware execution.
- **Containment & next steps:** Purge the message from the mailbox, search for similar emails across other users, and block the malicious domain/sender. Isolate and inspect the endpoint if the user opened the `.lnk` file or if suspicious activity is observed.
