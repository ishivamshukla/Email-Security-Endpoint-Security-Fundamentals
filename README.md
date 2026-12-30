# Cybersecurity Guide: Email Security & Endpoint Security Fundamentals

**Learning track:** SOC Level 1 / Junior SOC Analyst  
**Purpose:** Interview preparation, conceptual understanding, practical investigation, and SOC-style reporting  
**Coverage:** 15 Email Security topics + 16 Endpoint Security topics

> This guide is written for defensive cybersecurity learning. Use the tools only on systems, accounts, files, and networks you own or are explicitly authorized to investigate. Product features and licensing can vary by version and organization.

---

# How to use this guide

For every topic, prepare to explain:

1. **What it is** – a clear definition in your own words.
2. **Why it matters** – the risk it addresses.
3. **How it works** – the main technical workflow.
4. **What a SOC analyst checks** – evidence, telemetry, and investigation steps.
5. **How to respond** – safe containment, escalation, and recovery.
6. **An example** – a realistic scenario you can explain in an interview.

A strong interview answer is structured, evidence-based, and avoids claiming that one indicator alone proves an attack.

---

# PART A — SECTION 1: EMAIL SECURITY FUNDAMENTALS

## Learning objectives

After this section, you should be able to explain email delivery, common email protocols, message headers, SPF, DKIM and DMARC, phishing and business email compromise, email security gateways, and the investigation and response process for suspicious messages.

## Topic 1 — Introduction to Email Security

### Definition

Email security is the set of technologies, policies, and operational practices used to protect email accounts, messages, mail systems, and users from threats. It aims to protect confidentiality, integrity, and availability while reducing fraud, malware delivery, account compromise, and data leakage.

### Why email is a major attack surface

- Email is used for identity verification, business communication, password resets, invoices, and file exchange.
- A message can carry a malicious link or attachment.
- Attackers can impersonate trusted people or organizations.
- A compromised mailbox can be used to attack colleagues, customers, or suppliers.
- Users may trust a message because it appears to come from a known sender.

### Common email threats

| Threat | Meaning | Example |
|---|---|---|
| Phishing | Deceiving a user into taking an unsafe action | Fake login page |
| Spear phishing | Targeted phishing aimed at a specific person or team | Message tailored to payroll staff |
| Spoofing | Falsifying or manipulating sender identity | Forged sender domain |
| Business Email Compromise (BEC) | Fraud using impersonation or a compromised business mailbox | Fake supplier bank-detail change |
| Malware delivery | Sending a harmful file or link | Malicious attachment |
| Spam | Unsolicited bulk email | Mass advertising or scam messages |
| Account takeover | Unauthorized control of an email account | Stolen credentials used to access a mailbox |
| Data leakage | Sensitive information leaving an organization improperly | Confidential file sent externally |

### CIA triad in email

- **Confidentiality:** Only authorized people should read messages and attachments.
- **Integrity:** Message content and identity should not be maliciously altered or misrepresented.
- **Availability:** Mailboxes and mail services should remain accessible to authorized users.

### Defense-in-depth controls

1. Email authentication: SPF, DKIM, and DMARC.
2. Secure Email Gateway (SEG) and cloud email security filtering.
3. Anti-malware scanning and attachment sandboxing.
4. URL reputation and time-of-click protection.
5. Multi-factor authentication (MFA) and conditional access.
6. User awareness and reporting processes.
7. Data Loss Prevention (DLP).
8. Logging, alerting, and incident response.

### SOC analyst responsibilities

A Tier 1 analyst typically validates the alert, examines sender and recipient details, reviews headers and authentication results, safely inspects URLs and attachments, searches for similar messages, identifies impacted users, records evidence, and escalates or follows approved response procedures.

### Interview questions

**Q: What is email security?**  
A: Email security combines technical controls and processes to protect email systems and users from phishing, spoofing, malware, account compromise, spam, and data leakage. It includes authentication, filtering, MFA, monitoring, and incident response.

**Q: Is an email safe if it passes spam filtering?**  
A: No. Filtering reduces risk but cannot guarantee safety. A sophisticated phishing message may pass filters. The analyst should still consider sender context, authentication, URLs, attachments, and user reports.

**Q: What is the difference between spam and phishing?**  
A: Spam is generally unsolicited bulk email. Phishing is deceptive communication intended to make a user reveal information, transfer money, or perform an unsafe action. A message can be both spam and phishing.

---

## Topic 2 — Email Architecture and Communication Flow

### Main components

- **MUA (Mail User Agent):** The user's email application, such as Outlook or Thunderbird.
- **MSA (Mail Submission Agent):** Accepts outgoing mail from an authenticated user or client.
- **MTA (Mail Transfer Agent):** Transfers email between mail servers, usually using SMTP.
- **MDA (Mail Delivery Agent):** Places received messages into a recipient's mailbox.
- **Mailbox server:** Stores messages for users.
- **DNS:** Helps locate the recipient domain's mail servers through MX records and supports authentication records.
- **Email security gateway:** Inspects mail according to security policies before delivery or onward transfer.

### Typical message flow

1. A sender writes a message in an email client (MUA).
2. The client submits it to an outgoing mail service (often an MSA) using authenticated SMTP submission.
3. The sending mail server looks up the recipient domain's MX record in DNS.
4. The sending MTA connects to the recipient's mail server, generally using SMTP.
5. The receiving environment applies connection, reputation, authentication, spam, malware, attachment, and policy checks.
6. The receiving MTA passes accepted mail to a delivery service.
7. The message is stored in the recipient's mailbox.
8. The recipient accesses the message using webmail, IMAP, or another supported client protocol.

### Important DNS records

- **MX:** Identifies mail exchangers for a domain.
- **A/AAAA:** Maps a hostname to an IPv4/IPv6 address.
- **TXT:** Can contain SPF, DMARC, domain verification, and other policy information.
- **DKIM selector record:** Usually a TXT record under `selector._domainkey.example.com`, containing a public key and related data.

### Security checkpoints

- Is the sending IP or domain reputable?
- Does the sender authenticate correctly?
- Does the message align with the claimed sender domain?
- Does the message contain suspicious URLs or attachments?
- Does the content match the sender's normal behavior?
- Is the recipient or message pattern unusual?

### Interview questions

**Q: Explain the journey of an email from sender to recipient.**  
A: The sender's mail client submits the message to an outgoing mail server. DNS MX lookup identifies the recipient's mail server. SMTP transfers the message to the receiving environment, where security and policy checks are applied. The message is then delivered to the recipient's mailbox and accessed through webmail or a mail protocol such as IMAP.

**Q: What is an MX record?**  
A: An MX record identifies the mail servers responsible for accepting email for a domain. It does not itself prove that a message is authentic.

**Q: What is the difference between an MTA and an MDA?**  
A: An MTA transfers messages between mail systems. An MDA handles delivery into the recipient's mailbox.

---

## Topic 3 — SMTP, POP3, and IMAP Protocols

### SMTP

**Simple Mail Transfer Protocol (SMTP)** is used to submit and transfer outgoing email.

Common ports:

- TCP 25: server-to-server SMTP relay.
- TCP 587: message submission, commonly with STARTTLS.
- TCP 465: message submission using implicit TLS in common deployments.

Port usage depends on provider configuration. SMTP is a message-transfer protocol, not normally the protocol used by a user to retrieve mailbox messages.

### POP3

**Post Office Protocol version 3 (POP3)** is a mailbox retrieval protocol. It traditionally downloads messages from a server to a client. Depending on configuration, messages may be removed from the server or retained.

Common ports:

- TCP 110: POP3.
- TCP 995: POP3 over implicit TLS.

### IMAP

**Internet Message Access Protocol (IMAP)** allows a client to access and manage messages stored on a mail server. It supports folders, message state synchronization, and access from multiple devices.

Common ports:

- TCP 143: IMAP, often upgraded using STARTTLS.
- TCP 993: IMAP over implicit TLS.

### Comparison

| Protocol | Main purpose | Common ports | Key point |
|---|---|---|---|
| SMTP | Send/relay email | 25, 587, 465 | Outgoing mail |
| POP3 | Retrieve email | 110, 995 | Often download-oriented |
| IMAP | Access and synchronize email | 143, 993 | Server mailbox synchronization |

### Security considerations

- Prefer TLS-protected connections.
- Use modern authentication where supported.
- Disable legacy authentication if it is not required.
- Apply MFA and conditional access.
- Monitor unusual login locations, devices, and protocols.
- Avoid exposing mail services unnecessarily.
- Review mail-server logs for authentication failures and suspicious access.

### Interview questions

**Q: What is the difference between SMTP and IMAP?**  
A: SMTP is used to submit or transfer outgoing messages. IMAP is used by a client to access and synchronize messages stored in a mailbox.

**Q: Which port is commonly used for secure IMAP?**  
A: TCP 993 is commonly used for IMAP over implicit TLS.

**Q: Why is encryption important for email protocols?**  
A: TLS protects the connection against passive interception and helps protect credentials and message data in transit. It does not prove that the sender or message content is trustworthy.

---

## Topic 4 — Email Headers and Header Analysis

### What is an email header?

An email header is metadata attached to a message. It contains information about sender and recipient fields, message identifiers, routing, timestamps, and authentication results. Headers are valuable during phishing investigations.

### Important fields

| Header | Purpose | Investigation value |
|---|---|---|
| From | Visible author address | Compare display identity and domain |
| To / Cc | Recipients | Identify target scope |
| Reply-To | Address used when a recipient replies | Can differ suspiciously from From |
| Return-Path | Envelope return address recorded during delivery | Useful for bounce handling and sender comparison |
| Received | Mail-server hop information | Reconstruct message route |
| Message-ID | Message identifier | Search and correlate copies |
| Date | Sender-provided message date | Compare with server timestamps |
| Subject | Message subject | Context and campaign correlation |
| Authentication-Results | Receiver's SPF/DKIM/DMARC evaluation | Authentication evidence |
| MIME-Version / Content-Type | Message format and content type | Identify HTML, multipart, or attachment structure |

### Header analysis workflow

1. Obtain the original message or full headers using an approved method.
2. Preserve the original evidence and record the time and source.
3. Identify From, Reply-To, Return-Path, To, and Message-ID.
4. Read the Received chain from the bottom upward to understand the route; treat untrusted lower entries carefully because earlier headers can be forged.
5. Review Authentication-Results added by the receiving system.
6. Compare timestamps and sending infrastructure with expected behavior.
7. Extract URLs and attachment metadata without opening or executing them.
8. Correlate Message-ID, sender, subject, URLs, and hashes with other reports.

### Important cautions

- The visible From field can be forged.
- A Reply-To mismatch is a clue, not automatic proof of maliciousness.
- Received headers added by trusted receiving infrastructure are more reliable than arbitrary earlier headers.
- Header timestamps can be affected by clock differences and time zones.
- Do not rely on a single field to declare a message malicious.

### Interview questions

**Q: Which header fields would you check first in a phishing investigation?**  
A: I would review From, Reply-To, Return-Path, Received, Message-ID, Authentication-Results, recipient fields, and timestamps. I would compare the visible sender with the actual routing and authentication evidence.

**Q: What is the Received header used for?**  
A: Each mail server that handles a message can add a Received entry. The chain can help reconstruct the route, but an analyst must distinguish trusted receiver-added entries from potentially forged earlier entries.

**Q: Does a mismatch between From and Return-Path prove spoofing?**  
A: No. Mailing lists, forwarding services, and legitimate platforms can use different envelope and visible sender addresses. It should be investigated in context.

---

## Topic 5 — SPF (Sender Policy Framework)

### Definition

SPF is a DNS-based email authentication mechanism that allows a domain owner to publish which mail servers are authorized to send mail using that domain in the SMTP envelope identity, commonly the MAIL FROM domain.

### How SPF works

1. A receiving mail server observes the connecting sending IP.
2. It identifies the relevant envelope sender domain.
3. It queries that domain's SPF TXT record.
4. It evaluates whether the sending IP is authorized by the record.
5. It produces a result such as pass, fail, softfail, neutral, none, temperror, or permerror.

### Example record

`v=spf1 ip4:192.0.2.10 include:mail.example.net -all`

Meaning:

- `v=spf1`: SPF version.
- `ip4:192.0.2.10`: Authorizes the specified IPv4 address.
- `include:mail.example.net`: Incorporates the SPF policy of another domain.
- `-all`: Explicitly fails senders not matched by earlier mechanisms.

The IP address above is documentation-only example space, not a real mail provider.

### Common SPF results

- **Pass:** Sending IP is authorized by the evaluated policy.
- **Fail:** Policy explicitly says the sender is not authorized.
- **Softfail:** Sender is probably unauthorized, but policy is less definitive.
- **Neutral:** Domain makes no definitive statement.
- **None:** No applicable SPF policy was found.
- **Temperror:** Temporary DNS or evaluation error.
- **Permerror:** SPF record has a permanent syntax or evaluation problem.

### SPF limitations

- SPF authenticates the envelope sender domain, not necessarily the visible From address.
- Forwarding can cause SPF failures because the forwarding server's IP may not be authorized by the original sender domain.
- SPF does not encrypt email.
- SPF does not inspect message content.
- SPF alone does not stop all spoofing of the visible From address.
- SPF DNS evaluation has a limit of 10 DNS-query-causing terms; careless use of includes can exceed it.

### Interview questions

**Q: What does SPF do?**  
A: SPF lets a domain publish authorized sending hosts in DNS. A receiving server compares the connecting IP with the domain's SPF policy for the relevant envelope sender identity.

**Q: Does SPF validate the visible From address?**  
A: Not directly. SPF checks an SMTP identity, commonly the envelope MAIL FROM domain. DMARC can use SPF as one authentication mechanism when the authenticated domain aligns with the visible From domain.

**Q: Why can email forwarding break SPF?**  
A: The receiving server may see the forwarder's IP address rather than the original sender's IP. If the forwarder's IP is not authorized by the original domain's SPF record, SPF can fail.

---

## Topic 6 — DKIM (DomainKeys Identified Mail)

### Definition

DKIM adds a cryptographic signature to selected parts of an email. The sending system signs the message using a private key. The receiving system retrieves the corresponding public key from DNS and verifies the signature.

### How it works

1. The sender's mail system selects headers and a body representation to sign.
2. It creates a DKIM signature using a private key.
3. The message carries a `DKIM-Signature` header.
4. The receiver reads the signing domain (`d=`) and selector (`s=`).
5. The receiver queries the public key at `selector._domainkey.domain`.
6. The receiver verifies the signature and reports a DKIM result.

### Important DKIM fields

- `d=`: Signing domain.
- `s=`: Selector used to locate the public key.
- `h=`: List of signed header fields.
- `bh=`: Body hash.
- `b=`: Digital signature value.
- `a=`: Signing algorithm.

### What DKIM provides

- Evidence that the signed message content and selected headers have not changed in a way that invalidates the signature.
- Evidence that a system with access to the signing private key signed the message for the signing domain.

### DKIM limitations

- DKIM does not encrypt the message.
- DKIM does not establish that the sender is benevolent.
- A compromised legitimate sender can send maliciously signed email.
- Forwarding or message modification can sometimes break a signature.
- A valid DKIM signature may be from a domain different from the visible From domain; DMARC alignment matters.

### Interview questions

**Q: What is DKIM?**  
A: DKIM is an email authentication method that uses a domain's private key to sign selected message content. The receiver uses a public key published in DNS to verify the signature.

**Q: Does DKIM encrypt email?**  
A: No. DKIM provides a digital signature for authentication and integrity of signed content, not message confidentiality.

**Q: What is a DKIM selector?**  
A: A selector identifies which public key record should be retrieved from DNS for signature verification. It supports key rotation and multiple signing keys.

---

## Topic 7 — DMARC (Domain-based Message Authentication, Reporting and Conformance)

### Definition

DMARC builds on SPF and DKIM. It tells receiving systems how to handle messages that fail DMARC evaluation and provides reporting mechanisms. A message passes DMARC when at least one of SPF or DKIM passes and the authenticated domain aligns with the domain in the visible From address.

### Alignment

- **SPF alignment:** The SPF-authenticated domain aligns with the visible From domain.
- **DKIM alignment:** The DKIM signing domain (`d=`) aligns with the visible From domain.
- Alignment can be relaxed or strict, depending on the policy's alignment settings.

### DMARC policy tags

| Tag | Meaning |
|---|---|
| `v` | DMARC version |
| `p` | Requested policy for the domain: none, quarantine, or reject |
| `sp` | Policy for subdomains |
| `rua` | Aggregate report destination |
| `ruf` | Failure/forensic report destination, where supported |
| `adkim` | DKIM alignment mode |
| `aspf` | SPF alignment mode |
| `pct` | Percentage of messages to which policy is applied |

### Policies

- **p=none:** Monitoring policy; asks receivers not to quarantine or reject solely because of DMARC failure.
- **p=quarantine:** Requests that failing messages be treated as suspicious, often placed in spam or quarantine.
- **p=reject:** Requests rejection of messages that fail DMARC.

Receiving providers may apply their own local policies and handling.

### Example record

`v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.com`

This is an illustrative record. The report mailbox and policy should be configured and monitored by the domain owner.

### Interview questions

**Q: What is the relationship between SPF, DKIM, and DMARC?**  
A: SPF checks whether the sending IP is authorized for an envelope domain. DKIM verifies a cryptographic signature. DMARC checks whether SPF or DKIM passes with alignment to the visible From domain and communicates a handling policy and reporting instructions.

**Q: What is the difference between p=none and p=reject?**  
A: `p=none` is primarily for monitoring and reporting. `p=reject` requests that receivers reject messages that fail DMARC. Organizations commonly monitor and validate legitimate senders before moving to stricter enforcement.

**Q: Can a message pass SPF but fail DMARC?**  
A: Yes. SPF can pass for an envelope domain that does not align with the visible From domain. If DKIM does not pass with alignment either, DMARC fails.

---

## Topic 8 — Email Spoofing and Impersonation

### Definition

Email spoofing is the falsification or manipulation of email identity information to make a message appear to come from another sender. Impersonation is the broader act of pretending to be a trusted person, organization, supplier, or executive.

### Common forms

- **Display-name spoofing:** The display name says “Finance Director,” but the actual address is unrelated.
- **Lookalike domain:** A domain resembles a legitimate one through spelling or character substitution.
- **Reply-To manipulation:** Replies are directed to an attacker-controlled mailbox.
- **Domain spoofing:** The message claims to be from a domain without authorized use.
- **Compromised account:** The attacker sends from a real, trusted mailbox.

### Detection clues

- Unexpected requests for credentials, money, gift cards, or confidential data.
- Slightly altered sender domains.
- Reply-To and From inconsistencies.
- Urgent or secretive language.
- Unusual writing style or business process.
- Authentication failures or alignment problems.
- New bank details or payment instructions.

### Defensive controls

- SPF, DKIM, and DMARC.
- MFA and phishing-resistant authentication where possible.
- External sender banners and anti-impersonation policies.
- Out-of-band verification for payment or account changes.
- Domain monitoring and user reporting.
- Mailbox auditing and sign-in monitoring.

### Interview questions

**Q: How would you investigate a suspected spoofed email?**  
A: I would preserve the message, inspect the actual sender address and headers, compare From, Reply-To, and Return-Path, review SPF/DKIM/DMARC and alignment, inspect the route, and check URLs and attachments safely. I would search for related messages and assess user impact before recommending containment.

**Q: Does a valid DMARC result mean an email is safe?**  
A: No. It means the message passed the domain's authentication and alignment checks. A compromised legitimate account or malicious authorized sender can still send harmful content.

---

## Topic 9 — Phishing and Spear Phishing

### Definition

Phishing is social engineering in which an attacker uses deceptive messages to persuade a target to reveal information, transfer funds, install software, or take another unsafe action. Spear phishing is tailored to a particular person or group.

### Common phishing types

- Credential phishing: fake login or password-reset page.
- Attachment phishing: harmful or deceptive attachment.
- Link phishing: link to a malicious or credential-harvesting site.
- Spear phishing: targeted message based on the recipient's role or context.
- Whaling: phishing aimed at senior executives.
- QR phishing (quishing): QR code directs a user to a malicious destination.
- OAuth consent phishing: tricks a user into granting an application excessive permissions.

### Warning signs

- Unexpected urgency or threats.
- Requests to bypass normal approval procedures.
- Sender domain or reply address mismatch.
- Unexpected attachments or links.
- Requests for passwords, MFA codes, or payment.
- Poor context or unusual writing, although polished language is also possible.
- A link destination that differs from the displayed text.

### Safe URL inspection

- Do not click a suspicious link on a production device.
- Record the full URL as evidence in the approved investigation system.
- Inspect the domain, subdomain, path, redirects, and reputation using approved tools.
- Be aware that visiting a URL can expose investigator information or trigger attacker tracking.
- Use an isolated analysis environment and organizational procedures.

### Interview questions

**Q: What is the difference between phishing and spear phishing?**  
A: Phishing may target many recipients with a generic lure. Spear phishing is customized for a specific person or group using relevant context to increase credibility.

**Q: What would you do if a user clicked a phishing link?**  
A: I would establish what the user did, identify the URL and time, check whether credentials were entered or a file was downloaded, review endpoint and identity telemetry, follow policy for session revocation and credential reset, and assess whether other users received the message. I would escalate suspected compromise.

---

## Topic 10 — Business Email Compromise (BEC)

### Definition

BEC is a financially or operationally motivated attack in which an attacker impersonates a trusted business contact or uses a compromised mailbox to manipulate an employee into transferring money, changing payment details, sharing sensitive data, or taking another unauthorized action.

### Common scenarios

- Executive impersonation asking for an urgent payment.
- Supplier impersonation requesting new bank details.
- Payroll diversion requests.
- Compromised mailbox used to alter an existing email thread.
- Fake legal or confidential acquisition request.

### Why BEC can bypass technical filters

BEC often uses plain text and legitimate business language. It may contain no malware or suspicious link. The key indicators can be behavioral and contextual rather than technical.

### Investigation checklist

1. Confirm the request through a known, independent communication channel.
2. Inspect sender identity and mailbox sign-in activity.
3. Review message headers and authentication.
4. Check mailbox rules, forwarding settings, delegated access, and OAuth grants where relevant.
5. Review sent items and related conversation history.
6. Identify recipients and payment or data actions.
7. Preserve evidence and escalate immediately to the fraud, finance, identity, or incident-response team.

### Interview questions

**Q: What is BEC?**  
A: BEC is a social-engineering or account-compromise attack that abuses trusted business identities to cause financial loss or data exposure. It may not include malware, so context and business-process verification are essential.

**Q: How can an organization reduce BEC risk?**  
A: Enforce MFA, monitor suspicious sign-ins and mailbox rules, use DMARC and anti-impersonation controls, train staff, and require independent verification for payment or bank-detail changes.

---

## Topic 11 — Malicious Attachments and Links

### Attachment risks

Attachments can deliver malware, exploit vulnerable software, or trick users into enabling active content. Risky examples can include executable files, scripts, shortcut files, macro-enabled documents, disk images, archives, and HTML files. File extension alone is not enough to determine safety.

### Link risks

Links can lead to credential-harvesting pages, malware downloads, exploit sites, fake cloud-sharing pages, or chained redirects. Attackers may use URL shorteners, compromised websites, and lookalike domains.

### Safe investigation workflow

1. Preserve the original email and attachment metadata.
2. Record filename, file size, MIME type, and cryptographic hash.
3. Do not execute the file on a normal workstation.
4. Check hash and URL reputation in approved intelligence services.
5. Use an approved sandbox or malware-analysis team for deeper analysis.
6. Review endpoint telemetry if a user opened or downloaded the content.
7. Correlate the indicator across mailboxes and endpoints.

### Useful concepts

- **Hash:** A fixed-length digest used to identify a file, such as SHA-256.
- **MIME type:** Declared content type; it can be misleading.
- **Sandbox:** An isolated environment used to observe suspicious behavior.
- **URL reputation:** Intelligence about a URL or domain; reputation is not a guarantee.
- **IOC:** Indicator of Compromise, such as a malicious hash, domain, IP, or file path.

### Interview questions

**Q: What is a sandbox?**  
A: A sandbox is an isolated environment used to examine suspicious files or URLs and observe their behavior while reducing risk to production systems.

**Q: Is a file safe if VirusTotal reports zero detections?**  
A: Not necessarily. It may be new, targeted, encrypted, or not recognized by current engines. A zero-detection result is one data point, not proof of safety.

---

## Topic 12 — Email Security Gateways

### Definition

A Secure Email Gateway (SEG) is a security control placed in the email flow to inspect inbound and/or outbound messages and enforce security policies. It can be a physical, virtual, or cloud service.

### Common capabilities

- Anti-spam and reputation filtering.
- Anti-malware scanning.
- Attachment sandboxing.
- URL rewriting and time-of-click checks.
- SPF, DKIM, and DMARC evaluation.
- Impersonation and domain protection.
- Data Loss Prevention (DLP).
- Encryption and policy enforcement.
- Quarantine and message trace.
- Logging, alerting, and reporting.

### Gateway vs endpoint protection

An email gateway protects mail flow before or during delivery. Endpoint protection monitors and protects the device after content reaches or executes on it. Both are needed because a threat can bypass one control or arrive through another channel.

### Interview questions

**Q: What does an email security gateway do?**  
A: It inspects email traffic and applies controls such as spam filtering, malware scanning, sender authentication checks, URL analysis, attachment sandboxing, DLP, and quarantine.

**Q: Can an SEG stop every phishing email?**  
A: No. Detection is imperfect, especially for targeted social engineering and compromised legitimate accounts. MFA, user reporting, endpoint protection, and response processes provide additional layers.

---

## Topic 13 — Spam and Malware Detection

### Spam detection methods

- Sender and IP reputation.
- Known spam signatures and patterns.
- Rate and volume analysis.
- Content and language heuristics.
- Domain age and reputation signals.
- User reports and feedback loops.

### Malware detection methods

- Signature-based scanning.
- Static analysis and file metadata.
- Heuristic detection.
- Behavioral analysis.
- Sandboxing.
- Threat intelligence and hash correlation.
- URL and domain reputation.

### False positives and false negatives

- **False positive:** A legitimate message is incorrectly flagged as malicious.
- **False negative:** A malicious message is not detected.

SOC analysts should validate alerts, gather context, and follow approved release or escalation processes. Never release quarantined content simply because a user requests it without validation.

### Interview questions

**Q: What is the difference between signature-based and behavior-based detection?**  
A: Signature-based detection matches known patterns or indicators. Behavior-based detection looks for suspicious actions or characteristics, which can help identify previously unseen threats but may produce false positives.

**Q: What is a false positive?**  
A: A false positive is a benign event incorrectly classified as malicious. It can disrupt business and should be reviewed to improve detection accuracy.

---

## Topic 14 — Email Threat Investigation

### SOC triage workflow

1. **Validate the alert:** Understand why the email was flagged and which control generated the alert.
2. **Preserve evidence:** Record the original message, headers, timestamps, and relevant metadata.
3. **Identify scope:** Determine recipients, delivery status, clicks, downloads, and related messages.
4. **Analyze the sender:** Check sender, reply address, domain, authentication, and historical behavior.
5. **Analyze URLs:** Extract and assess links using approved tools without unsafe browsing.
6. **Analyze attachments:** Record hashes and metadata; use approved sandboxing.
7. **Correlate activity:** Check identity, mailbox, and endpoint logs for follow-on actions.
8. **Determine verdict:** Malicious, benign, false positive, or needs further investigation.
9. **Recommend actions:** Quarantine or purge messages, block indicators, protect accounts, or escalate according to policy.
10. **Document:** Record evidence, scope, reasoning, actions, and remaining uncertainty.

### Useful evidence

- Message-ID and subject.
- Sender, Reply-To, Return-Path, recipient list.
- Received chain and Authentication-Results.
- SPF, DKIM, DMARC results and alignment.
- URL and domain indicators.
- Attachment filename, MIME type, and SHA-256 hash.
- Delivery, click, download, and user-report events.
- Sign-in and endpoint events.

### Sample triage report

```text
Alert: Suspected phishing email
Severity: Medium (initial assessment)
Verdict: Needs further investigation

Summary:
A user reported an unexpected message requesting an urgent account verification.

Evidence:
- Sender and Reply-To do not match the expected business contact.
- Authentication results require review.
- The message contains an external sign-in link.
- Recipient scope and click activity are not yet confirmed.

Actions:
- Preserved the original message and headers.
- Extracted the URL without opening it.
- Started a search for other recipients and matching Message-IDs.
- Escalated for URL and identity investigation.

Next steps:
- Confirm whether the user clicked or entered credentials.
- Review identity sign-in and endpoint telemetry.
- Quarantine or purge confirmed malicious copies under approved procedure.
```

### Interview questions

**Q: Walk me through your phishing-email investigation.**  
A: I first validate the alert and preserve the original message. I review sender fields, routing headers, SPF/DKIM/DMARC, URLs, and attachment metadata. I then search for similar messages and determine whether users clicked, downloaded, or entered credentials. I correlate identity and endpoint logs, establish scope, assign a verdict based on evidence, and recommend containment or escalation.

---

## Topic 15 — Email Incident Response

### Incident-response lifecycle

1. **Preparation:** Policies, tools, access, playbooks, contacts, and logging.
2. **Identification:** Validate suspicious activity and determine whether it is an incident.
3. **Containment:** Stop further exposure, for example by quarantining or purging messages, blocking indicators, or restricting a compromised account according to policy.
4. **Eradication:** Remove malicious messages, persistence, unauthorized rules, malicious OAuth grants, or other attacker access.
5. **Recovery:** Restore secure account access, reset credentials when indicated, revoke sessions/tokens, and monitor for recurrence.
6. **Lessons learned:** Document root cause, impact, control gaps, and improvements.

### Common response actions

- Search for and quarantine or purge matching messages.
- Block confirmed malicious URLs, domains, or file hashes through approved controls.
- Revoke active sessions and reset credentials if account compromise is suspected.
- Review MFA methods, mailbox rules, forwarding, delegates, and OAuth applications.
- Notify affected users with approved guidance.
- Coordinate with finance and fraud teams for BEC.
- Preserve evidence and maintain an incident timeline.

### Important cautions

- Do not delete evidence before preserving what is needed.
- Do not block broad domains or IP ranges without assessing business impact.
- Do not reset accounts or isolate systems outside your authority.
- A password reset alone may not remove attacker sessions, tokens, malicious inbox rules, or OAuth access.
- Follow the organization's incident-response plan and escalation matrix.

### Interview questions

**Q: What would you do after confirming a phishing campaign?**  
A: I would establish the scope, preserve evidence, search for matching messages, coordinate quarantine or purge, block confirmed indicators, identify users who clicked or submitted credentials, initiate account protection through the identity team, review endpoint telemetry, communicate with affected users, and document the incident.

**Q: What is the difference between containment and eradication?**  
A: Containment limits the incident's spread and impact. Eradication removes the attacker's access, malicious artifacts, and persistence mechanisms.

---

## Email Security — Tools and what to know

| Tool | What it is used for | Interview/practical focus |
|---|---|---|
| Microsoft Defender for Office 365 | Microsoft 365 email and collaboration threat protection | Explorer, incidents, quarantine, Safe Links, Safe Attachments, investigation and remediation |
| Exchange Online Protection (EOP) | Cloud email filtering | Anti-spam, anti-malware, mail flow, quarantine and message trace |
| MXToolbox | Email and DNS diagnostics | MX, SPF, DKIM, DMARC, blacklist and DNS checks |
| Google Admin Toolbox | Google Workspace and DNS diagnostics | Header analysis and domain configuration checks |
| VirusTotal | Multi-engine reputation and intelligence | Hash, URL, domain and IP lookups; interpret results cautiously |
| PhishTool | Phishing analysis workflow | Email triage, indicators and reporting |
| Microsoft Message Header Analyzer | Header readability and route analysis | Received chain and authentication fields |
| `dig` / `nslookup` | DNS lookup utilities | Query TXT, MX, A and AAAA records |
| CyberChef | Data decoding and transformation | Decode encoded strings and safely inspect extracted artifacts |
| Any.Run / Hybrid Analysis | Malware analysis services | Sandbox reports and observed behavior; use only approved sample-handling procedures |

### Example DNS checks

```bash
# Find mail servers for a domain
dig example.com MX

# Query the domain's TXT records (SPF may be among them)
dig example.com TXT

# Query the DMARC record
dig _dmarc.example.com TXT

# Query a DKIM selector (replace selector and domain)
dig selector._domainkey.example.com TXT
```

Use a real domain only when you are authorized to assess it. A DKIM selector must be obtained from the message's `DKIM-Signature` header or the domain administrator.

---

# PART B — SECTION 2: ENDPOINT SECURITY FUNDAMENTALS

## Learning objectives

After this section, you should be able to explain endpoint security architecture, EPP and EDR, endpoint hardening, Windows and Linux security, process and service monitoring, file and Registry monitoring, endpoint telemetry, investigation, isolation, and incident response.

## Topic 1 — Introduction to Endpoint Security

### Definition

An endpoint is a device that connects to an organization's network or services. Examples include desktops, laptops, servers, virtual machines, and supported mobile devices.

Endpoint security protects these devices from malware, unauthorized access, exploitation, data theft, and misuse.

### Common endpoint threats

- Malware and ransomware.
- Credential theft.
- Exploitation of unpatched software.
- Malicious scripts and macros.
- Unauthorized remote access.
- Privilege escalation.
- Persistence mechanisms.
- Data exfiltration.
- Living-off-the-land activity using legitimate system tools.

### Security objectives

- Prevent compromise.
- Detect suspicious activity.
- Protect data and credentials.
- Reduce attack surface.
- Contain affected devices.
- Collect evidence and support recovery.

### Interview questions

**Q: What is endpoint security?**  
A: Endpoint security is the protection and monitoring of user devices and servers using controls such as antivirus, EPP, EDR, host firewalls, hardening, patching, encryption, and centralized monitoring.

**Q: Why is endpoint security important if an organization already has a firewall?**  
A: A network firewall controls traffic at network boundaries, but threats can arrive through email, removable media, cloud applications, remote access, or already permitted traffic. Endpoint controls inspect activity on the device itself.

---

## Topic 2 — Endpoint Security Architecture

### Main components

- **Endpoint agent:** Software on a device that collects telemetry and may enforce prevention or response controls.
- **Management console:** Central interface for policies, device status, alerts, investigations, and response.
- **Telemetry pipeline:** Sends events such as process starts, file changes, logons, and network connections.
- **Detection engine:** Uses signatures, rules, heuristics, and behavioral analytics to identify suspicious activity.
- **Threat intelligence:** Adds context about known malicious files, domains, IPs, and behaviors.
- **SOC/SIEM integration:** Centralizes alerts and correlates endpoint events with identity, network, and cloud data.

### Typical workflow

1. An endpoint agent observes activity.
2. Relevant telemetry is collected and sent to a management platform.
3. Detection logic evaluates the events.
4. An alert or incident is generated.
5. An analyst reviews evidence and context.
6. Authorized response actions are taken.
7. Results are documented and monitored.

### Architecture considerations

- Agent health and coverage.
- Data retention and privacy.
- Network connectivity to the management service.
- Policy consistency.
- Role-based access control.
- Time synchronization.
- Integration with SIEM and ticketing systems.

### Interview questions

**Q: What is an endpoint agent?**  
A: It is software installed on a device to collect security telemetry, enforce policies, and sometimes perform response actions such as scanning or isolation.

**Q: Why does an organization centralize endpoint management?**  
A: Centralization supports consistent policies, fleet-wide visibility, alert correlation, incident investigation, and controlled response across many devices.

---

## Topic 3 — Endpoint Protection Platform (EPP)

### Definition

An Endpoint Protection Platform is a preventive endpoint security solution designed to block or reduce threats before they cause harm. Modern EPP products may include antivirus, exploit prevention, device control, firewall integration, and other controls.

### Common capabilities

- Malware prevention and quarantine.
- Signature and reputation checks.
- Behavioral and heuristic detection.
- Exploit protection.
- Web and network protection.
- Device and application control.
- Centralized policy management.

### EPP vs EDR

| EPP | EDR |
|---|---|
| Focuses strongly on prevention | Focuses on detection, investigation and response |
| Blocks known and suspicious threats | Provides deeper activity telemetry and incident context |
| Often prevents execution or access | Helps explain what happened and respond |
| Reduces endpoint attack surface | Supports hunting, containment and remediation |

Many modern products combine EPP and EDR capabilities.

### Interview questions

**Q: What is EPP?**  
A: EPP is a platform that provides preventive endpoint controls such as anti-malware, exploit protection, web protection, and application or device control.

**Q: Is EPP the same as antivirus?**  
A: No. Antivirus is one capability. EPP is broader and may include multiple prevention technologies and centralized management.

---

## Topic 4 — Endpoint Detection and Response (EDR)

### Definition

EDR continuously collects and analyzes endpoint activity to detect suspicious behavior, support investigation, and enable response actions.

### Telemetry examples

- Process creation and command-line arguments.
- Parent-child process relationships.
- File creation, modification, and deletion.
- Registry modifications.
- Network connections.
- User logons and privilege changes.
- Script and module activity.
- Security-control status.

### EDR investigation concepts

- **Process tree:** Shows how processes started and their parent-child relationships.
- **Timeline:** Orders activity by time to reconstruct an event.
- **IOC:** A potentially useful indicator such as a hash, IP, domain, or path.
- **IOA:** An indicator of attack based on suspicious behavior or a sequence of actions.
- **Threat hunting:** Proactive search for suspicious activity that may not have generated an alert.

### Common response capabilities

Depending on product, license, and permissions:

- Isolate a device from the network.
- Quarantine a file.
- Kill a process.
- Collect an investigation package.
- Run an approved scan.
- Block an indicator.
- Initiate guided remediation.

### Interview questions

**Q: What is EDR?**  
A: EDR collects endpoint activity and provides detection, investigation, hunting, and response capabilities. It helps analysts understand behavior and respond to threats on endpoints.

**Q: What would you check in an EDR alert?**  
A: I would review the alert reason, host and user, process tree, command line, file hash, file path, signer, network connections, timestamps, prevalence, related alerts, and surrounding activity.

**Q: What is the difference between an IOC and an IOA?**  
A: An IOC is an observable artifact associated with a possible compromise, such as a malicious hash or domain. An IOA describes suspicious behavior or activity patterns that may indicate an attack.

---

## Topic 5 — Antivirus and Anti-Malware

### Definition

Antivirus and anti-malware tools detect, block, quarantine, and sometimes remove malicious software.

### Detection methods

- **Signature-based:** Matches files or content against known patterns.
- **Heuristic:** Identifies suspicious characteristics.
- **Behavior-based:** Detects suspicious actions during execution.
- **Reputation-based:** Uses trust and threat intelligence information.
- **Cloud-assisted:** Uses cloud intelligence or analysis to support decisions.

### Key terms

- **Quarantine:** Moves or restricts a detected item so it cannot operate normally.
- **Real-time protection:** Scans or monitors activity as files are accessed or executed.
- **On-demand scan:** A scan initiated by a user or administrator.
- **Definition/signature update:** Updates detection content used by the product.

### Limitations

- New or modified malware may evade signatures.
- Encrypted or packed content can be difficult to inspect.
- False positives can occur.
- A clean scan does not prove a device is uncompromised.
- Antivirus does not replace patching, least privilege, backups, or EDR.

### Interview questions

**Q: How does signature-based detection work?**  
A: It compares a file or activity against known patterns or signatures. It is effective for recognized threats but can miss new or substantially modified malware.

**Q: What is quarantine?**  
A: Quarantine isolates a detected item from normal use so it cannot execute or spread while it is reviewed or removed according to policy.

---

## Topic 6 — Host-Based Firewall

### Definition

A host-based firewall runs on an endpoint and controls network traffic to and from that device according to rules.

### Core concepts

- **Inbound rule:** Controls connections entering the endpoint.
- **Outbound rule:** Controls connections initiated from the endpoint.
- **Port:** A logical communication endpoint used by applications and services.
- **Protocol:** Defines communication behavior, such as TCP or UDP.
- **Profile:** A set of firewall settings associated with a network context, such as domain, private, or public in Windows.
- **Default policy:** Determines what happens when no rule matches.

### SOC investigation

- Identify the application or process associated with a connection.
- Review source and destination IP, port, and protocol.
- Check whether the connection is expected for the device's role.
- Review firewall allow/block logs.
- Correlate with EDR and network telemetry.
- Avoid creating broad allow rules just to make an application work.

### Interview questions

**Q: What is a host-based firewall?**  
A: It is a firewall running on an individual endpoint that filters inbound and outbound traffic based on rules.

**Q: How is it different from a network firewall?**  
A: A network firewall controls traffic between network segments or at network boundaries. A host firewall applies controls directly on an individual device and can protect it even when it moves between networks.

---

## Topic 7 — Endpoint Hardening

### Definition

Endpoint hardening is the process of reducing a device's attack surface by securely configuring its operating system, applications, accounts, and services.

### Common hardening practices

1. Apply operating-system and application patches.
2. Remove or disable unnecessary services and software.
3. Enforce least privilege and separate administrator accounts.
4. Enable MFA for supported access paths.
5. Use secure configuration baselines.
6. Enable disk encryption.
7. Configure host firewalls.
8. Enable endpoint protection and tamper protection.
9. Restrict macros, scripts, and untrusted applications where appropriate.
10. Secure remote access.
11. Use application control where practical.
12. Enable logging and time synchronization.
13. Maintain tested backups.
14. Review local accounts and permissions.

### Least privilege

Users and services should receive only the permissions needed to perform their tasks. This reduces the damage that can occur if an account or process is compromised.

### Interview questions

**Q: What is endpoint hardening?**  
A: It is the process of securely configuring a device to reduce its attack surface, including patching, least privilege, disabling unnecessary services, encryption, firewall configuration, and security monitoring.

**Q: Why is patch management important?**  
A: Patches fix known vulnerabilities. Delayed patching can leave systems exposed to attacks that exploit publicly known weaknesses.

---

## Topic 8 — Windows Endpoint Security

### Important Windows controls

- Microsoft Defender Antivirus.
- Windows Defender Firewall.
- Windows Security interface.
- User Account Control (UAC).
- BitLocker drive encryption.
- Windows Update and patch management.
- Windows Event Logs.
- Microsoft Defender for Endpoint, where deployed.
- Group Policy and security baselines.

### Useful Windows security areas

- Account and logon activity.
- Defender detections and protection status.
- Firewall profile and rule status.
- Services and scheduled tasks.
- Startup applications.
- Local administrators and group membership.
- PowerShell and script activity.
- Remote access configuration.

### Useful PowerShell examples

```powershell
# Check Microsoft Defender status
Get-MpComputerStatus

# Review Defender threat detections
Get-MpThreatDetection

# Review firewall profiles
Get-NetFirewallProfile

# List running processes
Get-Process

# List services
Get-Service

# Review local administrators (availability depends on Windows version)
Get-LocalGroupMember -Group "Administrators"
```

Run commands with appropriate permissions. A command returning no results does not by itself prove that no threat exists.

### Interview questions

**Q: What is UAC?**  
A: User Account Control helps prevent unauthorized system changes by prompting for consent or administrator credentials when an action requires elevated privileges.

**Q: What is BitLocker?**  
A: BitLocker is Windows volume encryption technology that helps protect data at rest if a device or drive is lost or stolen.

---

## Topic 9 — Linux Endpoint Security

### Important Linux security controls

- User and group permissions.
- `sudo` privilege management.
- SSH configuration and key-based authentication.
- Package and security updates.
- Host firewall, such as `ufw`, `firewalld`, or nftables.
- Mandatory access control, such as SELinux or AppArmor.
- Audit logging.
- File integrity monitoring.
- Secure service configuration.

### Useful Linux commands

```bash
# Current user and groups
id

# Show logged-in users
who

# Show recent login history (where available)
last

# List processes
ps aux

# Show listening sockets and connections
ss -tulpn

# Show systemd service status
systemctl --type=service --state=running

# Review recent system journal entries
journalctl -n 100

# Review authentication logs (path varies by distribution)
sudo tail -n 100 /var/log/auth.log
```

Some distributions use `/var/log/secure` rather than `/var/log/auth.log`. `journalctl` availability and log access depend on the system.

### Interview questions

**Q: How do you check failed SSH logins on Linux?**  
A: I would review the authentication journal or distribution-specific authentication logs, filter for SSH authentication failures, and correlate source IPs, usernames, and timestamps. I would also check whether any successful login followed the failures.

**Q: What is the purpose of sudo?**  
A: `sudo` allows an authorized user to run specific commands with elevated privileges according to configured policy. It supports controlled privilege elevation and auditing.

---

## Topic 10 — Process and Service Monitoring

### Process concepts

A process is a running instance of a program. A service is a background component that provides functionality, often starting automatically or running without direct user interaction.

### What analysts inspect

- Process name and executable path.
- Process ID (PID).
- Parent process and process tree.
- Command-line arguments.
- User account and integrity/privilege level.
- File hash and digital signature.
- Start time and execution frequency.
- Network connections.
- Loaded modules and related files.

### Suspicious patterns

- Office applications spawning script interpreters unexpectedly.
- A script engine launched with unusual encoded or obfuscated arguments.
- A process running from a user-writable temporary directory.
- Unexpected processes running as SYSTEM or root.
- Unusual parent-child relationships.
- Legitimate tools used in unusual contexts.

A suspicious pattern requires validation. Administrators and software installers can legitimately use scripting tools and temporary paths.

### Interview questions

**Q: Why is parent-child process analysis useful?**  
A: It shows how an executable was launched. An unusual parent-child relationship can reveal suspicious execution chains, such as an office document launching a script interpreter.

**Q: What is a PID?**  
A: A Process Identifier is a number assigned by the operating system to identify a running process.

---

## Topic 11 — File Integrity Monitoring (FIM)

### Definition

File Integrity Monitoring detects and reports changes to selected files and directories. It can monitor hashes, permissions, ownership, size, timestamps, and other metadata.

### Why it matters

Unexpected changes to sensitive files can indicate malware, unauthorized configuration changes, tampering, or legitimate administrative activity that needs validation.

### Typical monitored locations

- System binaries and configuration files.
- Critical application directories.
- Security configuration.
- Startup and persistence locations.
- Sensitive business files, where appropriate.

### How it works

1. Establish a trusted baseline.
2. Monitor selected files and metadata.
3. Detect changes against the baseline.
4. Alert on changes that violate policy.
5. Validate whether the change was authorized.
6. Preserve evidence and investigate unexpected modifications.

### Limitations

- Frequent legitimate changes can create alert noise.
- A baseline must be protected from unauthorized modification.
- Hash changes identify content changes but do not explain intent.
- FIM coverage depends on configured paths and monitored attributes.

### Interview questions

**Q: What is File Integrity Monitoring?**  
A: FIM monitors important files and detects changes to their content or metadata by comparing them with a baseline or expected state.

**Q: Does a hash change prove malware?**  
A: No. It proves that the file content differs from the previous hash. The analyst must determine whether the change was authorized and expected.

---

## Topic 12 — Windows Registry Monitoring

### Definition

The Windows Registry is a hierarchical database used by Windows and applications to store configuration settings. Attackers may abuse certain Registry locations to maintain persistence, change security settings, or alter system behavior.

### Main root keys

- `HKEY_LOCAL_MACHINE (HKLM)`: Machine-wide settings.
- `HKEY_CURRENT_USER (HKCU)`: Current user's settings.
- `HKEY_USERS (HKU)`: User profile settings.
- `HKEY_CLASSES_ROOT (HKCR)`: File associations and COM-related information.
- `HKEY_CURRENT_CONFIG (HKCC)`: Current hardware profile information.

### What SOC analysts monitor

- Unexpected changes to startup-related Registry locations.
- Changes to security and policy settings.
- New or modified services and configuration entries.
- Unusual executable paths.
- Changes made by unexpected processes or users.

### Investigation steps

1. Identify the Registry key and value changed.
2. Determine the time and process responsible, if telemetry exists.
3. Identify the user and privilege context.
4. Validate whether the change is part of an approved installation or policy.
5. Correlate with process, file, logon, and network events.
6. Escalate or remediate through approved procedures.

### Interview questions

**Q: Why do attackers modify the Registry?**  
A: Certain Registry locations can support persistence or change system behavior. Attackers may modify them to run programs automatically, weaken controls, or alter configuration.

**Q: Is every Run-key entry malicious?**  
A: No. Many legitimate applications use startup entries. Analysts should validate the path, publisher, hash, creation time, user context, and business need.

---

## Topic 13 — Application Control and Whitelisting

### Definition

Application control limits which applications, scripts, or code are allowed to execute on a device. Allowlisting permits approved software, while blocklisting denies known prohibited software.

### Common approaches

- Publisher-based rules.
- File hash-based rules.
- Path-based rules.
- Managed installer trust.
- Application reputation.
- Script and macro restrictions.

### Benefits

- Reduces execution of unauthorized software.
- Limits some malware and ransomware execution paths.
- Supports compliance and standardization.
- Reduces exposure to unapproved tools.

### Challenges

- Business applications change frequently.
- Poorly designed rules can block legitimate work.
- Path-based rules may be unsafe if users can write to trusted paths.
- Policies need testing, change management, and monitoring.

### Interview questions

**Q: What is application allowlisting?**  
A: It is a security approach where only applications meeting defined trust rules are permitted to run. It can reduce unauthorized execution but requires careful policy management.

**Q: What is the difference between allowlisting and blocklisting?**  
A: Allowlisting permits only approved items. Blocklisting denies known prohibited items while allowing other software, which can leave unknown threats unblocked.

---

## Topic 14 — Endpoint Threat Detection

### Common endpoint attack behaviors

- Suspicious process execution.
- Credential access attempts.
- Privilege escalation.
- Persistence creation.
- Defense evasion or disabling security tools.
- Discovery of users, hosts, or network resources.
- Lateral movement.
- Command-and-control communication.
- Data staging and exfiltration.

### MITRE ATT&CK

MITRE ATT&CK is a knowledge base of adversary tactics and techniques based on observed attack behavior. It helps analysts describe and map activity consistently.

Examples of tactic categories include:

- Initial Access.
- Execution.
- Persistence.
- Privilege Escalation.
- Defense Evasion.
- Credential Access.
- Discovery.
- Lateral Movement.
- Collection.
- Command and Control.
- Exfiltration.
- Impact.

ATT&CK is a framework for describing behavior, not a verdict that an attack definitely occurred.

### Detection approach

- Combine process, identity, file, and network events.
- Look for sequences of behavior rather than isolated events.
- Compare activity with the device's normal role.
- Review threat intelligence and prevalence.
- Validate the user, host, time, and business context.

### Interview questions

**Q: What is MITRE ATT&CK?**  
A: It is a globally used knowledge base of adversary tactics and techniques. SOC teams use it to classify observed behavior, build detections, support threat hunting, and identify coverage gaps.

**Q: What is lateral movement?**  
A: Lateral movement is an attacker's movement from one system or account to another inside an environment, often after gaining an initial foothold.

---

## Topic 15 — Malware and Ransomware Detection

### Malware

Malware is software or code designed to perform unauthorized or harmful actions. Categories include viruses, worms, trojans, spyware, rootkits, downloaders, and ransomware.

### Ransomware

Ransomware is malware that commonly encrypts files or disrupts access to systems and demands payment. Some operations also steal data and threaten disclosure.

### Warning signs

- Unusual file modifications or renaming.
- Unexpected spikes in file-write activity.
- Security tools being disabled or tampered with.
- Suspicious processes accessing many files.
- Unexpected command execution or persistence.
- Unusual network communication.
- Ransom notes or inaccessible files.

### Defensive controls

- EDR and anti-malware.
- Timely patching.
- Least privilege.
- Application control.
- MFA and secure remote access.
- Network segmentation.
- Tested offline or immutable backups.
- Monitoring and incident-response exercises.

### Initial response

Follow the organization's playbook. Escalate promptly, consider authorized network isolation, preserve evidence, protect backups, identify affected systems, and coordinate with incident response. Do not power off, wipe, or alter a device unless the playbook or incident lead directs it, because evidence may be lost.

### Interview questions

**Q: What is ransomware?**  
A: Ransomware is malware that blocks access to data or systems, commonly through encryption, and demands payment. Modern incidents may also involve data theft and extortion.

**Q: What would you do if ransomware is suspected on an endpoint?**  
A: I would validate the alert, immediately escalate, follow the approved containment playbook, isolate the device if authorized, identify affected users and systems, preserve evidence, protect backups, and coordinate recovery with the incident-response team.

---

## Topic 16 — Endpoint Logs, Investigation, Isolation, and Incident Response

This topic brings together endpoint telemetry and the practical SOC workflow. It covers endpoint logs, alert investigation, containment, and response.

### A. Important Windows event sources

- **Security log:** Authentication, account, and security-related events.
- **System log:** Operating-system and service events.
- **Application log:** Application events.
- **Microsoft Defender operational log:** Defender-related activity.
- **Sysmon operational log:** Detailed process, network, file, and other telemetry when Sysmon is installed and configured.

### Useful Windows Event IDs

Event IDs depend on audit policy, Windows version, and configuration. These are common examples, not a complete list.

| Event ID | Common meaning |
|---:|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4634 | Logoff |
| 4648 | Logon using explicit credentials |
| 4672 | Special privileges assigned to a new logon |
| 4688 | Process creation, if enabled |
| 4697 | Service installed, where audited |
| 4720 | User account created |
| 4728 | Member added to a security-enabled global group |
| 4732 | Member added to a security-enabled local group |
| 1102 | Security audit log cleared |

Do not interpret an Event ID without reviewing its details, logon type, account, host, timestamp, and surrounding events.

### B. Sysmon overview

Sysmon is a Microsoft Sysinternals system service and driver that logs detailed system activity to the Windows Event Log. It is not an antivirus or EDR by itself.

Common Sysmon event IDs include:

| Event ID | Common meaning |
|---:|---|
| 1 | Process creation |
| 3 | Network connection |
| 5 | Process termination |
| 7 | Image loaded |
| 8 | CreateRemoteThread |
| 10 | Process access |
| 11 | File create |
| 12 | Registry object create/delete |
| 13 | Registry value set |
| 22 | DNS query |

Sysmon events depend on configuration. Some event types may be disabled or filtered to reduce noise.

### C. Linux logs and telemetry

Common sources include:

- `journalctl` and systemd journal.
- `/var/log/auth.log` on some Debian/Ubuntu systems.
- `/var/log/secure` on some Red Hat-based systems.
- Audit logs when `auditd` is configured.
- SSH and sudo records.
- Kernel and service logs.

### D. Endpoint investigation workflow

1. Validate the alert and detection source.
2. Identify the endpoint, user, severity, and timestamp.
3. Review the process tree and command line.
4. Check executable path, hash, signature, and prevalence.
5. Review file, Registry, service, scheduled-task, and persistence changes.
6. Inspect network connections and DNS activity.
7. Correlate logon and privilege events.
8. Search for related activity on other endpoints.
9. Determine scope and impact.
10. Assign a verdict and document evidence.
11. Escalate or take approved containment actions.

### E. Endpoint isolation and containment

Isolation restricts an endpoint's network communication to reduce spread or attacker control. EDR isolation may preserve a management channel so the SOC can continue investigating, but behavior varies by product.

Other possible containment measures include disabling a compromised account, revoking sessions, blocking indicators, restricting a service, or segmenting affected systems.

**Before action:** Confirm authority, business impact, criticality, evidence requirements, and the incident playbook. Isolation can interrupt business operations and should be coordinated for critical servers and systems.

### F. Endpoint incident-response lifecycle

- **Preparation:** Tools, logging, policies, backups, roles, and playbooks.
- **Identification:** Validate alert and determine scope.
- **Containment:** Limit spread and impact.
- **Eradication:** Remove malware, persistence, and unauthorized access.
- **Recovery:** Restore systems securely and monitor.
- **Lessons learned:** Document root cause and improve controls.

### Interview questions

**Q: What is Sysmon?**  
A: Sysmon is a Windows system service and driver from Microsoft Sysinternals that logs detailed system activity, such as process creation, network connections, and selected Registry events, to the Windows Event Log. It provides telemetry for detection and investigation.

**Q: What is the difference between Windows Event Viewer and Sysmon?**  
A: Event Viewer is a tool for viewing event logs from many Windows sources. Sysmon is a telemetry source that generates detailed events when installed and configured; its events can then be viewed in Event Viewer or collected by a SIEM.

**Q: What would you investigate after a suspicious process alert?**  
A: I would review the process tree, command line, user, executable path, hash, signature, parent process, network activity, file and Registry changes, and nearby logon events. I would correlate with other alerts and determine whether the activity is expected.

**Q: When should an endpoint be isolated?**  
A: When evidence indicates a significant active threat and isolation is appropriate under the incident-response playbook. The analyst should consider business criticality, potential spread, evidence preservation, and authorization, and coordinate with the incident lead.

---

## Endpoint Security — Tools and what to know

| Tool | Main purpose | Interview/practical focus |
|---|---|---|
| Microsoft Defender for Endpoint | Enterprise EDR and endpoint security | Alerts, device timeline, process tree, hunting, isolation and remediation |
| Microsoft Defender Antivirus | Windows anti-malware | Real-time protection, scans, detections and quarantine |
| Sysmon | Detailed Windows telemetry | Process, network, file, Registry and DNS events |
| Windows Event Viewer | View Windows event logs | Security, System, Application, Defender and Sysmon logs |
| Autoruns (Sysinternals) | Review automatic start locations | Identify and validate startup and persistence entries |
| Process Explorer (Sysinternals) | Inspect processes | Process tree, user, handles, modules and signatures |
| Process Monitor (Sysinternals) | Real-time activity monitoring | File-system, Registry and process/thread operations |
| Windows Defender Firewall | Host firewall | Profiles, inbound/outbound rules and connection controls |
| osquery | SQL-like endpoint querying | Query processes, users, services, packages and configuration |
| Wazuh | Open-source security monitoring platform | Agents, log collection, FIM, configuration assessment and alerts |
| CrowdStrike Falcon | Commercial endpoint protection and EDR | Learn detection, investigation, hunting and response concepts |
| Linux auditd | Linux audit framework | Security-relevant system activity and audit rules |
| `journalctl` | Read systemd journal | Authentication, service and system events |
| `ss`, `ps`, `lsof` | Linux inspection utilities | Sockets, processes and open files |

### Example Sysmon installation and log review

Use a dedicated Windows lab VM and the official Microsoft Sysinternals distribution. Configure Sysmon according to the lab's learning objectives; a poor configuration can generate excessive or insufficient telemetry.

```powershell
# Example: install using an approved configuration file
Sysmon64.exe -accepteula -i .\sysmonconfig.xml

# Open the Sysmon operational log in Event Viewer
eventvwr.msc
```

To query recent Sysmon process-creation events using PowerShell:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id      = 1
} -MaxEvents 20 |
Select-Object TimeCreated, Id, ProviderName, Message
```

### Example Linux checks

```bash
# Processes
ps aux

# Listening sockets
ss -tulpn

# Recent system logs
journalctl -n 100

# Authentication events (Debian/Ubuntu path; may vary)
sudo grep -iE 'failed|accepted|sudo' /var/log/auth.log | tail -n 50

# Running services
systemctl --type=service --state=running
```

---

# PART C — INTERVIEW PREPARATION

## 1. Core questions to practise

### Email security

1. What is email security and why is it important?
2. Explain the complete flow of an email.
3. What is the difference between SMTP, POP3, and IMAP?
4. What are the important email header fields?
5. Explain SPF and its limitations.
6. Explain DKIM and how signature verification works.
7. Explain DMARC alignment and its policies.
8. Can SPF pass while DMARC fails? Explain.
9. What is email spoofing?
10. What is the difference between phishing and spear phishing?
11. What is Business Email Compromise?
12. How do you safely investigate a suspicious URL or attachment?
13. What is a Secure Email Gateway?
14. What is the difference between a false positive and a false negative?
15. Walk through a phishing incident from alert to closure.

### Endpoint security

1. What is endpoint security?
2. What is the difference between EPP and EDR?
3. What telemetry does an EDR agent collect?
4. Explain signature, heuristic, and behavior-based detection.
5. What is a host-based firewall?
6. What is endpoint hardening?
7. Explain least privilege.
8. What are UAC and BitLocker?
9. How do you investigate failed logins on Windows or Linux?
10. What is Sysmon and what does it log?
11. What is a process tree and why is it useful?
12. What is File Integrity Monitoring?
13. How can the Registry be abused for persistence?
14. What is application allowlisting?
15. What is MITRE ATT&CK?
16. How would you investigate a suspected ransomware alert?

## 2. Scenario-based interview questions

### Scenario A — User reports a suspicious email

**Question:** An employee reports an email asking them to reset their password urgently. What do you do?

**Answer framework:**

1. Preserve the original email and identify the recipient.
2. Review sender, Reply-To, Return-Path, Received, and Message-ID.
3. Check SPF, DKIM, DMARC and alignment.
4. Inspect the URL safely and check its reputation.
5. Search for matching messages across the organization.
6. Ask whether the user clicked, downloaded, or entered credentials.
7. Correlate identity and endpoint events.
8. Recommend quarantine/purge and account protection if supported by evidence.
9. Document and escalate.

### Scenario B — SPF passes, but the email looks suspicious

**Question:** Would you mark the email as safe?

**Answer:** No. SPF only evaluates authorization for the relevant envelope sender identity. It does not prove the content is safe or that the visible From domain aligns. I would also check DKIM, DMARC, sender context, links, attachments, and user behavior.

### Scenario C — Suspicious PowerShell activity

**Question:** EDR detects an unusual PowerShell process. What do you check?

**Answer framework:**

1. Review the command line and process tree.
2. Identify the parent process and user.
3. Check file paths, signatures, and related files.
4. Review network connections and DNS queries.
5. Check nearby logon, script, and security events.
6. Determine whether the command is part of approved administration.
7. Search for similar activity on other devices.
8. Escalate and contain according to the playbook.

### Scenario D — Repeated failed logins

**Question:** A device shows many failed logons followed by a successful login. What do you do?

**Answer:** Check the account, source IP, device, logon type, time sequence, MFA status, and whether the successful login is expected. Correlate with identity-provider logs and endpoint activity. Consider password spraying or brute-force behavior, but do not conclude an attack from the count alone. Escalate and apply account protections according to policy.

### Scenario E — Possible ransomware

**Question:** A user reports that files are becoming inaccessible and an endpoint alert indicates mass file changes.

**Answer:** Treat it as a potentially high-severity incident. Validate and escalate immediately, follow the playbook, isolate the device if authorized, identify other affected systems, preserve evidence, protect backups, and coordinate eradication and recovery with incident response. Do not independently wipe or power off the device unless instructed by the incident lead or playbook.

---

# PART D — PRACTICAL LAB PLAN

## Email Security labs

| Lab | Activity | Evidence/output |
|---|---|---|
| 1 | Read a sample email's full headers | Header analysis notes |
| 2 | Query MX and TXT records | DNS lookup results |
| 3 | Identify SPF, DKIM and DMARC records | Authentication worksheet |
| 4 | Interpret sample Authentication-Results headers | Pass/fail and alignment explanation |
| 5 | Review a safe phishing sample | Sender, URL and attachment indicators |
| 6 | Use a reputation tool on provided indicators | Tool results with limitations |
| 7 | Write a phishing triage report | SOC investigation report |
| 8 | Build an email incident-response checklist | Containment and recovery steps |

## Endpoint Security labs

| Lab | Activity | Evidence/output |
|---|---|---|
| 1 | Review Windows Security and System logs | Event notes |
| 2 | Configure Sysmon in a lab VM | Sysmon telemetry |
| 3 | Inspect process trees | Process investigation notes |
| 4 | Review startup entries with Autoruns | Persistence review |
| 5 | Explore Wazuh endpoint alerts | Alert triage notes |
| 6 | Review Linux authentication logs | Login investigation |
| 7 | Review file-integrity changes | FIM analysis |
| 8 | Correlate process, file, and network events | Endpoint timeline |
| 9 | Draft an endpoint response plan | Containment and escalation checklist |

## Suggested lab environment

- One Windows 10/11 virtual machine.
- One Ubuntu Linux virtual machine.
- A host-only or otherwise isolated virtual network where appropriate.
- Sysmon and selected Sysinternals utilities.
- Wazuh lab deployment if resources allow.
- Sample logs and benign training datasets.
- No production credentials or personal sensitive data.

Use snapshots and revert the lab after experiments. Do not introduce live malware into a personal or production environment.

---

# PART E — SOC INVESTIGATION REPORT TEMPLATE

Use this template for both email and endpoint cases.

```text
Incident / Alert Name:
Case ID:
Date and Time (include timezone):
Analyst:
Severity:
Detection Source:

Affected User(s):
Affected Endpoint(s):
Affected Mailbox(es):

Summary:
Briefly describe what happened and why the alert was generated.

Evidence:
- Relevant headers / event IDs:
- Sender / URL / IP / file hash / process:
- Authentication or detection results:
- Related activity:
- Evidence timestamps:

Analysis:
Explain what was reviewed and what the evidence indicates.

Scope and Impact:
Identify affected accounts, endpoints, messages, or systems.

Verdict:
True Positive / False Positive / Benign / Needs Further Investigation

Actions Taken:
List approved containment, quarantine, isolation, blocking, or escalation actions.

Recommendations:
List follow-up actions and prevention improvements.

Escalation:
Team or owner notified:
Date and time:
Outstanding actions:
```

## Example endpoint investigation summary

```text
Alert:
Suspicious process execution

Summary:
An endpoint detection alert identified an unusual process chain on a
workstation. The activity requires validation.

Evidence reviewed:
- Process name and command line
- Parent-child process relationship
- User and host context
- File path, hash, and digital signature
- Related network and DNS activity
- Nearby authentication and system events

Assessment:
The process chain is unusual for the endpoint's normal role. Additional
validation is required to determine whether it was authorized activity.

Actions:
- Preserved relevant telemetry.
- Checked for related alerts.
- Identified the endpoint owner.
- Escalated to the appropriate security team.

Next steps:
- Confirm business legitimacy.
- Review related endpoint activity.
- Apply containment if the incident is confirmed and authorization is obtained.
```

---

# PART F — QUICK REVISION SHEETS

## Email security: remember these distinctions

| Concept | Remember |
|---|---|
| SMTP | Sending and transferring email |
| POP3 | Download-oriented mailbox retrieval |
| IMAP | Server-based mailbox access and synchronization |
| SPF | Authorizes sending IPs for an envelope domain |
| DKIM | Cryptographic signature and integrity of signed content |
| DMARC | SPF/DKIM alignment, policy, and reporting |
| SEG | Inspects and filters email flow |
| BEC | Business identity abuse for fraud or data theft |
| Phishing | Deceptive message intended to cause unsafe action |
| Sandbox | Isolated analysis environment |
| DLP | Helps prevent sensitive data leakage |

## Endpoint security: remember these distinctions

| Concept | Remember |
|---|---|
| EPP | Endpoint prevention platform |
| EDR | Endpoint detection, investigation, and response |
| Antivirus | Malware detection and prevention capability |
| Host firewall | Controls network traffic on a device |
| Hardening | Reduces endpoint attack surface |
| Sysmon | Detailed Windows system telemetry |
| Event Viewer | Displays Windows event logs |
| FIM | Detects changes to selected files |
| Registry | Windows configuration database |
| Allowlisting | Only approved applications are permitted |
| MITRE ATT&CK | Knowledge base of adversary tactics and techniques |
| Isolation | Restricts endpoint connectivity to contain a threat |

## Common terms

- **IOC:** Indicator of Compromise.
- **IOA:** Indicator of Attack.
- **SIEM:** Security Information and Event Management.
- **SOC:** Security Operations Center.
- **EDR:** Endpoint Detection and Response.
- **EPP:** Endpoint Protection Platform.
- **MFA:** Multi-Factor Authentication.
- **DLP:** Data Loss Prevention.
- **DNS:** Domain Name System.
- **TLS:** Transport Layer Security.
- **FIM:** File Integrity Monitoring.
- **BEC:** Business Email Compromise.
- **MTA:** Mail Transfer Agent.
- **MUA:** Mail User Agent.
- **MDA:** Mail Delivery Agent.

---

# PART G — FINAL STUDY CHECKLIST

## Section 15 — Email Security Fundamentals

- [ ] 1. Introduction to Email Security
- [ ] 2. Email Architecture and Communication Flow
- [ ] 3. SMTP, POP3, and IMAP Protocols
- [ ] 4. Email Headers and Header Analysis
- [ ] 5. SPF
- [ ] 6. DKIM
- [ ] 7. DMARC
- [ ] 8. Email Spoofing and Impersonation
- [ ] 9. Phishing and Spear Phishing
- [ ] 10. Business Email Compromise
- [ ] 11. Malicious Attachments and Links
- [ ] 12. Email Security Gateways
- [ ] 13. Spam and Malware Detection
- [ ] 14. Email Threat Investigation
- [ ] 15. Email Incident Response

## Section 16 — Endpoint Security Fundamentals

- [ ] 1. Introduction to Endpoint Security
- [ ] 2. Endpoint Security Architecture
- [ ] 3. Endpoint Protection Platform (EPP)
- [ ] 4. Endpoint Detection and Response (EDR)
- [ ] 5. Antivirus and Anti-Malware
- [ ] 6. Host-Based Firewall
- [ ] 7. Endpoint Hardening
- [ ] 8. Windows Endpoint Security
- [ ] 9. Linux Endpoint Security
- [ ] 10. Process and Service Monitoring
- [ ] 11. File Integrity Monitoring
- [ ] 12. Windows Registry Monitoring
- [ ] 13. Application Control and Whitelisting
- [ ] 14. Endpoint Threat Detection
- [ ] 15. Malware and Ransomware Detection
- [ ] 16. Endpoint Logs, Investigation, Isolation, and Incident Response

---

# Recommended official documentation

Use vendor documentation for current product behavior and configuration:

- Microsoft Defender for Office 365: https://learn.microsoft.com/defender-office-365/
- Exchange Online Protection: https://learn.microsoft.com/defender-office-365/eop-about
- Microsoft Defender for Endpoint: https://learn.microsoft.com/defender-endpoint/
- Microsoft Sysinternals: https://learn.microsoft.com/sysinternals/
- Sysmon documentation: https://learn.microsoft.com/sysinternals/downloads/sysmon
- Windows security auditing: https://learn.microsoft.com/windows/security/threat-protection/auditing/basic-audit-policy-settings
- Wazuh documentation: https://documentation.wazuh.com/
- osquery documentation: https://osquery.io/
- MITRE ATT&CK: https://attack.mitre.org/
- SPF overview (RFC 7208): https://www.rfc-editor.org/rfc/rfc7208
- DKIM (RFC 6376): https://www.rfc-editor.org/rfc/rfc6376
- DMARC (RFC 7489): https://www.rfc-editor.org/rfc/rfc7489

---

## Final interview advice

Do not memorize definitions alone. For every concept, be ready to explain:

- What problem does it solve?
- How does it work?
- What logs or evidence would you inspect?
- What could cause a false positive?
- What would you do next as a Tier 1 SOC analyst?
- When would you escalate to Tier 2 or the incident-response team?

**Target outcome:** Be able to explain the fundamentals clearly, investigate basic email and endpoint alerts using evidence, write a concise SOC report, and describe safe, authorized response actions.
