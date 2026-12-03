---
title: "КСЗІ / Standards compliance: contoso.example"
project: "contoso.example"
client: "ТОВ «Контосо Енерджі»"
date: 2026-11-20
template: compliance
lang: en
risk: 86
findings: 94
---

# КСЗІ / Standards compliance

contoso.example · ТОВ «Контосо Енерджі» · 20 Nov 2026

*Findings are mapped to MITRE ATT&CK v20, CWE (flagging the 2025 CWE Top 25), OWASP Top 10:2025, OWASP WSTG v4.2, ISO/IEC 27001:2022 (ДСТУ ISO/IEC 27001:2023), NIST SP 800-53 Rev. 5 / НД ТЗІ 3.6-006-24 measures, GDPR and Law of Ukraine No. 2297-VI "On Personal Data Protection" articles for findings with personal data and, for systems certified under КСЗІ, to the functional services of НД ТЗІ 2.5-004-99 and the КСЗІ creation stages of НД ТЗІ 3.7-003-05.*

**Overall risk level: 86/100 - High**

> **Auditor's disclaimer.** The standards mapping is a guide for the auditor, not the conclusion of a state КСЗІ (complex information security system) examination or certification. The final conformity assessment is made by an authorised expert against the primary documents.

## Findings and standards

| No. | Severity | Finding | MITRE ATT&CK v20 | CWE / OWASP Top 10:2025 | WSTG v4.2 | ISO 27001 | NIST SP 800-53 / НД ТЗІ 3.6-006-24 | НД ТЗІ 2.5-004-99 | НД ТЗІ 3.7-003-05 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Critical | Bad redaction: the text under the box is readable (redacted.pdf) | T1213 | CWE-212 | \- | 8.11, 8.12 | AC-22 | \- | 6.1.2.5 |
| 2 | Critical | URL with an access token (contoso.blob.core.windows.net): 1 document | T1213.003 | \- | \- | \- | \- | \- | \- |
| 3 | Critical | Password in a connection string | T1552.001 | CWE-798, A07:2025 | WSTG-INFO-01 | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 4 | Critical | ICA file with a plaintext password (buh.ica) | T1552.001 | CWE-256, A06:2025 | \- | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 5 | High | Internal mail servers and addresses in the message headers (budget.msg) | T1590.005 | CWE-497, A01:2025 | \- | 8.12, 8.21 | AC-22 | \- | 6.1.2.4 |
| 6 | High | LNK shortcut reveals the computer name and MAC address (report.lnk) | T1592.001 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 7 | High | LNK shortcut reveals the computer name and MAC address (network.lnk) | T1592.001 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 8 | High | LNK shortcut reveals the computer name and MAC address (backup.zip) | T1592.001 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 9 | High | Deleted text is recoverable from older PDF revisions (revisions.pdf) | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 10 | High | Payment card number in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 11 | High | Individual tax number (RNOKPP) in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 12 | High | RDP file with a saved password (SRV-TS01.rdp) | T1552.001 | CWE-256, A06:2025 | \- | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 13 | High | Deleted text is recoverable from older PDF revisions (signed\_modified.pdf) | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 14 | High | Password in document text · objstm.pdf | T1552.001 | CWE-798, A07:2025 | WSTG-INFO-01 | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 15 | High | Hidden text and hidden rows/columns in hidden.xlsx | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 16 | High | IBAN account number in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 17 | High | Document modified after signing (signed\_modified.pdf) | T1565.001 | \- | \- | 8.24 | \- | ЦВ, НА | 6.1.2.5 |
| 18 | High | Archive with dangerous paths (Zip-Slip): backup.zip | T1204.002 | CWE-22 (Top 25), A01:2025 | \- | 8.7 | SI-10 | \- | \- |
| 19 | High | External data sources in schedule.xlsx | T1590 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 20 | High | Password in document text · legacy.doc | T1552.001 | CWE-798, A07:2025 | WSTG-INFO-01 | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 21 | High | Sender IP address in the message headers (budget.msg) | \- | CWE-497, A01:2025 | \- | 8.21 | AC-22 | \- | 6.1.2.4 |
| 22 | High | Internal mail servers and addresses in the message headers (backup.zip) | T1590.005 | CWE-497, A01:2025 | \- | 8.12, 8.21 | AC-22 | \- | 6.1.2.4 |
| 23 | High | Password in a data connection string | T1552.001 | CWE-798, A07:2025 | WSTG-INFO-01 | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 24 | High | Sender IP address in the message headers (backup.zip) | \- | CWE-497, A01:2025 | \- | 8.21 | AC-22 | \- | 6.1.2.4 |
| 25 | High | Azure SAS token | T1552.001 | CWE-798, A07:2025 | WSTG-INFO-01 | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 26 | High | Sender IP address in the message headers (budget.eml) | \- | CWE-497, A01:2025 | \- | 8.21 | AC-22 | \- | 6.1.2.4 |
| 27 | High | One individual's RNOKPP (tax number) in 3 documents | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 28 | High | Passport series and number in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 29 | Medium | iOS (EOL) in 3 documents | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 30 | Medium | Contacts of people in document text: 2 people | T1589.003, T1589.002 | CWE-359, A01:2025 | \- | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 31 | Medium | Adobe Photoshop (EOL) in 5 documents | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 32 | Medium | Document with VBA macros: legacy.doc | T1059.005 | \- | \- | 8.7 | SC-18 | \- | \- |
| 33 | Medium | Microsoft Office (EOL) in 9 documents | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 34 | Medium | Internal domain in Message-ID (budget.msg) | \- | \- | \- | \- | \- | \- | \- |
| 35 | Medium | Document with VBA macros: budget.xls | T1059.005 | \- | \- | 8.7 | SC-18 | \- | \- |
| 36 | Medium | GPS coordinates in 6 photos | T1591.001 | CWE-359, A01:2025 | \- | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 37 | Medium | Outdated OS iOS 16.6 in 1 document | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 38 | Medium | Document with VBA macros: schedule.xlsx | T1059.005 | \- | \- | 8.7 | SC-18 | \- | \- |
| 39 | Medium | Reply-To differs from the sender (budget.eml) | T1566 | \- | \- | 6.3 | AT-2(3) | \- | 6.1.2.7 |
| 40 | Medium | Exchange structure (X.500) in the message (budget.msg) | \- | \- | \- | \- | \- | \- | \- |
| 41 | Medium | Personal contacts in business cards (contacts.vcf) | \- | CWE-359, A01:2025 | \- | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.7 |
| 42 | Medium | Reply-To differs from the sender (backup.zip) | T1566 | \- | \- | 6.3 | AT-2(3) | \- | 6.1.2.7 |
| 43 | Medium | Outdated OS iOS 17.4 in 2 documents | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 44 | Medium | LNK shortcut points to a network share (network.lnk) | T1135 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 45 | Medium | Internal domain in Message-ID (budget.eml) | \- | \- | \- | \- | \- | \- | \- |
| 46 | Medium | EXIF thumbnail may differ from the photo (photo.jpg) | T1591 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 47 | Medium | Internal domain in Message-ID (backup.zip) | \- | \- | \- | \- | \- | \- | \- |
| 48 | Medium | Online meeting links in the calendar (meeting.ics) | \- | \- | \- | \- | \- | \- | \- |
| 49 | Medium | Tracked changes and deleted text kept in contract.docx | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 50 | Medium | Device serial number in a media file (iphone.mov) | T1592.001 | \- | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 51 | Medium | External data sources in hidden.xlsx | T1590 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 52 | Medium | Document with VBA macros: vbaProject.bin | T1059.005 | \- | \- | 8.7 | SC-18 | \- | \- |
| 53 | Medium | Personal contacts in business cards (backup.zip) | \- | CWE-359, A01:2025 | \- | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.7 |
| 54 | Medium | PDF contains JavaScript: report.pdf | T1204.002 | \- | \- | 8.7 | SC-18 | \- | \- |
| 55 | Medium | Hidden sheets in budget.xls: Зарплати, Службовий | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 56 | Medium | Hidden sheets in schedule.xlsx: Зарплати, Паролі | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 57 | Medium | Tracked changes and deleted text kept in letter.odt | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 58 | Medium | Hidden text and hidden rows/columns in signed\_hidden.docx | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 59 | Medium | Different authors or programs in PDF revisions (report.pdf) | \- | CWE-212 | \- | 8.10 | AC-22, SI-12(1) | \- | 6.1.2.7 |
| 60 | Medium | Signer data (qualified signature): Іван Петренко, 3 documents | T1589.001 | \- | \- | 5.34 | SI-12(1) | \- | 6.1.2.7 |
| 61 | Medium | Access restriction marking in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 62 | Medium | External data sources in network.vsdx | T1590 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 63 | Medium | Device serial number in a media file (photo.heic) | T1592.001 | \- | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 64 | Medium | Adobe Acrobat Pro XI (EOL) in 1 document | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 65 | Low | One phone number in 2 documents · backup.zip (+1) #1 | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 66 | Low | Reviewer comments kept in schedule.xlsx | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 67 | Low | Internal addresses and host names in the document (2) · budget.msg | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 68 | Low | OpenOffice.org 3.2 (EOL) in 1 document | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 69 | Low | Reviewer comments kept in strategy.pptx | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 70 | Low | Internal addresses and host names in the document (1) · contract.docx | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 71 | Low | Phone number in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 72 | Low | Internal paths and logins in the metadata of 17 documents | T1592 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 73 | Low | Internal addresses and host names in the document (1) · buh.ica | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 74 | Low | Outdated OS Windows 7 / Server 2008 R2 in 1 document | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 75 | Low | Outdated OS Windows XP in 2 documents | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 76 | Low | Microsoft 365 tenant ID in the message (budget.eml) | \- | \- | \- | \- | \- | \- | \- |
| 77 | Low | Reviewer comments kept in network.vsdx | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 78 | Low | Internal addresses and host names in the document (4) | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 79 | Low | Microsoft 365 tenant ID in the message (backup.zip) | \- | \- | \- | \- | \- | \- | \- |
| 80 | Low | One phone number in 2 documents · redacted.pdf (+1) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 81 | Low | One phone number in 2 documents · backup.zip (+1) #2 | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 82 | Low | Previous metadata versions kept in legacy.doc | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 83 | Low | Internal addresses and host names in the document (2) · budget.eml | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 84 | Low | Names of 9 computers and servers of the internal network | T1590 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 85 | Low | Signing time and TSA time stamp differ by more than a day (signed\_hidden.docx) | \- | \- | \- | 8.24 | \- | НА | \- |
| 86 | Low | Remote access settings exposed in the file SRV-TS01.rdp | T1590.002 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 87 | Low | Remote access settings exposed in the file buh.ica | T1590.002 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 88 | Low | Names of 19 employees exposed in document metadata | T1589.003 | CWE-359, A01:2025 | WSTG-INFO-01 | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.7 |
| 89 | Low | Internal addresses and host names in the document (1) · network.vsdx | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 90 | Low | Outdated OS Windows XP x64 / Server 2003 in 1 document | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 91 | Info | Corporate e-mail pattern identified: {f}.{last}@contoso.example | T1589.002 | \- | WSTG-INFO-01 | 6.3 | AT-2(3) | \- | 6.1.2.7 |
| 92 | Info | Scans without a text layer: 3 documents | \- | \- | \- | \- | \- | \- | \- |
| 93 | Info | Links to public cloud storage Google Drive: 1 document | T1213.003 | \- | \- | \- | \- | \- | \- |
| 94 | Info | Shared/service accounts in metadata: Administrator, admin, author, scan, user name | T1087 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.7 |

НД ТЗІ 2.5-004-99 and НД ТЗІ 3.7-003-05 are given for systems certified under КСЗІ. НД ТЗІ 3.6-006-24 measure codes are the NIST SP 800-53 codes.

## НД ТЗІ 3.6-006-24 / NIST SP 800-53 Rev. 5 security measures

| Control | Name | Findings |
| --- | --- | --- |
| AC-22 | Publicly Accessible Content | 55 |
| AT-2(3) | Literacy Training and Awareness \| Social Engineering and Mining | 3 |
| IA-5(7) | Authenticator Management \| No Embedded Unencrypted Static Authenticators | 7 |
| SA-22 | Unsupported System Components | 10 |
| SC-18 | Mobile Code | 5 |
| SI-10 | Information Input Validation | 1 |
| SI-12(1) | Information Management and Retention \| Limit Personally Identifiable Information Elements | 17 |

## Personal data protection (GDPR, Law No. 2297-VI)

| Name | Findings |
| --- | --- |
| GDPR Art. 5(1)(c): data minimisation | 18 |
| GDPR Art. 5(1)(f): integrity and confidentiality | 17 |
| GDPR Art. 32: security of processing | 18 |
| Law of Ukraine No. 2297-VI "On Personal Data Protection", Art. 6(3): data relevant, adequate and not excessive | 18 |
| Law of Ukraine No. 2297-VI "On Personal Data Protection", Art. 24: protection of personal data | 18 |

## НД ТЗІ 2.5-004-99 functional services (for systems certified under КСЗІ)

| Code | Service | Clause | Findings |
| --- | --- | --- | --- |
| НА | Sender authentication | 9.8 | 2 |
| НИ | Identification and authentication | 9.2 | 7 |
| ЦВ | Integrity during exchange | 7.4 | 1 |

## ISO/IEC 27001:2022 (ДСТУ ISO/IEC 27001:2023) Annex A controls

| Control | Name | Findings |
| --- | --- | --- |
| A.5.17 | Authentication information | 7 |
| A.5.34 | Privacy and protection of PII | 16 |
| A.6.3 | Information security awareness, education and training | 3 |
| A.8.7 | Protection against malware | 6 |
| A.8.8 | Management of technical vulnerabilities | 10 |
| A.8.10 | Information deletion | 14 |
| A.8.11 | Data masking | 11 |
| A.8.12 | Data leakage prevention | 58 |
| A.8.21 | Security of network services | 5 |
| A.8.24 | Use of cryptography | 2 |

## КСЗІ creation work, НД ТЗІ 3.7-003-05 (for systems certified under КСЗІ)

| Clause | Work | Findings |
| --- | --- | --- |
| 6.1.2.4 | Survey of the ITS computing system | 34 |
| 6.1.2.5 | Survey of the information environment | 34 |
| 6.1.2.7 | Survey of the user environment | 9 |

Findings without a standards mapping: 8.

---

Generated by FOCA-rs 2.0.0-beta.5 · 20 Nov 2026
