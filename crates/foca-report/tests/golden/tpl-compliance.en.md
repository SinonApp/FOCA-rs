---
title: "КСЗІ / Standards compliance: contoso.example"
project: "contoso.example"
client: "ТОВ «Контосо Енерджі»"
date: 2026-11-20
template: compliance
lang: en
risk: 85
findings: 84
---

# КСЗІ / Standards compliance

contoso.example · ТОВ «Контосо Енерджі» · 20 Nov 2026

*Findings are mapped to MITRE ATT&CK v20, CWE (flagging the 2025 CWE Top 25), OWASP Top 10:2025, OWASP WSTG v4.2, ISO/IEC 27001:2022 (ДСТУ ISO/IEC 27001:2023), NIST SP 800-53 Rev. 5 / НД ТЗІ 3.6-006-24 measures, GDPR and Law of Ukraine No. 2297-VI "On Personal Data Protection" articles for findings with personal data and, for systems certified under КСЗІ, to the functional services of НД ТЗІ 2.5-004-99 and the КСЗІ creation stages of НД ТЗІ 3.7-003-05.*

**Overall risk level: 85/100 - High**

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
| 9 | High | Payment card number in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 10 | High | RDP file with a saved password (SRV-TS01.rdp) | T1552.001 | CWE-256, A06:2025 | \- | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 11 | High | Password in document text · objstm.pdf | T1552.001 | CWE-798, A07:2025 | WSTG-INFO-01 | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 12 | High | Document modified after signing (signed\_modified.pdf) | T1565.001 | \- | \- | 8.24 | \- | ЦВ, НА | 6.1.2.5 |
| 13 | High | Archive with dangerous paths (Zip-Slip): backup.zip | T1204.002 | CWE-22 (Top 25), A01:2025 | \- | 8.7 | SI-10 | \- | \- |
| 14 | High | External data sources in schedule.xlsx | T1590 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 15 | High | Password in document text · legacy.doc | T1552.001 | CWE-798, A07:2025 | WSTG-INFO-01 | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 16 | High | Sender IP address in the message headers (budget.msg) | \- | CWE-497, A01:2025 | \- | 8.21 | AC-22 | \- | 6.1.2.4 |
| 17 | High | Internal mail servers and addresses in the message headers (backup.zip) | T1590.005 | CWE-497, A01:2025 | \- | 8.12, 8.21 | AC-22 | \- | 6.1.2.4 |
| 18 | High | Password in a data connection string | T1552.001 | CWE-798, A07:2025 | WSTG-INFO-01 | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 19 | High | Sender IP address in the message headers (backup.zip) | \- | CWE-497, A01:2025 | \- | 8.21 | AC-22 | \- | 6.1.2.4 |
| 20 | High | Azure SAS token | T1552.001 | CWE-798, A07:2025 | WSTG-INFO-01 | 5.17, 8.12 | IA-5(7) | НИ | 6.1.2.5 |
| 21 | High | Sender IP address in the message headers (budget.eml) | \- | CWE-497, A01:2025 | \- | 8.21 | AC-22 | \- | 6.1.2.4 |
| 22 | High | Passport series and number in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 23 | Medium | Contacts of people in document text: 2 people | T1589.003, T1589.002 | CWE-359, A01:2025 | \- | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 24 | Medium | Internal domain in Message-ID (budget.msg) | \- | \- | \- | \- | \- | \- | \- |
| 25 | Medium | Deleted text is recoverable from older PDF revisions (revisions.pdf) | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 26 | Medium | GPS coordinates in 6 photos | T1591.001 | CWE-359, A01:2025 | \- | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 27 | Medium | Reply-To differs from the sender (budget.eml) | T1566 | \- | \- | 6.3 | AT-2(3) | \- | 6.1.2.7 |
| 28 | Medium | Exchange structure (X.500) in the message (budget.msg) | \- | \- | \- | \- | \- | \- | \- |
| 29 | Medium | Personal contacts in business cards (contacts.vcf) | \- | CWE-359, A01:2025 | \- | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.7 |
| 30 | Medium | Reply-To differs from the sender (backup.zip) | T1566 | \- | \- | 6.3 | AT-2(3) | \- | 6.1.2.7 |
| 31 | Medium | LNK shortcut points to a network share (network.lnk) | T1135 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 32 | Medium | Internal domain in Message-ID (budget.eml) | \- | \- | \- | \- | \- | \- | \- |
| 33 | Medium | EXIF thumbnail may differ from the photo (photo.jpg) | T1591 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 34 | Medium | Internal domain in Message-ID (backup.zip) | \- | \- | \- | \- | \- | \- | \- |
| 35 | Medium | Online meeting links in the calendar (meeting.ics) | \- | \- | \- | \- | \- | \- | \- |
| 36 | Medium | Tracked changes and deleted text kept in contract.docx | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 37 | Medium | Deleted text is recoverable from older PDF revisions (signed\_modified.pdf) | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 38 | Medium | Device serial number in a media file (iphone.mov) | T1592.001 | \- | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 39 | Medium | External data sources in hidden.xlsx | T1590 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 40 | Medium | IBAN account number in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 41 | Medium | Individual tax numbers (RNOKPP) in 4 documents | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 42 | Medium | Personal contacts in business cards (backup.zip) | \- | CWE-359, A01:2025 | \- | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.7 |
| 43 | Medium | PDF contains JavaScript: report.pdf | T1204.002 | \- | \- | 8.7 | SC-18 | \- | \- |
| 44 | Medium | Hidden sheets in budget.xls: Зарплати, Службовий | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 45 | Medium | Hidden sheets in schedule.xlsx: Зарплати, Паролі | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 46 | Medium | Tracked changes and deleted text kept in letter.odt | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 47 | Medium | Access restriction marking in the document (personal.docx) | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 48 | Medium | Documents with VBA macros: 4 documents | T1059.005 | \- | \- | 8.7 | SC-18 | \- | \- |
| 49 | Medium | External data sources in network.vsdx | T1590 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 50 | Medium | Device serial number in a media file (photo.heic) | T1592.001 | \- | \- | 8.12 | AC-22 | \- | 6.1.2.4 |
| 51 | Low | iOS (EOL) in 3 documents | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 52 | Low | Adobe Photoshop (EOL) in 5 documents | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 53 | Low | Internal addresses and host names in the document (2) · budget.msg | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 54 | Low | Microsoft Office (EOL) in 9 documents | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 55 | Low | Hidden text and hidden rows/columns: 2 documents | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 56 | Low | Internal addresses and host names in the document (1) · contract.docx | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 57 | Low | Internal paths and logins in the metadata of 17 documents | T1592 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 58 | Low | Internal addresses and host names in the document (1) · buh.ica | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 59 | Low | Outdated OS iOS 16.6 in 1 document | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 60 | Low | Microsoft 365 tenant ID in the message (budget.eml) | \- | \- | \- | \- | \- | \- | \- |
| 61 | Low | Reviewer comments: 3 documents | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 62 | Low | Internal addresses and host names in the document (4) | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 63 | Low | Outdated OS iOS 17.4 in 2 documents | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 64 | Low | Microsoft 365 tenant ID in the message (backup.zip) | \- | \- | \- | \- | \- | \- | \- |
| 65 | Low | Previous metadata versions kept in legacy.doc | T1213 | CWE-212 | \- | 8.10, 8.12 | AC-22 | \- | 6.1.2.5 |
| 66 | Low | Internal addresses and host names in the document (2) · budget.eml | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 67 | Low | Phone numbers in 5 documents | T1213 | CWE-359, A01:2025 | \- | 5.34, 8.11, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.5 |
| 68 | Low | Names of 9 computers and servers of the internal network | T1590 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 69 | Low | Different authors or programs in PDF revisions (report.pdf) | \- | CWE-212 | \- | 8.10 | AC-22, SI-12(1) | \- | 6.1.2.7 |
| 70 | Low | Signing time and TSA time stamp differ by more than a day (signed\_hidden.docx) | \- | \- | \- | 8.24 | \- | НА | \- |
| 71 | Low | Signer data (qualified signature): Іван Петренко, 3 documents | T1589.001 | \- | \- | 5.34 | SI-12(1) | \- | 6.1.2.7 |
| 72 | Low | Remote access settings exposed in the file SRV-TS01.rdp | T1590.002 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 73 | Low | Remote access settings exposed in the file buh.ica | T1590.002 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 74 | Low | Names of 18 employees exposed in document metadata | T1589.003 | CWE-359, A01:2025 | WSTG-INFO-01 | 5.34, 8.12 | AC-22, SI-12(1) | \- | 6.1.2.7 |
| 75 | Low | Internal addresses and host names in the document (1) · network.vsdx | T1590.005 | CWE-497, A01:2025 | WSTG-INFO-01 | 8.12 | AC-22 | \- | 6.1.2.4 |
| 76 | Info | Corporate e-mail pattern identified: {f}.{last}@contoso.example | T1589.002 | \- | WSTG-INFO-01 | 6.3 | AT-2(3) | \- | 6.1.2.7 |
| 77 | Info | Scans without a text layer: 3 documents | \- | \- | \- | \- | \- | \- | \- |
| 78 | Info | OpenOffice.org 3.2 (EOL) in 1 document | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 79 | Info | Outdated OS Windows 7 / Server 2008 R2 in 1 document | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 80 | Info | Outdated OS Windows XP in 2 documents | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 81 | Info | Links to public cloud storage Google Drive: 1 document | T1213.003 | \- | \- | \- | \- | \- | \- |
| 82 | Info | Shared/service accounts in metadata: Administrator, admin, author, scan, user name | T1087 | CWE-497, A01:2025 | \- | 8.12 | AC-22 | \- | 6.1.2.7 |
| 83 | Info | Outdated OS Windows XP x64 / Server 2003 in 1 document | T1592.002 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |
| 84 | Info | LibreOffice 7.2.5.2 (EOL) in 1 document | T1203 | CWE-1104, A03:2025 | \- | 8.8 | SA-22 | \- | 6.1.2.4 |

НД ТЗІ 2.5-004-99 and НД ТЗІ 3.7-003-05 are given for systems certified under КСЗІ. НД ТЗІ 3.6-006-24 measure codes are the NIST SP 800-53 codes.

## НД ТЗІ 3.6-006-24 / NIST SP 800-53 Rev. 5 security measures

| Control | Name | Findings |
| --- | --- | --- |
| AC-22 | Publicly Accessible Content | 48 |
| AT-2(3) | Literacy Training and Awareness \| Social Engineering and Mining | 3 |
| IA-5(7) | Authenticator Management \| No Embedded Unencrypted Static Authenticators | 7 |
| SA-22 | Unsupported System Components | 10 |
| SC-18 | Mobile Code | 2 |
| SI-10 | Information Input Validation | 1 |
| SI-12(1) | Information Management and Retention \| Limit Personally Identifiable Information Elements | 13 |

## Personal data protection (GDPR, Law No. 2297-VI)

| Name | Findings |
| --- | --- |
| GDPR Art. 5(1)(c): data minimisation | 14 |
| GDPR Art. 5(1)(f): integrity and confidentiality | 13 |
| GDPR Art. 32: security of processing | 14 |
| Law of Ukraine No. 2297-VI "On Personal Data Protection", Art. 6(3): data relevant, adequate and not excessive | 14 |
| Law of Ukraine No. 2297-VI "On Personal Data Protection", Art. 24: protection of personal data | 14 |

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
| A.5.34 | Privacy and protection of PII | 12 |
| A.6.3 | Information security awareness, education and training | 3 |
| A.8.7 | Protection against malware | 3 |
| A.8.8 | Management of technical vulnerabilities | 10 |
| A.8.10 | Information deletion | 11 |
| A.8.11 | Data masking | 7 |
| A.8.12 | Data leakage prevention | 51 |
| A.8.21 | Security of network services | 5 |
| A.8.24 | Use of cryptography | 2 |

## КСЗІ creation work, НД ТЗІ 3.7-003-05 (for systems certified under КСЗІ)

| Clause | Work | Findings |
| --- | --- | --- |
| 6.1.2.4 | Survey of the ITS computing system | 34 |
| 6.1.2.5 | Survey of the information environment | 27 |
| 6.1.2.7 | Survey of the user environment | 9 |

Findings without a standards mapping: 8.

---

Generated by FOCA-rs 2.0.0-beta.5.2 · 20 Nov 2026
