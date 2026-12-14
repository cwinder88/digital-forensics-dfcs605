# Digital Forensics: Multi-Unit Forensic Examination

**Author:** Jamal Winder
**Context:** UMGC DFCS 605 — Digital Forensic Investigation Science (Units 3–7, August–September 2026)
**Tools:** FTK Imager · Autopsy · Volatility · ProcDump · Process Explorer · Redline · PowerShell · VirusTotal · Gary Kessler File Signatures Table

## Overview

An integrated forensic examination of `Image_Project.E01` — a 243 MB NTFS volume labeled SECRET — plus live-system analysis of the examination workstation. Five lab units build one investigation: file signature analysis, NTFS file system analysis, browser/system artifact analysis, live port-to-process mapping with memory forensics, and final hash reverification.

## Key findings

- **Disguised executables (Unit 3):** Of 18 files examined by magic-byte signature, 5 had extension mismatches. Two were Windows PE executables masquerading as `file12.docx` and `file16.png` (MITRE ATT&CK T1036, Masquerading).
- **Confirmed malware (Unit 4):** A randomly named file on the SECRET volume hash-matched known malware `inject.exe` exactly (MD5/SHA1). Its Modified timestamp predated its Created timestamp by two weeks — consistent with timestomping (T1070.006) — and NTFS permissions granted Full Control to Everyone (SID S-1-1-0), positioning it for execution under any account.
- **Artifact analysis (Unit 5):** Autopsy extraction of browser history, prefetch files, and registry run keys, with IoCs mapped to MITRE ATT&CK techniques (T1036, T1027, T1070.006, T1547.001, T1057, T1049).
- **Live analysis (Unit 6):** `netstat -ano` port-to-process mapping tied established connections to Chrome and Edge PIDs; executable paths verified via WMIC/tasklist; process memory acquired with ProcDump and analyzed in Volatility (pslist/pstree, cmdline, netscan) and Redline; browser executable SHA-256 hashes verified clean on VirusTotal, ruling out process hollowing/replacement.
- **Integrity (Unit 7):** Final MD5/SHA1 reverification of all evidence matched original values exactly, with a full chain-of-custody record across the multi-unit examination.

## Methodology

Read-only examination throughout, consistent with NIST SP 800-86: hex signature inspection cross-referenced to the Gary Kessler table, NTFS metadata/ACE analysis, hash comparison against a known-malware reference set, artifact timeline correlation, live connection-to-process attribution, memory dump analysis, and dual-algorithm hash verification at acquisition and close-out.

## Skills demonstrated

Digital forensic examination · FTK Imager · Autopsy · File signature analysis · NTFS forensics (timestamps, ACEs) · Malware identification by hash · Browser/prefetch/registry artifacts · Live response (netstat, tasklist, WMIC) · Memory forensics (Volatility, ProcDump) · MITRE ATT&CK mapping · Chain of custody · Forensic reporting

## Deliverables

- [Multi-Unit Forensic Examination Report — Units 3–7 (PDF)](DFCS-605-Multi-Unit-Forensic-Examination-Report.pdf) — 35 pages, 15 figures, full 18-file results table, ATT&CK mapping, recommendations, and chain of custody. Lab placeholder fields replaced with lab-record references for public sharing.
- [File Signature Analysis Report — Unit 3 (PDF)](DFCS-605-File-Signature-Analysis-Report.pdf) — 14-page supporting report with paired FTK Imager / reference-table screenshot evidence.
- [Forensic Imaging and Hashing — Unit 2 (PDF)](DFCS-605-Unit2-Forensic-Imaging-Hashing.pdf) — 24-page foundation report: loading the E01 image in FTK Imager, parsing the NTFS SECRET volume, identifying randomly named suspect files, and the original MD5/SHA1 hash match confirming `inject.exe`, with MZ-header hex verification and timestamp/ACE analysis.
- [Live System Port-to-Process Mapping — Unit 6 Lab (PDF)](DFCS-605-Unit6-Live-Port-to-Process.pdf) — 16 pages, 10 screenshots: ipconfig/nslookup baseline, `netstat -ano` connection-to-PID mapping, tasklist/WMIC executable-path confirmation for Chrome and Edge, PowerShell SHA-256 hashing, and VirusTotal verification (0/70 and 0/72 vendors flagged).

## Notes

Coursework performed in the UMGC virtual lab environment on provided evidence. No original evidence was modified.
