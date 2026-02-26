# Threat Intelligence Platform V1.0 - User Guide

## Overview

A comprehensive threat intelligence platform designed for SOC analysts to investigate IOCs (Indicators of Compromise), analyze suspicious emails, perform static file analysis, and use common investigation tools - all in one central dashboard.

---

## Quick Start

1. **Run the tool**: Double-click `ThreatIntel.exe` or run `python ThreatIntelPRO.py`
2. **Configure API Keys**: Click Settings and add your API keys
3. **Start investigating**: Paste IOCs, load emails, or analyze files

---

## Features

### Tab 1: Scanner (IOC Analysis)

| Feature | Description |
|---------|-------------|
| **Multi-IOC Input** | Paste IPs, domains, URLs, emails, hashes (comma/newline separated) |
| **File Import** | Load IOCs from .txt, .csv, or .log files |
| **Parallel Scanning** | 10 concurrent threads for fast analysis |
| **Result Caching** | 24-hour cache to avoid duplicate API calls |
| **AI Analysis** | OpenAI-powered threat context analysis |
| **Export** | CSV and PDF report generation |
| **Dashboard** | Visual charts showing verdict distribution |

### Tab 2: Email Lab

| Feature | Description |
|---------|-------------|
| **EML Parsing** | Load .eml files for full header analysis |
| **Header Analysis** | Extract From, To, Subject, Reply-To, X-Originating-IP |
| **Authentication** | SPF, DKIM, DMARC status with pass/fail indicators |
| **Hop Analysis** | Trace email path and identify source IP |
| **IOC Extraction** | Auto-extract URLs and IPs from email body |
| **Attachment Scan** | Calculate SHA256 and check VirusTotal |
| **External Tools** | Quick links to MXToolbox, Google Header Analyzer, etc. |

### Tab 3: Sandbox (File Analysis)

| Feature | Description |
|---------|-------------|
| **Hash Calculation** | MD5, SHA1, SHA256 for any file |
| **Entropy Analysis** | Detect packed/encrypted files (>7.0 = suspicious) |
| **PE Analysis** | Extract compilation time, sections, suspicious APIs |
| **YARA Scanning** | Run custom YARA rules against files |
| **String Extraction** | Extract embedded IPs, URLs, and artifacts |
| **Cloud Reputation** | Check hash against VirusTotal, VT YARA matches |
| **External Links** | VirusTotal, Hybrid Analysis, MalwareBazaar, Any.Run, Exploit-DB |

### Tab 4: Toolkit

| Tool | Description |
|------|-------------|
| **Defang/Refang** | Convert `http` to `hxxp` and `.` to `[.]` (and reverse) |
| **Base64** | Encode and decode Base64 strings |

---

## API Integrations

| Service | Data Provided | Required For |
|---------|---------------|--------------|
| **VirusTotal** | Detection ratio, vendors, country, AS owner | All IOC types |
| **AbuseIPDB** | Abuse confidence score, ISP, country | IPs only |
| **Shodan** | Open ports, services | IPs only |
| **URLScan.io** | Screenshots, malicious verdicts | URLs/Domains |
| **GreyNoise** | Internet scanner classification | IPs only |
| **AlienVault OTX** | Threat pulse count | All IOC types |
| **HaveIBeenPwned** | Data breach information | Emails only |
| **OpenAI** | AI-powered threat analysis | Optional |

### Getting API Keys (Free Tiers Available)

| Service | URL |
|---------|-----|
| VirusTotal | https://www.virustotal.com/gui/my-apikey |
| AbuseIPDB | https://www.abuseipdb.com/api |
| Shodan | https://account.shodan.io/ |
| URLScan | https://urlscan.io/user/signup |
| GreyNoise | https://www.greynoise.io/plans |
| OTX | https://otx.alienvault.com/api |
| HIBP | https://haveibeenpwned.com/API/Key |

---

## Understanding Results

### Verdict Categories

| Verdict | Meaning | Action |
|---------|---------|--------|
| **CRITICAL** | High-confidence malicious (VT detections + high abuse score) | Block immediately |
| **MALICIOUS** | VirusTotal detections found | Investigate and likely block |
| **LEAKED** | Email found in data breaches | Password reset required |
| **RISKY PORTS** | Exposed dangerous ports (RDP, SMB, Telnet) | Review firewall rules |
| **SUSPICIOUS** | Moderate abuse score or new domain | Monitor closely |
| **NEW DOMAIN** | Domain less than 30 days old | Exercise caution |
| **INTERNAL** | Private IP address (RFC1918) | No external threat |
| **CLEAN** | No threats detected | Safe to allow |

### Key Indicators

| Indicator | Interpretation |
|-----------|----------------|
| **VT Score** | Number of AV engines detecting as malicious (e.g., "5" = 5 detections) |
| **Abuse Score** | AbuseIPDB confidence percentage (>70% = critical) |
| **Domain Age** | Days since domain registration (<30 = suspicious) |
| **GreyNoise** | "benign" = scanner, "malicious" = known attacker |
| **OTX Pulses** | Number of threat intelligence reports mentioning this IOC |

---

## Workflow for Analysts

### Scenario 1: Suspicious IP Investigation

1. Paste IP in Scanner tab
2. Click **ANALYZE**
3. Review:
   - VT detections
   - Abuse score
   - Shodan ports
   - GreyNoise classification
4. Right-click for AI Analysis or WHOIS/DNS lookup
5. Export findings to PDF

### Scenario 2: Phishing Email Analysis

1. Go to **Email Lab** tab
2. Click **Load .eml File**
3. Check SPF/DKIM/DMARC status
4. Review Reply-To mismatch warnings
5. Check extracted IOCs
6. Verify attachment hashes on VirusTotal

### Scenario 3: Suspicious File Analysis

1. Go to **Sandbox** tab
2. Click **Load File**
3. Review:
   - File entropy (>7.0 = packed)
   - PE suspicious APIs
   - YARA rule matches
   - Extracted IOCs
4. Check cloud reputation via buttons
5. Search Exploit-DB for known exploits

---

## YARA Rules

### Creating Custom Rules

1. Click **YARA Editor** in Sandbox tab
2. Write your YARA rules
3. Click **Check Syntax & Save**
4. Rules are saved to `rules.yar`

### Example Rule

```yara
rule SuspiciousPowerShell {
    strings:
        $a = "powershell" nocase
        $b = "-encodedcommand" nocase
        $c = "downloadstring" nocase
    condition:
        2 of them
}
```

---

## Files

| File | Purpose |
|------|---------|
| `ThreatIntelPRO.py` | Main application |
| `ThreatIntel.exe` | Standalone executable |
| `config.json` | Encrypted API keys (DPAPI) |
| `ioc_cache.db` | SQLite result cache |
| `rules.yar` | Custom YARA rules |
| `search_history.txt` | Search audit log |
| `threatintel.log` | Application log |

---

## Security Notes

- API keys are encrypted using Windows DPAPI (falls back to obfuscation if unavailable)
- Results are cached locally for 24 hours
- Search history is logged for audit purposes
- No data is sent to external servers except configured API endpoints

---

## Keyboard Shortcuts

| Action | Shortcut |
|--------|----------|
| Copy IOC | Right-click > Copy Indicator |
| Open VT | Double-click row |
| AI Analysis | Right-click > Generate AI Analysis |

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| "Rate Limit" errors | Add API keys or wait between scans |
| Missing libraries | Run: `pip install pefile yara-python python-whois dnspython reportlab pillow matplotlib` |
| YARA not working | Install: `pip install yara-python` |
| PE analysis fails | Install: `pip install pefile` |
| PDF export fails | Install: `pip install reportlab` |

---

## Version History

| Version | Changes |
|---------|---------|
| V1.0 | Major release: Secure key storage (DPAPI), Exploit-DB integration, logging, code optimization |
| V0.3 | Added HIBP, OTX, YARA editor |
| V0.2 | Added Email Lab, Sandbox, AI analysis |
| V0.1 | Initial release |

---

## Support

For issues or feature requests, contact the SOC team lead.

---

*Threat Intelligence Platform - Built for SOC Analysts*
