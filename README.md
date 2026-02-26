# SOC Forensic Investigator Platform v2.0.0

A comprehensive, USB-portable forensic investigation toolkit for SOC analysts and incident responders.

## Features

### Evidence Collection (`SOC_Collector.exe`)
- **RAM Acquisition** - Memory dump using Magnet DumpIt
- **Live System Data** - Running processes, network connections, ARP table
- **Persistence Mechanisms** - Registry autoruns, scheduled tasks, services, WMI subscriptions
- **Execution Artifacts** - Shimcache, Amcache, UserAssist, Prefetch, PowerShell history
- **Browser Forensics** - Chrome, Edge, Firefox history, downloads, cookies
- **File System** - Recent files, USB artifacts, jump lists, shellbags
- **Event Logs** - Security, System, PowerShell, Windows Defender logs
- **Registry Hives** - SAM, SYSTEM, SOFTWARE, NTUSER.DAT collection

### Analysis Dashboard (`dashboard.py`)
- **15 Investigation Tabs**: Home, Search, Findings, Timeline, Processes, Network, Persistence, Execution, Files, USB, Logs, Software, Browser, MITRE ATT&CK, Integrity
- **Risk Scoring Engine** - Weighted scoring with category caps and finding deduplication
- **MITRE ATT&CK Mapping** - Automatic technique tagging for findings
- **Sigma Rule Engine** - YAML-based detection rules
- **YARA Scanning** - Pattern matching on evidence files
- **Threat Intelligence** - Built-in malicious indicator database
- **Multi-Case Support** - Switch between multiple evidence collections

## Requirements

### For Collection (Windows only)
- Windows 10/11 or Windows Server 2016+
- Administrator privileges
- Python 3.10+ with dependencies (or use portable Python)

### For Analysis
- Python 3.10+ with Streamlit
- Or use the included portable Python environment

## Quick Start

### Option 1: USB Portable (Recommended)

1. **Install Dependencies** (first time only):
   ```
   Double-click: INSTALL_DEPS.bat
   ```

2. **Collect Evidence** (on target machine):
   ```
   Right-click SOC_Collector.exe -> Run as Administrator
   ```

3. **Analyze Evidence**:
   ```
   Double-click: START_INVESTIGATION.bat
   ```
   Dashboard opens at `http://localhost:8501`

### Option 2: Manual Setup

1. **Install Python dependencies**:
   ```bash
   pip install streamlit pandas psutil pycryptodome pywin32
   pip install yara-python pyyaml  # Optional: for YARA/Sigma
   ```

2. **Run collector**:
   ```bash
   python collector.py  # Requires Admin
   ```

3. **Run dashboard**:
   ```bash
   streamlit run dashboard.py
   ```

## Project Structure

```
USB1complited/
├── collector.py          # Evidence collector script
├── dashboard.py          # Streamlit dashboard entry point
├── SOC_Collector.exe     # Compiled collector (run as Admin)
├── START_INVESTIGATION.bat   # Launch dashboard
├── INSTALL_DEPS.bat      # Install portable dependencies
├── core/                 # Core analysis engines
│   ├── risk_engine.py    # Risk scoring with MITRE mapping
│   ├── sigma_engine.py   # Sigma rule processing
│   ├── yara_engine.py    # YARA scanning
│   ├── threat_intel.py   # Threat intelligence
│   ├── security.py       # XSS prevention, input validation
│   ├── data_loader.py    # JSON evidence loader
│   ├── correlator.py     # Artifact correlation
│   └── evidence_cache.py # Session state caching
├── tabs/                 # Dashboard tab modules
│   ├── home.py, search.py, findings.py, timeline.py
│   ├── processes.py, network.py, persistence.py
│   ├── execution.py, files.py, usb.py, logs.py
│   ├── software.py, browser.py, mitre.py, integrity.py
├── components/           # Reusable UI components
├── config/               # Risk rules and Sigma rules
│   ├── risk_rules.json
│   └── sigma_rules/
├── rules/yara/           # YARA rule files
├── tools/                # External tools
│   ├── DumpIt.exe        # RAM acquisition
│   └── MemProcFS/        # Memory analysis
└── Python_Portable/      # Embedded Python environment
```

## Evidence Output

Collector creates timestamped folders:
```
Evidence_HOSTNAME_YYYYMMDD_HHMMSS/
├── processes.json
├── network_connections.json
├── registry_autoruns.json
├── scheduled_tasks.json
├── services_list.json
├── shimcache.json
├── browser_history.json
├── browser_downloads.json
├── event_logs_*.json
├── file_hashes.json
├── collection.log
└── index.html
```

## Detection Capabilities

### Risk Engine Categories
- Credential access (Mimikatz, LSASS dumps)
- Encoded commands (Base64 PowerShell)
- Office macro execution
- Suspicious network ports
- Log clearing events
- WMI persistence
- BITS job abuse

### MITRE ATT&CK Coverage
- T1003 - Credential Dumping
- T1059 - Command Line Interface
- T1566 - Phishing
- T1071 - Application Layer Protocol
- T1070 - Indicator Removal
- T1136 - Create Account
- And 50+ more techniques

## Security Features

- **XSS Prevention** - HTML escaping on all displayed values
- **Credential Masking** - Auto-masks API keys, passwords, tokens
- **Path Validation** - Prevents path traversal attacks
- **Input Sanitization** - Safe handling of untrusted data
- **No External Dependencies** - Runs fully offline

## Building the Collector

```bash
pip install pyinstaller
pyinstaller --onefile --uac-admin --icon=shield.ico --name=SOC_Collector collector.py
```

## Troubleshooting

| Issue | Solution |
|-------|----------|
| "Requires Administrator" | Right-click -> Run as Administrator |
| Dashboard won't start | Run `INSTALL_DEPS.bat` first |
| No evidence folders found | Run collector first to gather evidence |
| Missing RAM dump | Ensure DumpIt.exe is in tools/ folder |

## Version History

- **v2.0.0** - Sigma/YARA integration, threat intel, multi-case support
- **v1.0.0** - Initial release with core collection

## License

For authorized security testing and incident response only.

---

*SOC Forensic Investigator Platform - Advanced Threat Detection & Analysis*

Project Structure

  USB1complited/
  ├── SOC_Collector.exe      # NEW - v2.0.0 collector
  ├── README.md              # NEW - documentation
  ├── collector.py           # FIXED - shell=True removed
  ├── dashboard.py           # v2.0.0
  ├── START_INVESTIGATION.bat
  ├── INSTALL_DEPS.bat
  ├── core/
  ├── tabs/
  ├── components/
  ├── config/
  ├── rules/
  ├── tools/
  └── Python_Portable/