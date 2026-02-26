"""
Process Intelligence Tab.
Displays process information with risk scoring, deep dive analysis, and process tree.
"""
import os
import streamlit as st
import pandas as pd
import re

from core.data_loader import load_json, sanitize_dataframe
from core.risk_engine import RiskEngine
from core.security import escape_html, safe_html_value, logger
from components.data_table import ForensicTable, create_virustotal_link
from config.theme import THEME


# MITRE ATT&CK Techniques for Process Analysis
MITRE_TECHNIQUES = {
    "T1059": {"name": "Command & Scripting Interpreter", "tactic": "Execution", "url": "https://attack.mitre.org/techniques/T1059/"},
    "T1055": {"name": "Process Injection", "tactic": "Defense Evasion", "url": "https://attack.mitre.org/techniques/T1055/"},
    "T1036": {"name": "Masquerading", "tactic": "Defense Evasion", "url": "https://attack.mitre.org/techniques/T1036/"},
    "T1543": {"name": "Create/Modify System Process", "tactic": "Persistence", "url": "https://attack.mitre.org/techniques/T1543/"},
    "T1134": {"name": "Access Token Manipulation", "tactic": "Defense Evasion", "url": "https://attack.mitre.org/techniques/T1134/"},
}

# Suspicious process patterns
SUSPICIOUS_PROCESSES = {
    "lolbins": {
        "names": ["mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe",
                  "msiexec.exe", "wmic.exe", "cscript.exe", "wscript.exe", "installutil.exe",
                  "regasm.exe", "regsvcs.exe", "msbuild.exe", "cmstp.exe", "odbcconf.exe"],
        "risk": 40,
        "mitre": "T1218",
        "description": "Living-off-the-Land Binary"
    },
    "shells": {
        "names": ["cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe"],
        "risk": 20,
        "mitre": "T1059",
        "description": "Command Shell"
    },
    "remote_tools": {
        "names": ["psexec.exe", "psexesvc.exe", "paexec.exe", "winexesvc.exe", "winrm.exe",
                  "wsmprovhost.exe", "schtasks.exe", "at.exe"],
        "risk": 50,
        "mitre": "T1021",
        "description": "Remote Execution Tool"
    },
    "credential_tools": {
        "names": ["mimikatz.exe", "procdump.exe", "lsass.exe", "sekurlsa.exe", "wce.exe",
                  "gsecdump.exe", "pwdump.exe", "cachedump.exe"],
        "risk": 80,
        "mitre": "T1003",
        "description": "Credential Access Tool"
    },
    "hacking_tools": {
        "names": ["nmap.exe", "nc.exe", "netcat.exe", "ncat.exe", "masscan.exe",
                  "hydra.exe", "medusa.exe", "john.exe", "hashcat.exe", "burp.exe"],
        "risk": 90,
        "mitre": "T1046",
        "description": "Hacking Tool"
    },
    "mining": {
        "names": ["xmrig.exe", "minerd.exe", "cgminer.exe", "bfgminer.exe", "ethminer.exe",
                  "phoenix.exe", "t-rex.exe", "nbminer.exe"],
        "risk": 70,
        "mitre": "T1496",
        "description": "Cryptocurrency Miner"
    }
}

# Suspicious command line patterns
SUSPICIOUS_CMDLINE_PATTERNS = [
    {"pattern": r"-enc\s+[A-Za-z0-9+/=]{50,}", "risk": 70, "desc": "Encoded PowerShell", "mitre": "T1059.001"},
    {"pattern": r"-nop\s+-w\s+hidden", "risk": 60, "desc": "Hidden PowerShell", "mitre": "T1059.001"},
    {"pattern": r"downloadstring|iex|invoke-expression", "risk": 70, "desc": "Download & Execute", "mitre": "T1059.001"},
    {"pattern": r"bypass|unrestricted|executionpolicy", "risk": 50, "desc": "Execution Policy Bypass", "mitre": "T1059.001"},
    {"pattern": r"\\AppData\\Local\\Temp\\[^\\]+\.exe", "risk": 60, "desc": "Temp Execution", "mitre": "T1204"},
    {"pattern": r"\\Users\\Public\\", "risk": 50, "desc": "Public Folder Execution", "mitre": "T1204"},
    {"pattern": r"http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "risk": 60, "desc": "IP-based URL", "mitre": "T1071"},
    {"pattern": r"net\s+(user|localgroup|group)\s+", "risk": 40, "desc": "User Enumeration", "mitre": "T1087"},
    {"pattern": r"reg\s+(add|delete|query)\s+.*run", "risk": 60, "desc": "Registry Run Key", "mitre": "T1547.001"},
    {"pattern": r"schtasks\s+/create", "risk": 50, "desc": "Scheduled Task Creation", "mitre": "T1053.005"},
    {"pattern": r"whoami\s*/priv", "risk": 30, "desc": "Privilege Check", "mitre": "T1033"},
    {"pattern": r"vssadmin.*shadows", "risk": 80, "desc": "Shadow Copy Manipulation", "mitre": "T1490"},
]

# Suspicious parent-child relationships
SUSPICIOUS_CHAINS = {
    "office_spawn_shell": {
        "parents": ["winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "onenote.exe", "msaccess.exe"],
        "children": ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe"],
        "risk": 80,
        "mitre": "T1566.001",
        "description": "Office Application Spawning Shell"
    },
    "browser_spawn_shell": {
        "parents": ["chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe"],
        "children": ["cmd.exe", "powershell.exe", "mshta.exe"],
        "risk": 70,
        "mitre": "T1189",
        "description": "Browser Spawning Shell"
    },
    "explorer_spawn_script": {
        "parents": ["explorer.exe"],
        "children": ["wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe"],
        "risk": 50,
        "mitre": "T1204",
        "description": "Explorer Spawning Script Host"
    },
    "services_spawn_shell": {
        "parents": ["services.exe", "svchost.exe"],
        "children": ["cmd.exe", "powershell.exe"],
        "risk": 60,
        "mitre": "T1569.002",
        "description": "Service Spawning Shell"
    },
    "wmiprvse_spawn": {
        "parents": ["wmiprvse.exe"],
        "children": ["cmd.exe", "powershell.exe"],
        "risk": 70,
        "mitre": "T1047",
        "description": "WMI Execution"
    }
}


def analyze_process(proc: dict) -> dict:
    """Analyze a single process for suspicious indicators."""
    result = {
        "indicator": "✅",
        "risk_score": 0,
        "risk_level": "info",
        "findings": [],
        "mitre": []
    }

    name = str(proc.get("name", "")).lower()
    cmdline = str(proc.get("cmdline", "")).lower()
    parent_name = str(proc.get("parent_name", "")).lower()
    sig_status = proc.get("SignatureStatus", "Unknown")
    exe_path = str(proc.get("exe", "")).lower()

    # Check suspicious process names
    for category, data in SUSPICIOUS_PROCESSES.items():
        if any(n.lower() == name for n in data["names"]):
            result["risk_score"] += data["risk"]
            result["findings"].append(f"{data['description']}: {name}")
            if data["mitre"] not in result["mitre"]:
                result["mitre"].append(data["mitre"])

    # Check suspicious command line patterns
    for pattern_data in SUSPICIOUS_CMDLINE_PATTERNS:
        if re.search(pattern_data["pattern"], cmdline, re.IGNORECASE):
            result["risk_score"] += pattern_data["risk"]
            result["findings"].append(pattern_data["desc"])
            if pattern_data["mitre"] not in result["mitre"]:
                result["mitre"].append(pattern_data["mitre"])

    # Check suspicious parent-child relationships
    for chain_name, chain_data in SUSPICIOUS_CHAINS.items():
        if any(p in parent_name for p in chain_data["parents"]) and \
           any(c == name for c in chain_data["children"]):
            result["risk_score"] += chain_data["risk"]
            result["findings"].append(chain_data["description"])
            if chain_data["mitre"] not in result["mitre"]:
                result["mitre"].append(chain_data["mitre"])

    # Check signature status
    if sig_status != "Valid":
        result["risk_score"] += 30
        result["findings"].append(f"Unsigned/Invalid signature: {sig_status}")

    # Check for unusual paths
    if exe_path:
        suspicious_paths = ["\\temp\\", "\\tmp\\", "\\users\\public\\", "\\programdata\\",
                           "\\appdata\\local\\temp\\", "\\downloads\\"]
        if any(sp in exe_path for sp in suspicious_paths):
            result["risk_score"] += 30
            result["findings"].append("Executing from suspicious location")
            result["mitre"].append("T1204")

    # Check for masquerading (system process in wrong location)
    system_procs = ["svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "wininit.exe"]
    if name in system_procs and "\\windows\\system32\\" not in exe_path:
        result["risk_score"] += 80
        result["findings"].append(f"Potential masquerading: {name} outside System32")
        result["mitre"].append("T1036.005")

    # Set indicator and level based on score
    if result["risk_score"] >= 70:
        result["indicator"] = "🔴"
        result["risk_level"] = "critical"
    elif result["risk_score"] >= 50:
        result["indicator"] = "🟠"
        result["risk_level"] = "high"
    elif result["risk_score"] >= 30:
        result["indicator"] = "🟡"
        result["risk_level"] = "medium"
    elif result["risk_score"] > 0:
        result["indicator"] = "🔵"
        result["risk_level"] = "low"

    return result


def analyze_process_stats(df: pd.DataFrame) -> dict:
    """Analyze overall process statistics."""
    stats = {
        "total": len(df),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "unsigned": 0,
        "unique_users": 0,
        "suspicious_chains": [],
        "lolbins_found": []
    }

    if df.empty:
        return stats

    # Count by risk level
    if 'Risk Level' in df.columns:
        stats["critical"] = len(df[df['Risk Level'] == 'critical'])
        stats["high"] = len(df[df['Risk Level'] == 'high'])
        stats["medium"] = len(df[df['Risk Level'] == 'medium'])

    # Count unsigned
    if 'SignatureStatus' in df.columns:
        stats["unsigned"] = len(df[df['SignatureStatus'] != 'Valid'])

    # Unique users
    if 'username' in df.columns:
        stats["unique_users"] = df['username'].dropna().nunique()

    # Find LOLBins
    if 'name' in df.columns:
        for name in df['name'].dropna():
            name_lower = str(name).lower()
            if name_lower in [n.lower() for n in SUSPICIOUS_PROCESSES.get("lolbins", {}).get("names", [])]:
                if name not in stats["lolbins_found"]:
                    stats["lolbins_found"].append(name)

    return stats


def build_process_tree(df_proc: pd.DataFrame) -> dict:
    """
    Build a process tree structure from process data.

    Returns:
        Dictionary mapping parent_pid to list of child processes
    """
    tree = {}
    for _, row in df_proc.iterrows():
        parent_pid = row.get('parent_pid', 0)
        if parent_pid not in tree:
            tree[parent_pid] = []
        tree[parent_pid].append(row.to_dict())
    return tree


def get_node_icon(proc: dict) -> str:
    """Get icon based on process risk level."""
    risk_level = proc.get('Risk Level', 'info')
    sig_status = proc.get('SignatureStatus', 'Unknown')

    if risk_level == 'critical':
        return "🔴"
    elif risk_level == 'high':
        return "🟠"
    elif risk_level == 'medium':
        return "🟡"
    elif sig_status != 'Valid':
        return "⚠️"
    else:
        return "✅"


def build_tree_html(proc: dict, tree: dict, level: int = 0, lines: list = None) -> list:
    """Build tree as list of HTML lines with enhanced styling.

    All dynamic content is HTML-escaped to prevent XSS attacks.
    """
    if lines is None:
        lines = []

    pid = proc.get('pid', 0)
    # Escape process name to prevent XSS
    name = escape_html(proc.get('name', 'Unknown'))
    icon = get_node_icon(proc)
    risk_score = proc.get('Risk Score', 0)
    has_children = pid in tree and len(tree[pid]) > 0
    child_count = len(tree.get(pid, []))

    # Colors and backgrounds based on risk
    if risk_score >= 70:
        color = "#ff4444"
        bg = "rgba(255,68,68,0.1)"
        border = "#ff4444"
    elif risk_score >= 50:
        color = "#ff8c00"
        bg = "rgba(255,140,0,0.08)"
        border = "#ff8c00"
    elif risk_score >= 30:
        color = "#ffd700"
        bg = "rgba(255,215,0,0.06)"
        border = "#ffd700"
    else:
        color = "#8892b0"
        bg = "transparent"
        border = "transparent"

    # Tree connectors with better styling
    indent_html = ""
    for i in range(level):
        indent_html += '<span style="color:#3d4555;margin-right:2px">│</span><span style="width:12px;display:inline-block"></span>'

    connector = '<span style="color:#3d4555">├── </span>' if level > 0 else ''

    # Child count badge
    child_badge = ""
    if has_children:
        child_badge = f'<span style="background:#1e3a5f;color:#64b5f6;padding:1px 6px;border-radius:10px;font-size:10px;margin-left:8px">{child_count}</span>'

    # Build the line with hover effect styling
    line_style = f"padding:4px 8px;margin:1px 0;border-radius:4px;border-left:3px solid {border};background:{bg}"

    # All dynamic values are escaped
    lines.append(
        f'<div style="{line_style}">'
        f'{indent_html}{connector}'
        f'<span style="font-size:15px;margin-right:6px">{icon}</span>'
        f'<span style="color:{color};font-weight:600">{name}</span>'
        f'<span style="color:#5a6377;margin-left:8px;font-size:11px">PID: {escape_html(str(pid))}</span>'
        f'{child_badge}'
        f'</div>'
    )

    # Add all children
    if has_children:
        children = tree[pid]
        children_sorted = sorted(children, key=lambda x: x.get('Risk Score', 0), reverse=True)
        for child in children_sorted:
            build_tree_html(child, tree, level + 1, lines)

    return lines


@st.cache_data
def prepare_process_data(_procs: list, folder_name: str):
    """
    Prepare and analyze process data with caching.
    The folder_name is used as a cache key.
    """
    if not _procs:
        return None, None

    df_proc = pd.DataFrame(_procs)

    # Prepare command line field
    if 'cmdline' in df_proc.columns:
        df_proc['cmdline'] = df_proc['cmdline'].apply(
            lambda x: " ".join(x) if isinstance(x, list) else (str(x) if x else "")
        )

    # Analyze each process
    analysis_results = []
    for _, row in df_proc.iterrows():
        analysis = analyze_process(row.to_dict())
        analysis_results.append({
            'Indicator': analysis['indicator'],
            'Risk Score': analysis['risk_score'],
            'Risk Level': analysis['risk_level'],
            'Findings': '; '.join(analysis['findings'][:3]) if analysis['findings'] else ''
        })

    analysis_df = pd.DataFrame(analysis_results)
    df_proc = pd.concat([analysis_df, df_proc], axis=1)
    df_proc_sorted = df_proc.sort_values(by='Risk Score', ascending=False)

    # Calculate stats
    stats = analyze_process_stats(df_proc)

    return df_proc_sorted, stats


def render(evidence_folder: str, risk_engine: RiskEngine):
    """
    Render the Process Intelligence tab.

    Args:
        evidence_folder: Path to the evidence folder
        risk_engine: RiskEngine instance for risk scoring
    """
    st.header("Process Intelligence")

    # Display MITRE techniques
    mitre_cols = st.columns(len(MITRE_TECHNIQUES))
    for i, (tech_id, tech_info) in enumerate(MITRE_TECHNIQUES.items()):
        with mitre_cols[i]:
            st.markdown(f"""
                <div style="background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
                            padding: 8px; border-radius: 8px; text-align: center;
                            border: 1px solid #e94560;">
                    <a href="{tech_info['url']}" target="_blank" style="text-decoration: none;">
                        <span style="color: #e94560; font-weight: bold; font-size: 11px;">{tech_id}</span><br>
                        <span style="color: #a0a0a0; font-size: 9px;">{tech_info['name'][:20]}</span>
                    </a>
                </div>
            """, unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    procs = load_json(evidence_folder, "processes.json")

    if not procs:
        st.info("No process data available.")
        return

    # Use cached analysis
    folder_name = os.path.basename(evidence_folder)
    df_proc_sorted, stats = prepare_process_data(procs, folder_name)

    if df_proc_sorted is None:
        st.info("No process data available.")
        return

    df_proc = df_proc_sorted.copy()

    # Add VirusTotal links (not cached as it's just URL generation)
    if 'sha256' in df_proc.columns:
        df_proc['VirusTotal'] = df_proc['sha256'].apply(create_virustotal_link)

    # Stats header
    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        st.metric("Total Processes", f"{stats['total']:,}")
    with col2:
        st.metric("Critical", stats['critical'],
                  delta="Investigate!" if stats['critical'] > 0 else None,
                  delta_color="inverse")
    with col3:
        st.metric("High Risk", stats['high'],
                  delta="Review" if stats['high'] > 0 else None,
                  delta_color="inverse")
    with col4:
        st.metric("Unsigned", stats['unsigned'],
                  delta="Check" if stats['unsigned'] > 5 else None,
                  delta_color="inverse" if stats['unsigned'] > 5 else "off")
    with col5:
        st.metric("Unique Users", stats['unique_users'])

    st.markdown("---")

    # Alert for critical findings
    if stats['critical'] > 0:
        st.error(f"🚨 Found {stats['critical']} CRITICAL and {stats['high']} high-risk processes requiring immediate investigation!")

    if stats['lolbins_found']:
        st.warning(f"⚠️ LOLBins detected: {', '.join(stats['lolbins_found'])}")

    # Create subtabs
    p_sub_tabs = st.tabs(["📊 Process Table", "🌳 Process Tree", "🔍 Deep Dive", "🎯 Suspicious Activity"])

    # Tab 1: Main Process Table
    with p_sub_tabs[0]:
        render_process_table(df_proc_sorted)

    # Tab 2: Process Tree
    with p_sub_tabs[1]:
        render_process_tree(df_proc, df_proc_sorted)

    # Tab 3: Deep Dive Analysis
    with p_sub_tabs[2]:
        render_deep_dive(df_proc, df_proc_sorted, evidence_folder)

    # Tab 4: Suspicious Activity
    with p_sub_tabs[3]:
        render_suspicious_activity(df_proc)


def render_process_table(df_proc_sorted: pd.DataFrame):
    """Render the main process table."""
    st.subheader("All Running Processes")

    # Filter Section
    col1, col2, col3 = st.columns([2, 1, 1])

    with col1:
        search = st.text_input("🔍 Search Name / Command", placeholder="Enter keywords...", key="proc_search")

    with col2:
        risk_filter = st.selectbox("Risk Level", ['All', 'Critical', 'High', 'Medium', 'Low'], key="proc_risk")

    with col3:
        sig_filter = st.selectbox("Signature", ['All', 'Valid', 'Invalid/Unsigned'], key="proc_sig")

    df_display = df_proc_sorted.copy()

    # Apply filters
    if search:
        mask = df_display.astype(str).apply(
            lambda x: x.str.contains(search, case=False, na=False)
        ).any(axis=1)
        df_display = df_display[mask]

    if risk_filter != 'All':
        df_display = df_display[df_display['Risk Level'] == risk_filter.lower()]

    if sig_filter == 'Valid':
        df_display = df_display[df_display['SignatureStatus'] == 'Valid']
    elif sig_filter == 'Invalid/Unsigned':
        df_display = df_display[df_display['SignatureStatus'] != 'Valid']

    # Critical processes cards - all dynamic content is HTML-escaped
    critical = df_display[df_display['Risk Level'].isin(['critical', 'high'])]
    if not critical.empty:
        with st.expander(f"🚨 High-Risk Processes ({len(critical)})", expanded=True):
            for idx, row in critical.head(5).iterrows():
                risk_color = "#ff4444" if row['Risk Level'] == 'critical' else "#ff8c00"
                # Escape all dynamic content to prevent XSS
                proc_name = escape_html(str(row.get('name', 'Unknown')))
                proc_pid = escape_html(str(row.get('pid', 0)))
                proc_score = escape_html(str(row.get('Risk Score', 0)))
                proc_findings = escape_html(str(row.get('Findings', 'No specific findings')))
                cmdline_raw = str(row.get('cmdline', ''))
                proc_cmdline = escape_html(cmdline_raw[:120] + ('...' if len(cmdline_raw) > 120 else ''))

                st.markdown(f"""
                    <div style="background: linear-gradient(135deg, #1a1a1a 0%, #2d2d2d 100%);
                                padding: 15px; border-radius: 8px; margin-bottom: 10px;
                                border-left: 4px solid {risk_color};">
                        <div style="display: flex; justify-content: space-between; align-items: center;">
                            <div>
                                <span style="font-size: 18px;">{row['Indicator']}</span>
                                <span style="color: {risk_color}; font-weight: bold; font-size: 16px; margin-left: 8px;">
                                    {proc_name}
                                </span>
                                <span style="color: #888; margin-left: 8px;">PID: {proc_pid}</span>
                            </div>
                            <span style="color: {risk_color}; font-weight: bold;">
                                Score: {proc_score}
                            </span>
                        </div>
                        <div style="color: #ff6b6b; font-size: 12px; margin-top: 8px;">
                            {proc_findings}
                        </div>
                        <div style="color: #888; font-size: 11px; margin-top: 5px; font-family: monospace;">
                            {proc_cmdline}
                        </div>
                    </div>
                """, unsafe_allow_html=True)

    # Display table
    column_order = [
        "Indicator", "Risk Score", "name", "pid", "parent_name", "parent_pid",
        "SignatureStatus", "Publisher", "username", "create_time",
        "exe", "cmdline", "Findings"
    ]

    existing_cols = [c for c in column_order if c in df_display.columns]
    vt_cols = ['VirusTotal'] if 'VirusTotal' in df_display.columns else []

    st.dataframe(
        sanitize_dataframe(df_display[existing_cols + vt_cols]),
        width="stretch",
        height=500,
        column_config={
            "Indicator": st.column_config.TextColumn("", width="small"),
            "Risk Score": st.column_config.NumberColumn("Risk", format="%d", width="small"),
            "parent_name": "Parent Name",
            "SignatureStatus": "Signature",
            "Publisher": "Signed By",
            "create_time": st.column_config.DatetimeColumn("Start Time", format="D/M/Y H:mm:ss"),
            "VirusTotal": st.column_config.LinkColumn("VT", display_text="Check"),
            "Findings": st.column_config.TextColumn("Findings", width="large")
        },
        hide_index=True
    )

    # Export
    st.markdown("---")
    col1, col2, col3 = st.columns(3)
    with col1:
        st.caption(f"Showing {len(df_display):,} processes")
    with col2:
        csv = df_display.to_csv(index=False)
        st.download_button("📥 Export Filtered", csv, "processes_filtered.csv", "text/csv")
    with col3:
        if not critical.empty:
            crit_csv = critical.to_csv(index=False)
            st.download_button("🚨 Export High-Risk", crit_csv, "high_risk_processes.csv", "text/csv")


def render_process_tree(df_proc: pd.DataFrame, df_proc_sorted: pd.DataFrame):
    """Render the process tree view."""
    st.subheader("Process Tree View")

    # Legend with styled badges
    st.markdown('''
        <div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:15px">
            <span style="background:rgba(255,68,68,0.15);color:#ff4444;padding:4px 12px;border-radius:20px;font-size:12px;border:1px solid #ff4444">🔴 Critical</span>
            <span style="background:rgba(255,140,0,0.15);color:#ff8c00;padding:4px 12px;border-radius:20px;font-size:12px;border:1px solid #ff8c00">🟠 High</span>
            <span style="background:rgba(255,215,0,0.15);color:#ffd700;padding:4px 12px;border-radius:20px;font-size:12px;border:1px solid #ffd700">🟡 Medium</span>
            <span style="background:rgba(255,152,0,0.15);color:#ff9800;padding:4px 12px;border-radius:20px;font-size:12px;border:1px solid #ff9800">⚠️ Unsigned</span>
            <span style="background:rgba(0,204,102,0.15);color:#00cc66;padding:4px 12px;border-radius:20px;font-size:12px;border:1px solid #00cc66">✅ Clean</span>
        </div>
    ''', unsafe_allow_html=True)

    # Build process tree
    tree = build_process_tree(df_proc)

    # Filter options
    col1, col2 = st.columns(2)
    with col1:
        root_options = ["All root processes"] + [f"{r['name']} (PID: {r['pid']})" for _, r in df_proc.head(50).iterrows()]
        root_filter = st.selectbox("Start from:", root_options, index=0, key="tree_root_filter")
    with col2:
        show_only_risky = st.checkbox("Risky branches only", value=False, key="tree_risky_only")

    # Find root processes
    all_pids = set(df_proc['pid'].tolist())

    if root_filter == "All root processes":
        root_procs = df_proc[~df_proc['parent_pid'].isin(all_pids)].to_dict('records')
    else:
        selected_pid = int(root_filter.split("PID: ")[1].rstrip(")"))
        root_procs = df_proc[df_proc['pid'] == selected_pid].to_dict('records')

    # Check if branch has risk
    def branch_has_risk(pid, checked=None):
        if checked is None:
            checked = set()
        if pid in checked:
            return False
        checked.add(pid)
        proc_row = df_proc[df_proc['pid'] == pid]
        if not proc_row.empty:
            if proc_row.iloc[0].get('Risk Score', 0) > 0:
                return True
        if pid in tree:
            for child in tree[pid]:
                if branch_has_risk(child['pid'], checked):
                    return True
        return False

    # Filter and sort roots
    if show_only_risky:
        root_procs = [r for r in root_procs if branch_has_risk(r['pid'])]

    if not root_procs:
        st.success("No suspicious process branches found." if show_only_risky else "No processes to display.")
        return

    root_procs_sorted = sorted(root_procs, key=lambda x: x.get('Risk Score', 0), reverse=True)

    # Build and render tree as single HTML block
    all_lines = []
    for root_proc in root_procs_sorted:
        build_tree_html(root_proc, tree, 0, all_lines)
        all_lines.append('<div style="height:8px"></div>')  # Spacing between trees

    tree_html = "".join(all_lines)
    st.markdown(
        f'''<div style="
            font-family: 'Cascadia Code', 'Fira Code', Consolas, monospace;
            font-size: 13px;
            padding: 20px;
            background: linear-gradient(135deg, #0d1117 0%, #161b22 100%);
            border-radius: 12px;
            border: 1px solid #30363d;
            max-height: 600px;
            overflow: auto;
            box-shadow: 0 4px 20px rgba(0,0,0,0.3);
        ">{tree_html}</div>''',
        unsafe_allow_html=True
    )

    # Stats bar
    total_procs = sum(len(tree.get(r['pid'], [])) + 1 for r in root_procs_sorted)
    st.markdown(
        f'<div style="display:flex;gap:20px;margin-top:10px;color:#8b949e;font-size:12px">'
        f'<span>📊 {len(root_procs_sorted)} root processes</span>'
        f'<span>🌳 {total_procs} total in tree</span>'
        f'</div>',
        unsafe_allow_html=True
    )


def render_deep_dive(df_proc: pd.DataFrame, df_proc_sorted: pd.DataFrame, evidence_folder: str):
    """Render the deep dive analysis tab."""
    st.subheader("Detailed Process Investigation")

    # Load network data for correlation
    net_data = load_json(evidence_folder, "network_connections.json")
    df_net_all = pd.DataFrame(net_data) if net_data else pd.DataFrame()

    if df_proc.empty:
        st.info("No process data available.")
        return

    # Create process selection options
    proc_options = df_proc_sorted.apply(
        lambda x: f"{x['Indicator']} {x['name']} | PID: {x['pid']} | Risk: {x['Risk Score']}",
        axis=1
    ).tolist()

    # Session state for investigation
    if 'investigated_pid' not in st.session_state:
        st.session_state.investigated_pid = df_proc_sorted.iloc[0]['pid']

    # Find current index
    try:
        current_idx = next(
            i for i, opt in enumerate(proc_options)
            if f"PID: {st.session_state.investigated_pid}" in opt
        )
    except StopIteration:
        current_idx = 0

    # Process selection
    selected_option = st.selectbox(
        "Select Process to Investigate:",
        proc_options,
        index=current_idx
    )

    selected_pid = int(selected_option.split("| PID: ")[1].split(" |")[0])
    st.session_state.investigated_pid = selected_pid

    # Get process details
    details = df_proc[df_proc['pid'] == st.session_state.investigated_pid].iloc[0]

    current_pid = details['pid']
    st.divider()

    # Process header - all dynamic content is HTML-escaped
    risk_score = details['Risk Score']
    risk_color = "#ff4444" if risk_score >= 70 else "#ff8c00" if risk_score >= 50 else "#ffcc00" if risk_score >= 30 else "#00cc66"

    # Escape dynamic content
    detail_name = escape_html(str(details['name']))
    detail_pid = escape_html(str(current_pid))
    detail_score = escape_html(str(risk_score))
    detail_findings = escape_html(str(details.get('Findings', 'No specific findings')))

    st.markdown(f"""
        <div style="background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
                    padding: 20px; border-radius: 10px; margin-bottom: 20px;
                    border: 1px solid {risk_color};">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <span style="font-size: 24px;">{details['Indicator']}</span>
                    <span style="color: #fff; font-size: 24px; font-weight: bold; margin-left: 10px;">
                        {detail_name}
                    </span>
                    <span style="color: #888; margin-left: 10px;">PID: {detail_pid}</span>
                </div>
                <div style="text-align: right;">
                    <span style="color: {risk_color}; font-size: 28px; font-weight: bold;">
                        {detail_score}
                    </span>
                    <br>
                    <span style="color: #888; font-size: 12px;">Risk Score</span>
                </div>
            </div>
            <div style="color: #ff6b6b; margin-top: 10px;">
                {detail_findings}
            </div>
        </div>
    """, unsafe_allow_html=True)

    # Process details columns
    c1, c2 = st.columns(2)

    with c1:
        st.markdown("### Identification")
        st.markdown(f"**User:** `{details.get('username', 'Unknown')}`")

        # Parent process with navigation button
        p_name, p_pid = details.get('parent_name', 'Unknown'), details.get('parent_pid', 0)
        col_p1, col_p2 = st.columns([3, 1])
        with col_p1:
            st.markdown(f"**Parent:** `{p_name}` (PID: {p_pid})")
        with col_p2:
            if p_pid != 0 and p_pid in df_proc['pid'].values:
                if st.button("Investigate Parent"):
                    st.session_state.investigated_pid = p_pid
                    st.rerun()

        st.markdown("**Executable Path:**")
        st.code(details.get('exe', 'Unknown'), language="text")

        st.markdown("**SHA256 Hash:**")
        if details.get('sha256'):
            st.code(details['sha256'], language="text")

    with c2:
        st.markdown("### Security Status")
        sig_status = details.get('SignatureStatus', 'Unknown')
        sig_color = "#00cc66" if sig_status == "Valid" else "#ff4444"
        st.markdown(f"**Signature:** <span style='color:{sig_color}; font-weight: bold;'>{sig_status}</span>",
                    unsafe_allow_html=True)
        st.markdown(f"**Publisher:** `{details.get('Publisher', 'Unknown')}`")
        st.markdown(f"**Start Time:** `{details.get('create_time', 'Unknown')}`")

        if details.get('VirusTotal'):
            st.link_button("🔗 Check on VirusTotal", details['VirusTotal'])

        # VirusTotal API enrichment
        if details.get('sha256'):
            if st.button("🔬 Deep Scan with VT API", key="vt_deep_scan"):
                try:
                    from core.threat_intel_api import ThreatIntelEnricher
                    import json

                    config_path = os.path.join(os.path.dirname(__file__), '..', 'config', 'api_keys.json')
                    api_keys = {}
                    if os.path.exists(config_path):
                        with open(config_path) as f:
                            api_keys = json.load(f)

                    enricher = ThreatIntelEnricher(vt_api_key=api_keys.get('virustotal_api_key', ''))

                    if enricher.vt.is_configured():
                        with st.spinner("Querying VirusTotal..."):
                            result = enricher.enrich_hash(details['sha256'])

                        if result:
                            det_color = "#28a745" if not result.detected else "#ff6b6b"
                            st.markdown(f'''<div style="background:#1e1e2e;border-radius:8px;padding:15px;margin-top:10px;">
<div style="display:flex;justify-content:space-between;align-items:center;">
<div style="font-weight:bold;color:white;">VirusTotal Result</div>
<div style="background:{det_color};color:white;padding:3px 12px;border-radius:15px;font-size:0.85rem;">{result.detection_ratio}</div>
</div>
{"<div style='color:#ff6b6b;margin-top:10px;font-size:0.85rem;'>Detected as: " + ", ".join(result.malware_names[:3]) + "</div>" if result.malware_names else ""}
</div>''', unsafe_allow_html=True)
                        else:
                            st.info("File not found in VirusTotal database")
                    else:
                        st.warning("VirusTotal API key not configured. Add to `config/api_keys.json`")
                except Exception as e:
                    st.error(f"Error: {str(e)}")

    st.divider()

    # Child processes
    st.markdown("### Child Processes")
    children = df_proc[df_proc['parent_pid'] == current_pid]
    if not children.empty:
        st.info(f"This process has {len(children)} child process(es)")
        for idx, child in children.iterrows():
            col1, col2 = st.columns([4, 1])
            with col1:
                child_risk = child.get('Risk Score', 0)
                st.markdown(f"{child.get('Indicator', '✅')} **{child['name']}** (PID: {child['pid']}) - Risk: {child_risk}")
            with col2:
                if st.button(f"Investigate", key=f"inv_child_{child['pid']}"):
                    st.session_state.investigated_pid = child['pid']
                    st.rerun()
    else:
        st.caption("No child processes.")

    st.divider()

    # Network Activity
    st.markdown("### Network Activity")
    if not df_net_all.empty and 'pid' in df_net_all.columns:
        proc_net = df_net_all[df_net_all['pid'] == current_pid]
        if not proc_net.empty:
            st.warning(f"Found {len(proc_net)} active network connections!")
            display_cols = ['laddr', 'raddr', 'status']
            display_cols = [c for c in display_cols if c in proc_net.columns]
            st.dataframe(
                sanitize_dataframe(proc_net[display_cols]),
                width="stretch",
                hide_index=True
            )
        else:
            st.success("No active network connections found.")
    else:
        st.info("No network data available.")

    st.divider()

    # Command Line
    st.markdown("### Full Command Line")
    st.code(details.get('cmdline', 'No command line available'), language="powershell")

    # Loaded Modules
    if 'loaded_modules' in details and details['loaded_modules']:
        modules = details['loaded_modules']
        if isinstance(modules, str):
            try:
                import ast
                modules = ast.literal_eval(modules)
            except (ValueError, SyntaxError):
                modules = []

        if modules:
            with st.expander(f"📚 Loaded Modules / DLLs ({len(modules)})"):
                st.dataframe(
                    pd.DataFrame(modules, columns=["Module Path"]),
                    width="stretch"
                )

    # Process Behavior - Related Files and Registry
    st.divider()
    st.markdown("### 📁 Related Files & Artifacts")

    # Load related evidence data
    files_data = load_json(evidence_folder, "recent_files.json") or []
    shimcache_data = load_json(evidence_folder, "shimcache.json") or []
    startup_data = load_json(evidence_folder, "startup_files.json") or []

    exe_path = str(details.get('exe', '')).lower()
    proc_name = str(details.get('name', '')).lower()
    user = str(details.get('username', '')).lower()

    # Extract process directory
    proc_dir = ""
    if exe_path:
        proc_dir = exe_path.rsplit('\\', 1)[0] if '\\' in exe_path else exe_path.rsplit('/', 1)[0]

    # Find related files (same directory or user profile)
    related_files = []
    if files_data and proc_dir:
        for f in files_data:
            fpath = str(f.get('path', '')).lower()
            fname = str(f.get('filename', '')).lower()
            # Check if file is in same directory or created by same user
            if proc_dir in fpath or proc_name.replace('.exe', '') in fname:
                related_files.append({
                    "File": f.get('filename', ''),
                    "Path": f.get('path', '')[:80],
                    "Created": f.get('created', ''),
                    "Modified": f.get('modified', ''),
                    "Size": f.get('size_mb', '')
                })

    # Find shimcache entries for this process
    shimcache_entries = []
    if shimcache_data:
        for entry in shimcache_data:
            epath = str(entry.get('path', '')).lower()
            if proc_name in epath or (exe_path and exe_path in epath):
                shimcache_entries.append({
                    "Path": entry.get('path', ''),
                    "Last Modified": entry.get('last_modified', ''),
                    "Execution Flag": entry.get('exec_flag', 'Unknown')
                })

    # Find startup entries related to this process
    startup_entries = []
    if startup_data:
        for entry in startup_data:
            epath = str(entry.get('Path', entry.get('path', ''))).lower()
            ename = str(entry.get('Filename', entry.get('filename', ''))).lower()
            if proc_name in epath or proc_name in ename or proc_name.replace('.exe', '') in ename:
                startup_entries.append({
                    "Name": entry.get('Filename', entry.get('filename', '')),
                    "Path": entry.get('Path', entry.get('path', '')),
                    "Type": "Startup Folder"
                })

    # Display behavior info
    behavior_cols = st.columns(3)

    with behavior_cols[0]:
        st.markdown(f"**📄 Related Files:** `{len(related_files)}`")
    with behavior_cols[1]:
        st.markdown(f"**📜 Shimcache Entries:** `{len(shimcache_entries)}`")
    with behavior_cols[2]:
        st.markdown(f"**🚀 Startup Entries:** `{len(startup_entries)}`")

    # Show related files
    if related_files:
        with st.expander(f"📄 Related Files ({len(related_files)})", expanded=False):
            st.dataframe(
                pd.DataFrame(related_files[:20]),
                width="stretch",
                hide_index=True
            )
    else:
        st.caption("No related files found in recent file activity.")

    # Show shimcache entries
    if shimcache_entries:
        with st.expander(f"📜 Shimcache History ({len(shimcache_entries)})", expanded=False):
            st.info("Shimcache shows historical execution evidence for this process.")
            st.dataframe(
                pd.DataFrame(shimcache_entries[:10]),
                width="stretch",
                hide_index=True
            )

    # Show startup persistence
    if startup_entries:
        with st.expander(f"🚀 Startup/Persistence ({len(startup_entries)})", expanded=True):
            st.warning("This process has entries in startup/persistence locations!")
            st.dataframe(
                pd.DataFrame(startup_entries),
                width="stretch",
                hide_index=True
            )


def render_suspicious_activity(df_proc: pd.DataFrame):
    """Render the suspicious activity tab."""
    st.subheader("Suspicious Process Activity")

    # Suspicious chains detection
    st.markdown("### 🔗 Suspicious Process Chains")

    suspicious_chains = []

    for _, proc in df_proc.iterrows():
        parent_name = str(proc.get('parent_name', '')).lower()
        proc_name = str(proc.get('name', '')).lower()

        for chain_name, chain_data in SUSPICIOUS_CHAINS.items():
            if any(p in parent_name for p in chain_data["parents"]) and \
               any(c == proc_name for c in chain_data["children"]):
                suspicious_chains.append({
                    "Type": chain_data["description"],
                    "MITRE": chain_data["mitre"],
                    "Parent": proc.get('parent_name'),
                    "Parent PID": proc.get('parent_pid'),
                    "Child": proc.get('name'),
                    "Child PID": proc.get('pid'),
                    "Risk": chain_data["risk"],
                    "Command": str(proc.get('cmdline', ''))[:100]
                })

    if suspicious_chains:
        st.error(f"Found {len(suspicious_chains)} suspicious process chain(s)!")

        with st.expander(f"⚠️ SUSPICIOUS PROCESS CHAINS ({len(suspicious_chains)})", expanded=False):
            for chain in suspicious_chains:
                # Escape all dynamic content to prevent XSS
                chain_type = escape_html(str(chain['Type']))
                chain_mitre = escape_html(str(chain['MITRE']))
                chain_parent = escape_html(str(chain['Parent']))
                chain_parent_pid = escape_html(str(chain['Parent PID']))
                chain_child = escape_html(str(chain['Child']))
                chain_child_pid = escape_html(str(chain['Child PID']))
                chain_command = escape_html(str(chain['Command']))

                st.markdown(f"""
                    <div style="background: linear-gradient(135deg, #2d1f1f 0%, #3d2a2a 100%);
                                padding: 15px; border-radius: 8px; margin-bottom: 10px;
                                border-left: 4px solid #ff4444;">
                        <div style="display: flex; justify-content: space-between;">
                            <span style="color: #ff6b6b; font-weight: bold;">{chain_type}</span>
                            <span style="color: #e94560; font-size: 12px;">{chain_mitre}</span>
                        </div>
                        <div style="margin-top: 10px;">
                            <span style="color: #888;">Parent:</span>
                            <span style="color: #fff;">{chain_parent}</span>
                            <span style="color: #666;">(PID: {chain_parent_pid})</span>
                            <span style="color: #888;"> → </span>
                            <span style="color: #ff6b6b; font-weight: bold;">{chain_child}</span>
                            <span style="color: #666;">(PID: {chain_child_pid})</span>
                        </div>
                        <div style="color: #666; font-size: 11px; margin-top: 8px; font-family: monospace;">
                            {chain_command}
                        </div>
                    </div>
                """, unsafe_allow_html=True)
    else:
        st.success("No suspicious process chains detected.")

    st.markdown("---")

    # LOLBins analysis
    st.markdown("### 🔧 Living-off-the-Land Binaries (LOLBins)")

    lolbins_found = []
    for _, proc in df_proc.iterrows():
        name = str(proc.get('name', '')).lower()
        if name in [n.lower() for n in SUSPICIOUS_PROCESSES.get("lolbins", {}).get("names", [])]:
            lolbins_found.append({
                "Name": proc.get('name'),
                "PID": proc.get('pid'),
                "User": proc.get('username'),
                "Command": str(proc.get('cmdline', ''))[:150],
                "Parent": proc.get('parent_name')
            })

    if lolbins_found:
        st.warning(f"Found {len(lolbins_found)} LOLBin(s) running!")
        st.dataframe(pd.DataFrame(lolbins_found), width="stretch", hide_index=True)
    else:
        st.success("No LOLBins detected.")

    st.markdown("---")

    # Unsigned processes
    st.markdown("### ⚠️ Unsigned/Invalid Signature Processes")

    unsigned = df_proc[df_proc['SignatureStatus'] != 'Valid']
    if not unsigned.empty:
        st.warning(f"Found {len(unsigned)} unsigned or invalid signature process(es)")

        display_cols = ['Indicator', 'name', 'pid', 'SignatureStatus', 'exe', 'username']
        existing = [c for c in display_cols if c in unsigned.columns]

        st.dataframe(
            unsigned[existing].head(20),
            width="stretch",
            hide_index=True
        )
    else:
        st.success("All processes have valid signatures.")

    # Export suspicious findings
    st.markdown("---")
    if suspicious_chains or lolbins_found or not unsigned.empty:
        findings = {
            "suspicious_chains": suspicious_chains,
            "lolbins": lolbins_found,
            "unsigned_count": len(unsigned)
        }
        import json
        st.download_button(
            "📥 Export Suspicious Findings",
            json.dumps(findings, indent=2, default=str),
            "suspicious_processes.json",
            "application/json"
        )
