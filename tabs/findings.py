"""
Security Findings Tab - Professional Forensic Investigation View.
Displays all detected security findings with detailed evidence and MITRE ATT&CK mapping.
"""
import json
import streamlit as st
import pandas as pd
from collections import defaultdict

from core.risk_engine import RiskEngine
from core.security import escape_html, mask_credentials, safe_html_value
from config.theme import THEME


# Severity configuration
SEVERITY_CONFIG = {
    "critical": {"color": "#ff4444", "bg": "rgba(255,68,68,0.15)", "icon": "🔴", "weight": 4},
    "high": {"color": "#ff8c00", "bg": "rgba(255,140,0,0.15)", "icon": "🟠", "weight": 3},
    "medium": {"color": "#ffcc00", "bg": "rgba(255,204,0,0.15)", "icon": "🟡", "weight": 2},
    "low": {"color": "#00cc66", "bg": "rgba(0,204,102,0.15)", "icon": "🟢", "weight": 1},
    "info": {"color": "#4da6ff", "bg": "rgba(77,166,255,0.15)", "icon": "🔵", "weight": 0},
}


def get_technique_url(technique_id: str) -> str:
    """Generate MITRE ATT&CK URL for a technique."""
    base_id = technique_id.split('.')[0]
    if '.' in technique_id:
        return f"https://attack.mitre.org/techniques/{base_id}/{technique_id.split('.')[1]}/"
    return f"https://attack.mitre.org/techniques/{technique_id}/"


def render(evidence_folder: str, risk_engine: RiskEngine):
    """Render the Security Findings tab."""
    findings = risk_engine.all_findings

    if not findings:
        st.markdown('''<div style="background:linear-gradient(135deg,#28a745 0%,#20c997 100%);border-radius:10px;padding:40px;text-align:center;color:white;">
<div style="font-size:3rem;margin-bottom:10px;">✅</div>
<div style="font-size:1.3rem;font-weight:bold;">No Security Findings Detected</div>
<div style="font-size:0.9rem;opacity:0.9;margin-top:5px;">The analysis did not identify any indicators of compromise in the current evidence.</div>
</div>''', unsafe_allow_html=True)
        return

    # Categorize findings
    critical = [f for f in findings if f.severity == 'critical']
    high = [f for f in findings if f.severity == 'high']
    medium = [f for f in findings if f.severity == 'medium']
    low = [f for f in findings if f.severity in ('low', 'info')]

    # Header with severity breakdown
    st.markdown(f'''<div style="background:#1e1e2e;border-radius:10px;padding:20px;margin-bottom:20px;">
<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:15px;">
<div>
<div style="font-size:1.3rem;font-weight:bold;color:white;">🔍 Security Findings</div>
<div style="color:#888;font-size:0.85rem;margin-top:5px;">{len(findings)} findings detected across {len(set(f.source for f in findings))} sources</div>
</div>
<div style="display:flex;gap:15px;">
<div style="text-align:center;padding:10px 20px;background:rgba(255,68,68,0.15);border-radius:8px;border-left:4px solid #ff4444;">
<div style="font-size:1.5rem;font-weight:bold;color:#ff4444;">{len(critical)}</div>
<div style="color:#888;font-size:0.7rem;">CRITICAL</div>
</div>
<div style="text-align:center;padding:10px 20px;background:rgba(255,140,0,0.15);border-radius:8px;border-left:4px solid #ff8c00;">
<div style="font-size:1.5rem;font-weight:bold;color:#ff8c00;">{len(high)}</div>
<div style="color:#888;font-size:0.7rem;">HIGH</div>
</div>
<div style="text-align:center;padding:10px 20px;background:rgba(255,204,0,0.15);border-radius:8px;border-left:4px solid #ffcc00;">
<div style="font-size:1.5rem;font-weight:bold;color:#ffcc00;">{len(medium)}</div>
<div style="color:#888;font-size:0.7rem;">MEDIUM</div>
</div>
<div style="text-align:center;padding:10px 20px;background:rgba(0,204,102,0.15);border-radius:8px;border-left:4px solid #00cc66;">
<div style="font-size:1.5rem;font-weight:bold;color:#00cc66;">{len(low)}</div>
<div style="color:#888;font-size:0.7rem;">LOW</div>
</div>
</div>
</div>
</div>''', unsafe_allow_html=True)

    # Filters Section
    st.markdown("#### Filters")

    # Severity filter with visual toggles
    st.markdown('<p style="color:#888;font-size:0.85rem;margin-bottom:8px;">Severity Level</p>', unsafe_allow_html=True)
    sev_cols = st.columns(5)

    # Initialize session state for severity filters
    if 'sev_critical' not in st.session_state:
        st.session_state.sev_critical = True
    if 'sev_high' not in st.session_state:
        st.session_state.sev_high = True
    if 'sev_medium' not in st.session_state:
        st.session_state.sev_medium = True
    if 'sev_low' not in st.session_state:
        st.session_state.sev_low = False
    if 'sev_info' not in st.session_state:
        st.session_state.sev_info = False

    with sev_cols[0]:
        sev_critical = st.checkbox("🔴 Critical", value=st.session_state.sev_critical, key="sev_crit_cb")
    with sev_cols[1]:
        sev_high = st.checkbox("🟠 High", value=st.session_state.sev_high, key="sev_high_cb")
    with sev_cols[2]:
        sev_medium = st.checkbox("🟡 Medium", value=st.session_state.sev_medium, key="sev_med_cb")
    with sev_cols[3]:
        sev_low = st.checkbox("🟢 Low", value=st.session_state.sev_low, key="sev_low_cb")
    with sev_cols[4]:
        sev_info = st.checkbox("🔵 Info", value=st.session_state.sev_info, key="sev_info_cb")

    # Build severity filter list
    severity_filter = []
    if sev_critical:
        severity_filter.append("critical")
    if sev_high:
        severity_filter.append("high")
    if sev_medium:
        severity_filter.append("medium")
    if sev_low:
        severity_filter.append("low")
    if sev_info:
        severity_filter.append("info")

    # Data source and search in a row
    col1, col2 = st.columns([1, 2])

    with col1:
        sources = sorted(list(set(f.source for f in findings)))
        source_filter = st.selectbox(
            "Data Source",
            ["All Sources"] + sources,
            key="find_src"
        )
        if source_filter == "All Sources":
            source_filter = sources
        else:
            source_filter = [source_filter]

    with col2:
        search_term = st.text_input(
            "🔍 Search",
            placeholder="Search category, description, artifact...",
            key="find_search"
        )

    st.markdown("---")

    # Apply filters
    filtered = [
        f for f in findings
        if f.severity in severity_filter and f.source in source_filter
    ]

    if search_term:
        search_lower = search_term.lower()
        filtered = [
            f for f in filtered
            if search_lower in f.category.lower()
            or search_lower in f.description.lower()
            or search_lower in str(f.evidence).lower()
            or any(search_lower in t.lower() for t in (f.mitre_techniques or []))
        ]

    st.caption(f"Showing {len(filtered)} of {len(findings)} findings")

    # View tabs - Table and Detailed only
    view_tabs = st.tabs(["📋 Table View", "🔎 Detailed View"])

    # Tab 1: Table View
    with view_tabs[0]:
        if filtered:
            data = []
            for f in filtered:
                ev = f.evidence or {}
                artifact = ev.get('name') or ev.get('filename') or ev.get('domain') or ev.get('event_id', '')
                if isinstance(artifact, int):
                    artifact = f"Event {artifact}"
                location = ev.get('path') or ev.get('exe') or ev.get('remote_addr') or ev.get('log_name', '')
                if not location and 'cmdline' in ev:
                    cmd = str(ev['cmdline'])
                    location = cmd[:60] + "..." if len(cmd) > 60 else cmd

                config = SEVERITY_CONFIG.get(f.severity, SEVERITY_CONFIG["info"])

                data.append({
                    "Indicator": config['icon'],
                    "Score": f.score,
                    "Severity": f.severity.upper(),
                    "Category": f.category,
                    "Artifact": str(artifact)[:50],
                    "Location": str(location)[:60],
                    "MITRE": ", ".join(f.mitre_techniques[:2]) if f.mitre_techniques else "-",
                    "Source": f.source,
                })

            df = pd.DataFrame(data)
            df = df.sort_values(by="Score", ascending=False)

            st.dataframe(
                df,
                width="stretch",
                height=500,
                column_config={
                    "Indicator": st.column_config.TextColumn("", width="small"),
                    "Score": st.column_config.NumberColumn("Score", width="small"),
                    "Severity": st.column_config.TextColumn("Sev", width="small"),
                    "Category": st.column_config.TextColumn("Category", width="medium"),
                    "Artifact": st.column_config.TextColumn("Artifact", width="medium"),
                    "Location": st.column_config.TextColumn("Location", width="large"),
                    "MITRE": st.column_config.TextColumn("MITRE", width="small"),
                    "Source": st.column_config.TextColumn("Source", width="small"),
                },
                hide_index=True
            )

            # Export
            st.markdown("---")
            col1, col2 = st.columns(2)
            with col1:
                csv = df.to_csv(index=False)
                st.download_button("📥 Export CSV", csv, "findings.csv", "text/csv")
            with col2:
                export_data = [
                    {
                        "score": f.score,
                        "severity": f.severity,
                        "category": f.category,
                        "description": f.description,
                        "source": f.source,
                        "mitre": f.mitre_techniques,
                        "evidence": f.evidence
                    }
                    for f in filtered
                ]
                st.download_button(
                    "📥 Export JSON",
                    json.dumps(export_data, indent=2, default=str),
                    "findings.json",
                    "application/json"
                )
        else:
            st.info("No findings match the selected filters.")

    # Tab 2: Detailed View
    with view_tabs[1]:
        if filtered:
            sorted_findings = sorted(filtered, key=lambda x: x.score, reverse=True)

            for i, finding in enumerate(sorted_findings[:50]):
                config = SEVERITY_CONFIG.get(finding.severity, SEVERITY_CONFIG["info"])

                with st.expander(
                    f"{config['icon']} [{finding.score}] {finding.category} - {finding.severity.upper()}",
                    expanded=(i < 3)
                ):
                    # Finding header - escape dynamic content
                    desc_safe = escape_html(mask_credentials(finding.description))
                    source_safe = escape_html(finding.source)
                    score_safe = escape_html(str(finding.score))

                    st.markdown(f"""
                        <div style="background: {config['bg']}; border-left: 4px solid {config['color']};
                                    padding: 15px; border-radius: 0 8px 8px 0; margin-bottom: 15px;">
                            <div style="color: #ccc; font-size: 14px;">{desc_safe}</div>
                            <div style="display: flex; justify-content: space-between; margin-top: 10px;">
                                <span style="color: #888; font-size: 12px;">Source: {source_safe}</span>
                                <span style="background: {config['color']}; color: white; padding: 3px 10px;
                                            border-radius: 4px; font-weight: bold;">{score_safe}</span>
                            </div>
                        </div>
                    """, unsafe_allow_html=True)

                    # MITRE Techniques
                    if finding.mitre_techniques:
                        st.markdown("**MITRE ATT&CK Techniques:**")
                        tech_cols = st.columns(min(len(finding.mitre_techniques), 4))
                        for j, tech in enumerate(finding.mitre_techniques[:4]):
                            with tech_cols[j]:
                                url = get_technique_url(tech)
                                tech_safe = escape_html(tech)
                                st.markdown(f"""
                                    <a href="{url}" target="_blank" style="text-decoration: none;">
                                        <div style="background: #1a1a2e; padding: 10px; border-radius: 8px;
                                                    border: 1px solid #e94560; text-align: center;">
                                            <div style="color: #e94560; font-weight: bold;">{tech_safe}</div>
                                        </div>
                                    </a>
                                """, unsafe_allow_html=True)

                    # Evidence details
                    if finding.evidence:
                        st.markdown("**Evidence:**")
                        ev = finding.evidence

                        evidence_fields = [
                            ('name', 'Process/File'), ('pid', 'PID'), ('path', 'Path'),
                            ('exe', 'Executable'), ('username', 'User'), ('domain', 'Domain'),
                            ('remote_addr', 'Remote Address'), ('remote_ip', 'Remote IP'),
                            ('event_id', 'Event ID'), ('log_name', 'Log'), ('sha256', 'SHA256'),
                        ]

                        ev_data = {}
                        for field, label in evidence_fields:
                            if field in ev and ev[field]:
                                ev_data[label] = str(ev[field])[:100]

                        if ev_data:
                            ev_df = pd.DataFrame([ev_data])
                            st.dataframe(ev_df, width="stretch", hide_index=True)

                        if 'cmdline' in ev and ev['cmdline']:
                            st.markdown("**Command Line:**")
                            st.code(str(ev['cmdline']), language="powershell")

            if len(sorted_findings) > 50:
                st.caption(f"Showing 50 of {len(sorted_findings)} findings.")
        else:
            st.info("No findings match the selected filters.")
