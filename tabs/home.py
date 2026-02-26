"""
Executive Dashboard / Home Tab.
Clean, professional interface for forensic investigators.
"""
import streamlit as st

from core.data_loader import load_json
from core.risk_engine import RiskEngine
from components.executive_summary import ExecutiveSummary
from components.export import ForensicExporter, render_ioc_extraction


def render(evidence_folder: str, risk_engine: RiskEngine):
    """Render the Home/Executive Dashboard tab."""
    # Load data for IOC extraction
    processes = load_json(evidence_folder, "processes.json") or []
    network = load_json(evidence_folder, "network_connections.json") or []
    files = load_json(evidence_folder, "recent_files.json") or []
    dns = load_json(evidence_folder, "dns_cache.json") or []
    browser = load_json(evidence_folder, "browser_history.json") or []
    audit_log = load_json(evidence_folder, "audit_log.json")

    # Initialize exporter and extract IOCs
    case_name = evidence_folder.split("\\")[-1] if "\\" in evidence_folder else evidence_folder.split("/")[-1]
    exporter = ForensicExporter(case_name, risk_engine)
    exporter.extract_iocs_from_data(
        processes=processes,
        network=network,
        dns=dns,
        browser=browser,
        files=files
    )
    iocs = exporter.get_iocs()

    # Render hero section (risk score)
    summary = ExecutiveSummary(risk_engine)
    summary.render_hero_section()

    st.markdown("<div style='height:20px;'></div>", unsafe_allow_html=True)

    # Detection Engines
    sigma_stats = st.session_state.get('sigma_stats', {})
    yara_stats = st.session_state.get('yara_stats', {})
    ti_stats = st.session_state.get('threat_intel_stats', {})

    sigma_rules = sigma_stats.get('rules_loaded', 0) or st.session_state.get('sigma_rules_count', 0)
    sigma_matches = sigma_stats.get('total_matches', 0)
    sigma_critical = sigma_stats.get('critical_matches', 0)
    sigma_high = sigma_stats.get('high_matches', 0)

    yara_rules = yara_stats.get('rules_loaded', 0) or st.session_state.get('yara_rules_count', 0)
    yara_matches = yara_stats.get('total_matches', 0)
    yara_files = yara_stats.get('files_matched', 0)
    yara_critical = yara_stats.get('critical_matches', 0)

    ti_total = ti_stats.get('total_matches', 0)
    ti_ips = ti_stats.get('ip_matches', 0)
    ti_domains = ti_stats.get('domain_matches', 0)

    det_col1, det_col2, det_col3 = st.columns(3)

    with det_col1:
        sigma_status = "Active" if sigma_rules > 0 else "Inactive"
        sigma_color = "#3fb950" if sigma_rules > 0 else "#8b949e"
        st.markdown(f'''<div style="background:#0d1117;border-radius:8px;border:1px solid #30363d;padding:14px;">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
<span style="color:#c9d1d9;font-weight:600;">Sigma</span>
<span style="background:{sigma_color}30;color:{sigma_color};padding:2px 8px;border-radius:10px;font-size:0.7rem;">{sigma_status}</span>
</div>
<div style="display:flex;gap:12px;">
<div><span style="color:#58a6ff;font-weight:600;">{sigma_rules}</span> <span style="color:#6e7681;font-size:0.75rem;">rules</span></div>
<div><span style="color:#f85149;font-weight:600;">{sigma_matches}</span> <span style="color:#6e7681;font-size:0.75rem;">hits</span></div>
</div>
</div>''', unsafe_allow_html=True)

    with det_col2:
        yara_status = "Active" if yara_rules > 0 else "Inactive"
        yara_color = "#3fb950" if yara_rules > 0 else "#8b949e"
        match_color = "#f85149" if yara_matches > 0 else "#6e7681"
        st.markdown(f'''<div style="background:#0d1117;border-radius:8px;border:1px solid #30363d;padding:14px;">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
<span style="color:#c9d1d9;font-weight:600;">YARA</span>
<span style="background:{yara_color}30;color:{yara_color};padding:2px 8px;border-radius:10px;font-size:0.7rem;">{yara_status}</span>
</div>
<div style="display:flex;gap:12px;">
<div><span style="color:#a371f7;font-weight:600;">{yara_rules}</span> <span style="color:#6e7681;font-size:0.75rem;">rules</span></div>
<div><span style="color:{match_color};font-weight:600;">{yara_matches}</span> <span style="color:#6e7681;font-size:0.75rem;">hits</span></div>
</div>
</div>''', unsafe_allow_html=True)

    with det_col3:
        st.markdown(f'''<div style="background:#0d1117;border-radius:8px;border:1px solid #30363d;padding:14px;">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
<span style="color:#c9d1d9;font-weight:600;">Threat Intel</span>
<span style="background:#3fb95030;color:#3fb950;padding:2px 8px;border-radius:10px;font-size:0.7rem;">Active</span>
</div>
<div style="display:flex;gap:12px;">
<div><span style="color:#f85149;font-weight:600;">{ti_total}</span> <span style="color:#6e7681;font-size:0.75rem;">hits</span></div>
<div><span style="color:#58a6ff;font-weight:600;">{ti_ips + ti_domains}</span> <span style="color:#6e7681;font-size:0.75rem;">IOCs</span></div>
</div>
</div>''', unsafe_allow_html=True)

    st.markdown("<div style='height:20px;'></div>", unsafe_allow_html=True)

    # Render Priority Findings, MITRE Coverage, and IOCs
    summary.render_findings_panel(5)

    st.markdown("<div style='height:16px;'></div>", unsafe_allow_html=True)

    col1, col2 = st.columns(2)
    with col1:
        summary.render_mitre_coverage()
    with col2:
        summary.render_ioc_summary(iocs, case_name)
