"""
Global Search Tab.
Search across ALL artifacts at once to find related evidence.
"""
import streamlit as st
import pandas as pd
import json
import re
from typing import List, Dict, Any

from core.data_loader import load_json
from core.risk_engine import RiskEngine
from core.security import escape_html


def search_in_data(data: List[Dict], search_term: str, source_name: str) -> List[Dict]:
    """Search for term in a list of dictionaries."""
    results = []
    search_lower = search_term.lower()

    for item in data:
        item_str = json.dumps(item, default=str).lower()
        if search_lower in item_str:
            # Find which fields matched
            matched_fields = []
            for key, value in item.items():
                if value and search_lower in str(value).lower():
                    matched_fields.append(key)

            results.append({
                "source": source_name,
                "matched_fields": ", ".join(matched_fields[:3]),
                "data": item
            })

    return results


def render(evidence_folder: str, risk_engine: RiskEngine):
    """Render the Global Search tab."""

    st.markdown('''<div style="background:linear-gradient(135deg,#1a1a2e 0%,#16213e 100%);border-radius:10px;padding:20px;margin-bottom:20px;">
<div style="display:flex;align-items:center;gap:15px;">
<div style="font-size:2rem;">🔍</div>
<div>
<div style="font-size:1.3rem;font-weight:bold;color:white;">Global Search</div>
<div style="color:#888;font-size:0.85rem;">Search across all artifacts simultaneously</div>
</div>
</div>
</div>''', unsafe_allow_html=True)

    # Search input
    col1, col2 = st.columns([4, 1])
    with col1:
        search_term = st.text_input(
            "Search Term",
            placeholder="Enter filename, IP, domain, process name, command, hash...",
            label_visibility="collapsed"
        )
    with col2:
        search_button = st.button("🔍 Search", type="primary", width="stretch")

    # Search options
    with st.expander("⚙️ Search Options", expanded=False):
        col1, col2, col3 = st.columns(3)
        with col1:
            use_regex = st.checkbox("Use Regex", value=False)
        with col2:
            case_sensitive = st.checkbox("Case Sensitive", value=False)
        with col3:
            max_results = st.slider("Max Results", 10, 500, 100)

    if not search_term:
        st.info("Enter a search term to search across all artifacts: processes, network connections, files, registry, DNS, browser history, events, and more.")

        # Quick search suggestions
        st.markdown("### 💡 Quick Search Ideas")
        cols = st.columns(4)
        suggestions = [
            ("🔴 Suspicious Paths", "temp\\\\"),
            ("🌐 External IPs", "^(?!10\\.|192\\.168\\.|172\\.)"),
            ("📜 PowerShell", "powershell"),
            ("🔐 Credentials", "password|credential|login"),
        ]
        for i, (label, term) in enumerate(suggestions):
            with cols[i]:
                if st.button(label, width="stretch"):
                    st.session_state.search_suggestion = term
                    st.rerun()

        # Check for suggestion
        if 'search_suggestion' in st.session_state:
            search_term = st.session_state.search_suggestion
            del st.session_state.search_suggestion

    if search_term:
        with st.spinner("Searching all artifacts..."):
            all_results = []

            # Define all data sources to search
            data_sources = [
                ("processes.json", "Processes", ["name", "exe", "cmdline", "username"]),
                ("network_connections.json", "Network", ["laddr", "raddr", "status"]),
                ("recent_files.json", "Files", ["filename", "path", "sha256"]),
                ("dns_cache.json", "DNS", ["Entry", "Record Name", "Data"]),
                ("browser_history.json", "Browser History", ["url", "title"]),
                ("browser_cookies.json", "Cookies", ["host", "name", "path"]),
                ("firefox_history.json", "Firefox History", ["url", "title"]),
                ("all_events.json", "Events", ["Message", "ProviderName", "LogName"]),
                ("registry_autoruns.json", "Registry", ["Key", "Value", "Name"]),
                ("scheduled_tasks.json", "Tasks", ["TaskName", "Action", "TaskPath"]),
                ("services.json", "Services", ["Name", "DisplayName", "BinPath"]),
                ("installed_software.json", "Software", ["Name", "Publisher", "Version"]),
                ("usb_history.json", "USB", ["DeviceName", "SerialNumber"]),
                ("shimcache.json", "Shimcache", ["path"]),
                ("startup_files.json", "Startup", ["Filename", "Path"]),
                ("wmi_persistence.json", "WMI", ["Name", "Command", "Query"]),
                ("bits_jobs.json", "BITS", ["DisplayName", "Files"]),
                ("jump_lists.json", "Jump Lists", ["target_path", "app_id"]),
                ("shellbags.json", "Shellbags", ["path"]),
                ("arp_cache.json", "ARP", ["IPAddress", "MACAddress"]),
                ("hosts_file.json", "Hosts", ["IP", "Hostname"]),
            ]

            for filename, source_name, key_fields in data_sources:
                data = load_json(evidence_folder, filename)
                if data:
                    results = search_in_data(data, search_term, source_name)
                    all_results.extend(results)

            # Also search findings
            for finding in risk_engine.all_findings:
                finding_str = f"{finding.category} {finding.description} {json.dumps(finding.evidence, default=str)}"
                if search_term.lower() in finding_str.lower():
                    all_results.append({
                        "source": "Findings",
                        "matched_fields": "category, description",
                        "data": {
                            "category": finding.category,
                            "description": finding.description,
                            "severity": finding.severity,
                            "score": finding.score,
                            "evidence": finding.evidence
                        }
                    })

        # Display results
        if all_results:
            st.success(f"Found **{len(all_results)}** results for '{escape_html(search_term)}'")

            # Group by source
            sources = {}
            for result in all_results[:max_results]:
                source = result["source"]
                if source not in sources:
                    sources[source] = []
                sources[source].append(result)

            # Summary
            st.markdown("### 📊 Results by Source")
            cols = st.columns(min(len(sources), 6))
            for i, (source, items) in enumerate(sources.items()):
                with cols[i % 6]:
                    color = "#667eea" if len(items) < 5 else "#feca57" if len(items) < 20 else "#ff6b6b"
                    st.markdown(f'''<div style="background:rgba(102,126,234,0.1);border-radius:8px;padding:10px;text-align:center;border:1px solid {color};">
<div style="color:{color};font-size:1.5rem;font-weight:bold;">{len(items)}</div>
<div style="color:#888;font-size:0.75rem;">{source}</div>
</div>''', unsafe_allow_html=True)

            st.markdown("---")

            # Detailed results by source
            for source, items in sources.items():
                with st.expander(f"📁 {source} ({len(items)} results)", expanded=(len(items) <= 10)):
                    # Convert to dataframe for display
                    display_data = []
                    for item in items:
                        row = {"Matched Fields": item["matched_fields"]}
                        data = item["data"]

                        # Add key fields based on source
                        if source == "Processes":
                            row["Name"] = data.get("name", "")
                            row["PID"] = data.get("pid", "")
                            row["Command"] = str(data.get("cmdline", ""))[:100]
                        elif source == "Network":
                            row["Local"] = data.get("laddr", "")
                            row["Remote"] = data.get("raddr", "")
                            row["Status"] = data.get("status", "")
                        elif source == "Files":
                            row["Filename"] = data.get("filename", "")
                            row["Path"] = str(data.get("path", ""))[:80]
                        elif source == "DNS":
                            row["Entry"] = data.get("Entry", data.get("Record Name", ""))
                            row["Data"] = data.get("Data", "")
                        elif source in ["Browser History", "Firefox History"]:
                            row["Title"] = str(data.get("title", ""))[:50]
                            row["URL"] = str(data.get("url", ""))[:80]
                        elif source == "Events":
                            row["ID"] = data.get("Id", "")
                            row["Provider"] = data.get("ProviderName", "")
                            row["Message"] = str(data.get("Message", ""))[:100]
                        elif source == "Registry":
                            row["Key"] = str(data.get("Key", data.get("Path", "")))[:60]
                            row["Value"] = str(data.get("Value", ""))[:60]
                        elif source == "Findings":
                            row["Category"] = data.get("category", "")
                            row["Severity"] = data.get("severity", "")
                            row["Description"] = str(data.get("description", ""))[:80]
                        else:
                            # Generic display
                            for key, value in list(data.items())[:4]:
                                row[key] = str(value)[:60] if value else ""

                        display_data.append(row)

                    if display_data:
                        st.dataframe(
                            pd.DataFrame(display_data),
                            width="stretch",
                            hide_index=True
                        )

            # Export results
            st.markdown("---")
            col1, col2 = st.columns(2)
            with col1:
                export_data = [{"source": r["source"], **r["data"]} for r in all_results[:max_results]]
                st.download_button(
                    "📥 Export Results (JSON)",
                    json.dumps(export_data, indent=2, default=str),
                    f"search_results_{search_term[:20]}.json",
                    "application/json"
                )
            with col2:
                # Create CSV
                csv_rows = []
                for r in all_results[:max_results]:
                    csv_rows.append({
                        "source": r["source"],
                        "matched_fields": r["matched_fields"],
                        "data": json.dumps(r["data"], default=str)[:500]
                    })
                csv_df = pd.DataFrame(csv_rows)
                st.download_button(
                    "📥 Export Results (CSV)",
                    csv_df.to_csv(index=False),
                    f"search_results_{search_term[:20]}.csv",
                    "text/csv"
                )
        else:
            st.warning(f"No results found for '{escape_html(search_term)}'")
            st.info("Try:\n- Different spelling or partial matches\n- Removing special characters\n- Using broader search terms")
