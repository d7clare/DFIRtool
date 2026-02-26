"""
Master Timeline Tab - Professional Forensic Investigation View.
Aggregates all events into a unified chronological view with filtering and analysis.
"""
import os
import json
from datetime import datetime, timedelta

import streamlit as st
import pandas as pd

from core.data_loader import load_json, sanitize_dataframe
from core.evidence_cache import get_evidence
from core.risk_engine import RiskEngine
from components.timeline import ForensicTimeline


@st.cache_data
def build_timeline_dataframe(
    events, browser, usb, files, processes, prefetch,
    userassist, lnk_files, software, cookies,
    shimcache, jump_lists, shellbags, bits_jobs,
    tasks, services, wmi, startup, registry,
    downloads, connections, firefox_history,
    risky_artifact_names: list,
    _folder_name: str = ""
):
    """Build the timeline dataframe with caching."""
    risky_artifacts = set(risky_artifact_names)

    timeline = ForensicTimeline(risky_artifacts)

    # Core event sources
    timeline.add_event_logs(events)
    timeline.add_browser_history(browser)
    timeline.add_browser_history(firefox_history)  # Add Firefox too
    timeline.add_usb_events(usb)
    timeline.add_file_events(files)
    timeline.add_process_events(processes)

    # Execution evidence
    timeline.add_prefetch(prefetch)
    timeline.add_userassist(userassist)
    timeline.add_lnk_files(lnk_files)
    timeline.add_shimcache(shimcache)

    # File access
    timeline.add_jump_lists(jump_lists)
    timeline.add_shellbags(shellbags)

    # Network
    timeline.add_bits_jobs(bits_jobs)
    timeline.add_network_connections(connections)
    timeline.add_browser_downloads(downloads)

    # Persistence
    timeline.add_scheduled_tasks(tasks)
    timeline.add_services(services)
    timeline.add_wmi_persistence(wmi)
    timeline.add_startup_files(startup)
    timeline.add_registry_persistence(registry)

    # Other
    timeline.add_software_installs(software)
    timeline.add_cookies(cookies)

    df = timeline.get_dataframe()
    stats = timeline.get_stats(df) if not df.empty else {}

    return df, stats


def render(evidence_folder: str, risk_engine: RiskEngine):
    """Render the Master Timeline tab."""

    # Load ALL data sources (cached by data_loader)
    # Core sources
    events = load_json(evidence_folder, "all_events.json")
    browser = load_json(evidence_folder, "browser_history.json")
    firefox_history = load_json(evidence_folder, "firefox_history.json")
    usb = load_json(evidence_folder, "usb_events.json")
    files = load_json(evidence_folder, "recent_files.json")
    processes = load_json(evidence_folder, "processes.json")

    # Execution evidence
    prefetch = load_json(evidence_folder, "prefetch_list.json")
    userassist = load_json(evidence_folder, "user_assist.json")
    lnk_files = load_json(evidence_folder, "lnk_files.json")
    shimcache = load_json(evidence_folder, "shimcache.json")

    # File access
    jump_lists = load_json(evidence_folder, "jump_lists.json")
    shellbags = load_json(evidence_folder, "shellbags.json")

    # Network
    bits_jobs = load_json(evidence_folder, "bits_jobs.json")
    connections = load_json(evidence_folder, "network_connections.json")
    downloads = load_json(evidence_folder, "browser_downloads.json")

    # Persistence
    tasks = load_json(evidence_folder, "scheduled_tasks.json")
    services = load_json(evidence_folder, "services.json")
    wmi = load_json(evidence_folder, "wmi_persistence.json")
    startup = load_json(evidence_folder, "startup_files.json")
    registry = load_json(evidence_folder, "registry_persistence.json")

    # Other
    software = load_json(evidence_folder, "installed_software.json")
    cookies = load_json(evidence_folder, "browser_cookies.json")

    # Get risky artifacts from findings
    risky_artifact_names = []
    for f in risk_engine.all_findings:
        if f.evidence and f.evidence.get('name'):
            risky_artifact_names.append(f.evidence['name'].lower())

    # Build the unified timeline (cached)
    folder_name = os.path.basename(evidence_folder)
    df, stats = build_timeline_dataframe(
        events, browser, usb, files, processes, prefetch,
        userassist, lnk_files, software, cookies,
        shimcache, jump_lists, shellbags, bits_jobs,
        tasks, services, wmi, startup, registry,
        downloads, connections, firefox_history,
        risky_artifact_names, folder_name
    )

    if df.empty:
        st.markdown('''<div style="background:#1e1e2e;border-radius:10px;padding:40px;text-align:center;">
<div style="font-size:3rem;margin-bottom:10px;">📭</div>
<div style="font-size:1.2rem;font-weight:bold;color:white;">No Timeline Data Available</div>
<div style="color:#888;margin-top:5px;">Unable to build timeline from available evidence.</div>
</div>''', unsafe_allow_html=True)
        return

    # stats is already computed by the cached function

    # Header with stats
    time_range = stats.get('time_range', (None, None))
    time_start = time_range[0].strftime('%Y-%m-%d %H:%M') if time_range[0] else 'Unknown'
    time_end = time_range[1].strftime('%Y-%m-%d %H:%M') if time_range[1] else 'Unknown'

    st.markdown(f'''<div style="background:#1e1e2e;border-radius:10px;padding:20px;margin-bottom:20px;">
<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:15px;">
<div>
<div style="font-size:1.3rem;font-weight:bold;color:white;">⏱️ Forensic Timeline</div>
<div style="color:#888;font-size:0.85rem;margin-top:5px;">{time_start} → {time_end}</div>
</div>
<div style="display:flex;gap:15px;flex-wrap:wrap;">
<div style="text-align:center;padding:10px 20px;background:rgba(72,219,251,0.15);border-radius:8px;">
<div style="font-size:1.5rem;font-weight:bold;color:#48dbfb;">{stats.get('total', 0):,}</div>
<div style="color:#888;font-size:0.7rem;">TOTAL EVENTS</div>
</div>
<div style="text-align:center;padding:10px 20px;background:rgba(255,107,107,0.15);border-radius:8px;">
<div style="font-size:1.5rem;font-weight:bold;color:#ff6b6b;">{stats.get('risky', 0)}</div>
<div style="color:#888;font-size:0.7rem;">FLAGGED</div>
</div>
<div style="text-align:center;padding:10px 20px;background:rgba(102,126,234,0.15);border-radius:8px;">
<div style="font-size:1.5rem;font-weight:bold;color:#667eea;">{len(stats.get('types', {}))}</div>
<div style="color:#888;font-size:0.7rem;">SOURCES</div>
</div>
</div>
</div>
</div>''', unsafe_allow_html=True)

    # Source breakdown chips
    type_counts = stats.get('types', {})
    type_icons = {
        'Event Log': '📋', 'Browser': '🌐', 'USB': '🔌', 'File': '📁',
        'Process': '⚙️', 'Prefetch': '🚀', 'UserAssist': '👆', 'LNK': '🔗',
        'Software': '📦', 'Cookie': '🍪', 'Shimcache': '💾', 'JumpList': '📑',
        'Shellbag': '📂', 'BITS': '📡', 'Task': '📅', 'Service': '🔧',
        'WMI': '⚡', 'Startup': '🚀', 'Registry': '🗝️', 'Download': '⬇️',
        'Network': '🌍'
    }

    chips_html = '<div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:20px;">'
    for type_name, count in sorted(type_counts.items(), key=lambda x: x[1], reverse=True):
        icon = type_icons.get(type_name, '📌')
        chips_html += f'<span style="background:#2d2d3d;color:#aaa;padding:6px 12px;border-radius:15px;font-size:0.8rem;">{icon} {type_name}: {count:,}</span>'
    chips_html += '</div>'
    st.markdown(chips_html, unsafe_allow_html=True)

    # Compact Filters Section
    col_filters, col_search = st.columns([4, 2])

    with col_filters:
        filter_cols = st.columns([2, 1.5, 1.5])
        with filter_cols[0]:
            available_types = df['Type'].unique().tolist()
            type_filter = st.multiselect("Source", available_types, default=[], key="tl_type", label_visibility="collapsed", placeholder="All sources")
        with filter_cols[1]:
            time_presets = ["All Time", "Last Hour", "Last 24h", "Last 7d", "Last 30d", "Custom Range"]
            time_preset = st.selectbox("time", time_presets, key="tl_time", label_visibility="collapsed")
        with filter_cols[2]:
            show_risky = st.checkbox("🔴 Flagged only", key="tl_risky")

    with col_search:
        search_term = st.text_input("search", placeholder="🔍 Search...", key="tl_search", label_visibility="collapsed")

    # Custom date range if selected
    custom_start, custom_end = None, None
    if time_preset == "Custom Range":
        date_cols = st.columns(2)
        with date_cols[0]:
            custom_start = st.date_input("Start Date", value=None, key="tl_start")
        with date_cols[1]:
            custom_end = st.date_input("End Date", value=None, key="tl_end")

    # Apply filters
    filtered_df = df.copy()

    # Type filter
    if type_filter:
        filtered_df = filtered_df[filtered_df['Type'].isin(type_filter)]

    # Time filter
    if time_preset == "Last Hour":
        cutoff = datetime.now() - timedelta(hours=1)
        filtered_df = filtered_df[filtered_df['Timestamp'] >= cutoff]
    elif time_preset == "Last 24h":
        cutoff = datetime.now() - timedelta(hours=24)
        filtered_df = filtered_df[filtered_df['Timestamp'] >= cutoff]
    elif time_preset == "Last 7d":
        cutoff = datetime.now() - timedelta(days=7)
        filtered_df = filtered_df[filtered_df['Timestamp'] >= cutoff]
    elif time_preset == "Last 30d":
        cutoff = datetime.now() - timedelta(days=30)
        filtered_df = filtered_df[filtered_df['Timestamp'] >= cutoff]
    elif time_preset == "Custom Range" and custom_start and custom_end:
        start_dt = datetime.combine(custom_start, datetime.min.time())
        end_dt = datetime.combine(custom_end, datetime.max.time())
        filtered_df = filtered_df[
            (filtered_df['Timestamp'] >= start_dt) &
            (filtered_df['Timestamp'] <= end_dt)
        ]

    # Risky filter
    if show_risky:
        filtered_df = filtered_df[filtered_df['Risky'] == True]

    # Search filter
    if search_term:
        search_lower = search_term.lower()
        filtered_df = filtered_df[
            filtered_df['Description'].str.lower().str.contains(search_lower, na=False) |
            filtered_df['Source'].str.lower().str.contains(search_lower, na=False) |
            filtered_df['Type'].str.lower().str.contains(search_lower, na=False)
        ]

    # Count items without timestamps
    no_timestamp_count = len(df[df.get('NoTimestamp', False) == True]) if 'NoTimestamp' in df.columns else 0

    st.markdown(f'<div style="color:#888;font-size:0.8rem;margin:10px 0;">Showing {len(filtered_df):,} of {len(df):,} timestamped events{f" (+{no_timestamp_count} persistence items without timestamps)" if no_timestamp_count > 0 else ""}</div>', unsafe_allow_html=True)

    # View tabs
    view_tabs = st.tabs(["📊 Activity Chart", "📋 Event Table", "🔴 Flagged Events", "🔧 Persistence (No Timestamp)"])

    # Tab 1: Activity Chart
    with view_tabs[0]:
        if not filtered_df.empty:
            st.markdown('<div style="color:#888;font-size:0.8rem;margin-bottom:10px;">📈 ACTIVITY OVER TIME (Events per Hour)</div>', unsafe_allow_html=True)

            # Resample by hour
            chart_df = filtered_df.set_index('Timestamp').resample('1h').size().reset_index()
            chart_df.columns = ['Time', 'Events']

            st.area_chart(chart_df.set_index('Time'), color="#667eea", height=250)

            # Activity by type
            st.markdown('<div style="color:#888;font-size:0.8rem;margin:20px 0 10px 0;">📊 EVENTS BY SOURCE TYPE</div>', unsafe_allow_html=True)

            type_df = filtered_df['Type'].value_counts().reset_index()
            type_df.columns = ['Type', 'Count']
            st.bar_chart(type_df.set_index('Type'), color="#48dbfb", height=200)
        else:
            st.info("No events match the current filters.")

    # Tab 2: Event Table
    with view_tabs[1]:
        if not filtered_df.empty:
            # Add indicator column for dark mode
            def get_indicator(row):
                if row['Risky']:
                    return "🔴"
                type_indicators = {
                    'Event Log': '📋', 'Browser': '🌐', 'USB': '🔌', 'File': '📁',
                    'Process': '⚙️', 'Prefetch': '🚀', 'UserAssist': '👆', 'LNK': '🔗',
                    'Software': '📦', 'Cookie': '🍪', 'Shimcache': '💾', 'JumpList': '📑',
                    'Shellbag': '📂', 'BITS': '📡', 'Task': '📅', 'Service': '🔧',
                    'WMI': '⚡', 'Startup': '🚀', 'Registry': '🗝️', 'Download': '⬇️',
                    'Network': '🌍'
                }
                return type_indicators.get(row['Type'], '📌')

            display_df = filtered_df.copy()
            display_df[''] = display_df.apply(get_indicator, axis=1)

            # Reorder columns
            cols = ['', 'Timestamp', 'Type', 'Source', 'Description']
            display_df = display_df[[c for c in cols if c in display_df.columns]]

            st.dataframe(
                sanitize_dataframe(display_df.head(1000)),
                width="stretch",
                height=500,
                column_config={
                    "": st.column_config.TextColumn("", width="small"),
                    "Timestamp": st.column_config.DatetimeColumn("Time", format="D/M/Y H:mm:ss"),
                    "Type": st.column_config.TextColumn("Type", width="small"),
                    "Source": st.column_config.TextColumn("Source", width="small"),
                    "Description": st.column_config.TextColumn("Description", width="large"),
                },
                hide_index=True
            )

            if len(filtered_df) > 1000:
                st.caption(f"Showing 1,000 of {len(filtered_df):,} events. Use filters to narrow down.")
        else:
            st.info("No events match the current filters.")

    # Tab 3: Flagged Events
    with view_tabs[2]:
        risky_df = df[df['Risky'] == True]

        if not risky_df.empty:
            st.markdown(f'<div style="background:rgba(255,107,107,0.1);border-radius:8px;padding:15px;margin-bottom:15px;border-left:4px solid #ff6b6b;"><div style="color:#ff6b6b;font-weight:bold;">⚠️ {len(risky_df)} Flagged Events Detected</div><div style="color:#888;font-size:0.85rem;margin-top:5px;">These events match suspicious patterns and warrant investigation.</div></div>', unsafe_allow_html=True)

            for i, (_, row) in enumerate(risky_df.head(50).iterrows()):
                type_icon = type_icons.get(row['Type'], '📌')

                st.markdown(f'''<div style="background:#1e1e2e;border-radius:8px;padding:12px;margin-bottom:8px;border-left:4px solid #ff6b6b;">
<div style="display:flex;justify-content:space-between;align-items:start;flex-wrap:wrap;gap:10px;">
<div style="flex:1;">
<div style="color:#ff6b6b;font-weight:bold;font-size:0.9rem;">🔴 {type_icon} {row['Type']} | {row['Source']}</div>
<div style="color:#ccc;font-size:0.85rem;margin-top:5px;">{row['Description'][:150]}</div>
</div>
<div style="color:#888;font-size:0.75rem;text-align:right;">{row['Timestamp'].strftime('%Y-%m-%d %H:%M:%S') if pd.notna(row['Timestamp']) else 'Unknown'}</div>
</div>
</div>''', unsafe_allow_html=True)

            if len(risky_df) > 50:
                st.caption(f"Showing 50 of {len(risky_df)} flagged events.")
        else:
            st.markdown('''<div style="background:linear-gradient(135deg,#28a745 0%,#20c997 100%);border-radius:10px;padding:30px;text-align:center;color:white;">
<div style="font-size:2.5rem;margin-bottom:8px;">✅</div>
<div style="font-size:1.1rem;font-weight:bold;">No Flagged Events</div>
<div style="font-size:0.85rem;opacity:0.9;">No events matching suspicious patterns were detected.</div>
</div>''', unsafe_allow_html=True)

    # Tab 4: Persistence items without timestamps
    with view_tabs[3]:
        no_ts_df = df[df.get('NoTimestamp', False) == True] if 'NoTimestamp' in df.columns else pd.DataFrame()

        if not no_ts_df.empty:
            st.markdown(f'''<div style="background:rgba(102,126,234,0.1);border-radius:8px;padding:15px;margin-bottom:15px;border-left:4px solid #667eea;">
<div style="color:#667eea;font-weight:bold;">🔧 {len(no_ts_df)} Persistence/Config Items</div>
<div style="color:#888;font-size:0.85rem;margin-top:5px;">These items don't have timestamps but show system configuration and persistence mechanisms.</div>
</div>''', unsafe_allow_html=True)

            # Group by type
            for item_type in no_ts_df['Type'].unique():
                type_df = no_ts_df[no_ts_df['Type'] == item_type]
                type_icon = type_icons.get(item_type, '📌')

                with st.expander(f"{type_icon} {item_type} ({len(type_df)})", expanded=False):
                    for _, row in type_df.iterrows():
                        risk_color = "#ff6b6b" if row['Risky'] else "#667eea"
                        risk_indicator = "🔴" if row['Risky'] else "🔵"

                        st.markdown(f'''<div style="background:#1e1e2e;border-radius:8px;padding:10px;margin-bottom:6px;border-left:3px solid {risk_color};">
<div style="display:flex;justify-content:space-between;align-items:center;">
<div style="flex:1;">
<span style="color:{risk_color};font-size:0.85rem;">{risk_indicator} {row['Source']}</span>
<div style="color:#ccc;font-size:0.8rem;margin-top:3px;">{row['Description'][:120]}</div>
</div>
</div>
</div>''', unsafe_allow_html=True)
        else:
            st.info("No persistence items without timestamps found.")

    # Export Section
    st.markdown('<div style="background:#1e1e2e;border-radius:10px;padding:15px;margin-top:20px;"><div style="color:#ccc;font-size:0.8rem;text-transform:uppercase;letter-spacing:1px;margin-bottom:12px;">📥 Export Timeline</div></div>', unsafe_allow_html=True)

    col1, col2, col3 = st.columns(3)

    with col1:
        # CSV export
        csv_df = filtered_df[['Timestamp', 'Type', 'Source', 'Description', 'Risky']].copy()
        csv_df['Timestamp'] = csv_df['Timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        st.download_button(
            "📊 Export CSV",
            csv_df.to_csv(index=False),
            "timeline_export.csv",
            "text/csv",
            key="tl_csv"
        )

    with col2:
        # JSON export
        json_data = filtered_df[['Timestamp', 'Type', 'Source', 'Description', 'Risky']].copy()
        json_data['Timestamp'] = json_data['Timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        st.download_button(
            "📄 Export JSON",
            json_data.to_json(orient='records', indent=2),
            "timeline_export.json",
            "application/json",
            key="tl_json"
        )

    with col3:
        # Flagged only export
        if not risky_df.empty:
            risky_export = risky_df[['Timestamp', 'Type', 'Source', 'Description']].copy()
            risky_export['Timestamp'] = risky_export['Timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
            st.download_button(
                f"🔴 Export Flagged ({len(risky_df)})",
                risky_export.to_csv(index=False),
                "timeline_flagged.csv",
                "text/csv",
                key="tl_flagged"
            )
        else:
            st.button("🔴 No Flagged Events", disabled=True, key="tl_no_flagged")
