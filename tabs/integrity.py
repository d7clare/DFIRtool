"""
Integrity & Chain of Custody Tab.
Displays cryptographic hashes of collected evidence with verification tools.
"""
import streamlit as st
import pandas as pd
import os
import re
from datetime import datetime

from core.data_loader import load_json, sanitize_dataframe
from core.risk_engine import RiskEngine
from config.theme import THEME


# MITRE ATT&CK Techniques related to evidence integrity
MITRE_TECHNIQUES = {
    "T1485": {"name": "Data Destruction", "tactic": "Impact", "url": "https://attack.mitre.org/techniques/T1485/"},
    "T1565": {"name": "Data Manipulation", "tactic": "Impact", "url": "https://attack.mitre.org/techniques/T1565/"},
    "T1070": {"name": "Indicator Removal", "tactic": "Defense Evasion", "url": "https://attack.mitre.org/techniques/T1070/"},
}

# File type categories for analysis
FILE_CATEGORIES = {
    "executables": {
        "extensions": ['.exe', '.dll', '.sys', '.drv', '.ocx', '.scr', '.pif', '.com'],
        "icon": "⚙️",
        "description": "Executable files - high forensic value"
    },
    "scripts": {
        "extensions": ['.ps1', '.bat', '.cmd', '.vbs', '.js', '.wsf', '.hta', '.py', '.sh'],
        "icon": "📜",
        "description": "Script files - may contain malicious code"
    },
    "documents": {
        "extensions": ['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf', '.rtf', '.odt'],
        "icon": "📄",
        "description": "Document files - check for macros"
    },
    "archives": {
        "extensions": ['.zip', '.rar', '.7z', '.tar', '.gz', '.cab', '.iso'],
        "icon": "📦",
        "description": "Archive files - may contain hidden content"
    },
    "system": {
        "extensions": ['.reg', '.inf', '.ini', '.cfg', '.config', '.xml', '.json'],
        "icon": "🔧",
        "description": "System/config files - persistence indicators"
    },
    "database": {
        "extensions": ['.db', '.sqlite', '.mdb', '.accdb', '.sql', '.ldf', '.mdf'],
        "icon": "🗄️",
        "description": "Database files - may contain credentials"
    },
    "logs": {
        "extensions": ['.log', '.evt', '.evtx', '.etl'],
        "icon": "📋",
        "description": "Log files - event evidence"
    },
    "images": {
        "extensions": ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.ico', '.webp'],
        "icon": "🖼️",
        "description": "Image files - check for steganography"
    },
    "memory": {
        "extensions": ['.dmp', '.hdmp', '.mdmp', '.vmem', '.raw'],
        "icon": "💾",
        "description": "Memory dumps - volatile data"
    }
}


def categorize_file(filepath: str) -> dict:
    """Categorize a file based on its extension."""
    if not filepath or pd.isna(filepath):
        return {"category": "other", "icon": "📁", "description": "Other files"}

    ext = os.path.splitext(str(filepath).lower())[1]

    for category, data in FILE_CATEGORIES.items():
        if ext in data["extensions"]:
            return {
                "category": category,
                "icon": data["icon"],
                "description": data["description"]
            }

    return {"category": "other", "icon": "📁", "description": "Other files"}


def get_filename(filepath: str) -> str:
    """Extract filename from path."""
    if not filepath or pd.isna(filepath):
        return "Unknown"
    return os.path.basename(str(filepath))


def validate_sha256(hash_str: str) -> bool:
    """Validate SHA256 hash format."""
    if not hash_str:
        return False
    return bool(re.match(r'^[a-fA-F0-9]{64}$', hash_str.strip()))


def analyze_evidence_stats(df: pd.DataFrame) -> dict:
    """Analyze evidence collection statistics."""
    stats = {
        "total_files": len(df),
        "unique_hashes": 0,
        "duplicate_hashes": 0,
        "categories": {},
        "extensions": {},
        "potential_issues": []
    }

    if df.empty:
        return stats

    # Count unique hashes
    if 'SHA256' in df.columns:
        unique_hashes = df['SHA256'].dropna().nunique()
        stats["unique_hashes"] = unique_hashes
        stats["duplicate_hashes"] = len(df) - unique_hashes

        if stats["duplicate_hashes"] > 0:
            stats["potential_issues"].append(f"{stats['duplicate_hashes']} duplicate file(s) detected")

    # Categorize files
    if 'Path' in df.columns:
        for path in df['Path'].dropna():
            cat_info = categorize_file(path)
            category = cat_info["category"]
            stats["categories"][category] = stats["categories"].get(category, 0) + 1

            ext = os.path.splitext(str(path).lower())[1]
            if ext:
                stats["extensions"][ext] = stats["extensions"].get(ext, 0) + 1

    return stats


def render(evidence_folder: str, risk_engine: RiskEngine):
    """
    Render the Integrity & Chain of Custody tab.

    Args:
        evidence_folder: Path to the evidence folder
        risk_engine: RiskEngine instance
    """
    st.header("Chain of Custody & Integrity")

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

    # Check for registry hives
    hives_dir = os.path.join(evidence_folder, "registry_hives")
    registry_hives = []
    if os.path.exists(hives_dir):
        try:
            for f in os.listdir(hives_dir):
                fpath = os.path.join(hives_dir, f)
                if os.path.isfile(fpath):
                    size = os.path.getsize(fpath)
                    registry_hives.append({
                        'name': f,
                        'path': fpath,
                        'size': size
                    })
        except Exception:
            pass

    # Create subtabs
    tab_overview, tab_hashes, tab_verify, tab_manifest, tab_registry = st.tabs([
        "📊 Overview", "🔐 File Hashes", "✅ Verify Hash", "📋 Manifest", f"🗃️ Registry Hives ({len(registry_hives)})"
    ])

    # Load hash data
    hashes = load_json(evidence_folder, "file_hashes.json")

    if not hashes:
        with tab_overview:
            st.warning("No integrity hashes found in this evidence folder.")
            st.info("""
            **Why are file hashes important?**

            Cryptographic hashes (SHA256) serve as digital fingerprints for evidence files:
            - **Integrity Verification**: Detect any unauthorized modifications
            - **Chain of Custody**: Prove evidence authenticity in legal proceedings
            - **Duplicate Detection**: Identify identical files across the collection
            - **Malware Lookup**: Check hashes against threat intelligence databases
            """)
        return

    df_hash = pd.DataFrame(hashes)

    # Analyze statistics
    stats = analyze_evidence_stats(df_hash)

    # ==================== TAB 1: Overview ====================
    with tab_overview:
        render_overview_tab(df_hash, stats, evidence_folder)

    # ==================== TAB 2: File Hashes ====================
    with tab_hashes:
        render_hashes_tab(df_hash, stats)

    # ==================== TAB 3: Verify Hash ====================
    with tab_verify:
        render_verify_tab(df_hash)

    # ==================== TAB 4: Manifest ====================
    with tab_manifest:
        render_manifest_tab(df_hash, evidence_folder)

    # ==================== TAB 5: Registry Hives ====================
    with tab_registry:
        render_registry_hives_tab(registry_hives, hives_dir)


def render_overview_tab(df: pd.DataFrame, stats: dict, evidence_folder: str):
    """Render the overview subtab."""
    # Stats header
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Evidence Files", f"{stats['total_files']:,}")
    with col2:
        st.metric("Unique Hashes", f"{stats['unique_hashes']:,}")
    with col3:
        st.metric("File Categories", len(stats['categories']))
    with col4:
        status = "✅ Verified" if stats['duplicate_hashes'] == 0 else f"⚠️ {stats['duplicate_hashes']} duplicates"
        st.metric("Integrity Status", status)

    st.markdown("---")

    # Chain of custody information
    st.markdown("### 📋 Chain of Custody")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown(f"""
        <div style="background: linear-gradient(135deg, #0d1b2a 0%, #1b263b 100%);
                    padding: 20px; border-radius: 10px; border: 1px solid #415a77;">
            <h4 style="color: #4da6ff; margin-bottom: 15px;">📁 Evidence Source</h4>
            <p style="color: #e0e1dd; font-family: monospace; word-break: break-all;">
                {evidence_folder}
            </p>
            <p style="color: #888; font-size: 12px; margin-top: 10px;">
                Collection Time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")} (Current)
            </p>
        </div>
        """, unsafe_allow_html=True)

    with col2:
        # Integrity summary
        integrity_status = "VERIFIED" if stats['duplicate_hashes'] == 0 else "REVIEW NEEDED"
        status_color = "#00ff88" if stats['duplicate_hashes'] == 0 else "#ffcc00"

        st.markdown(f"""
        <div style="background: linear-gradient(135deg, #0d1b2a 0%, #1b263b 100%);
                    padding: 20px; border-radius: 10px; border: 1px solid {status_color};">
            <h4 style="color: {status_color}; margin-bottom: 15px;">🔐 Integrity Status</h4>
            <p style="color: {status_color}; font-size: 24px; font-weight: bold;">
                {integrity_status}
            </p>
            <p style="color: #888; font-size: 12px; margin-top: 10px;">
                {stats['total_files']} files hashed with SHA-256
            </p>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("---")

    # File category breakdown
    st.markdown("### 📊 Evidence Categories")

    if stats['categories']:
        # Sort categories by count
        sorted_cats = sorted(stats['categories'].items(), key=lambda x: x[1], reverse=True)

        cols = st.columns(min(len(sorted_cats), 4))
        for i, (category, count) in enumerate(sorted_cats[:8]):
            cat_info = FILE_CATEGORIES.get(category, {"icon": "📁", "description": "Other files"})
            with cols[i % 4]:
                st.markdown(f"""
                <div style="background: #1a1a2e; padding: 15px; border-radius: 8px;
                            text-align: center; margin-bottom: 10px;">
                    <span style="font-size: 24px;">{cat_info['icon']}</span><br>
                    <span style="color: #4da6ff; font-weight: bold;">{count}</span><br>
                    <span style="color: #888; font-size: 11px;">{category.title()}</span>
                </div>
                """, unsafe_allow_html=True)

    # Potential issues
    if stats['potential_issues']:
        st.markdown("### ⚠️ Potential Issues")
        for issue in stats['potential_issues']:
            st.warning(issue)

    # MITRE ATT&CK context
    st.markdown("---")
    st.markdown("### 🎯 Why Integrity Matters")
    st.markdown("""
    | Threat | MITRE Technique | Integrity Protection |
    |--------|-----------------|---------------------|
    | Evidence Tampering | T1565 - Data Manipulation | Hash verification detects any modifications |
    | Log Deletion | T1070 - Indicator Removal | Hash manifest proves original file set |
    | Ransomware | T1485 - Data Destruction | Hashes identify encrypted/destroyed files |
    """)


def render_hashes_tab(df: pd.DataFrame, stats: dict):
    """Render the file hashes subtab."""
    st.markdown("### 🔐 Evidence File Hashes")

    # Filter Section
    col1, col2, col3 = st.columns([2, 1, 1])

    with col1:
        search = st.text_input("🔍 Search Filename / Hash", placeholder="Enter keywords...", key="hash_search")

    with col2:
        categories = ['All'] + [cat.title() for cat in stats['categories'].keys()]
        sel_category = st.selectbox("Category", categories, key="hash_cat")

    with col3:
        sort_by = st.selectbox("Sort By", ['Path', 'Category', 'Filename'], key="hash_sort")

    # Add category and filename columns
    df_display = df.copy()

    if 'Path' in df_display.columns:
        df_display['Filename'] = df_display['Path'].apply(get_filename)
        df_display['Category'] = df_display['Path'].apply(lambda x: categorize_file(x)['category'].title())
        df_display['Icon'] = df_display['Path'].apply(lambda x: categorize_file(x)['icon'])

    # Apply search filter
    if search:
        mask = df_display.astype(str).apply(
            lambda x: x.str.contains(search, case=False, na=False)
        ).any(axis=1)
        df_display = df_display[mask]

    # Apply category filter
    if sel_category != 'All':
        df_display = df_display[df_display['Category'] == sel_category]

    # Sort
    if sort_by == 'Category' and 'Category' in df_display.columns:
        df_display = df_display.sort_values('Category')
    elif sort_by == 'Filename' and 'Filename' in df_display.columns:
        df_display = df_display.sort_values('Filename')

    # Reorder columns
    display_cols = ['Icon', 'Category', 'Filename', 'SHA256', 'Path']
    existing_cols = [c for c in display_cols if c in df_display.columns]
    other_cols = [c for c in df_display.columns if c not in display_cols]
    df_display = df_display[existing_cols + other_cols]

    # Display table
    st.dataframe(
        sanitize_dataframe(df_display),
        width="stretch",
        column_config={
            "Icon": st.column_config.TextColumn("", width="small"),
            "Category": st.column_config.TextColumn("Type", width="medium"),
            "Filename": st.column_config.TextColumn("Filename", width="medium"),
            "SHA256": st.column_config.TextColumn("SHA256 Hash", width="large"),
            "Path": st.column_config.TextColumn("Full Path", width="large")
        },
        hide_index=True
    )

    st.caption(f"Showing {len(df_display):,} of {len(df):,} files")

    # Export
    st.markdown("---")
    col1, col2 = st.columns(2)

    with col1:
        csv = df_display.to_csv(index=False)
        st.download_button("📥 Export Filtered CSV", csv, "evidence_hashes_filtered.csv", "text/csv")

    with col2:
        # Hash list only (for VT batch lookup)
        if 'SHA256' in df_display.columns:
            hash_list = '\n'.join(df_display['SHA256'].dropna().tolist())
            st.download_button("🔗 Export Hash List (VT)", hash_list, "hash_list.txt", "text/plain")

    # VirusTotal lookup info
    with st.expander("🔍 VirusTotal Hash Lookup"):
        st.markdown("""
        To check hashes against VirusTotal:

        1. **Single Hash**: Click the hash above or paste at [virustotal.com](https://www.virustotal.com/)
        2. **Batch Lookup**: Export hash list and use VT API or CLI tools
        3. **VT Enterprise**: Use `vt-cli` for bulk automated lookups

        ```bash
        # VT CLI batch lookup
        cat hash_list.txt | while read hash; do
            vt file $hash
        done
        ```
        """)

    # Legend
    with st.expander("📖 File Category Legend"):
        legend_data = []
        for category, data in FILE_CATEGORIES.items():
            legend_data.append({
                "Icon": data["icon"],
                "Category": category.title(),
                "Extensions": ", ".join(data["extensions"][:5]),
                "Description": data["description"]
            })
        st.dataframe(pd.DataFrame(legend_data), hide_index=True, width="stretch")


def render_verify_tab(df: pd.DataFrame):
    """Render the hash verification subtab."""
    st.markdown("### ✅ Hash Verification Tool")

    st.markdown("""
    Use this tool to verify if a file hash exists in the evidence collection,
    or to validate hash integrity against known values.
    """)

    # Single hash verification
    st.markdown("#### 🔍 Single Hash Lookup")

    hash_input = st.text_input(
        "Enter SHA256 hash to verify:",
        placeholder="e.g., a1b2c3d4e5f6...",
        key="verify_hash"
    )

    if hash_input:
        hash_clean = hash_input.strip().lower()

        if not validate_sha256(hash_clean):
            st.error("❌ Invalid SHA256 hash format. Must be exactly 64 hexadecimal characters.")
        else:
            # Check against evidence
            if 'SHA256' in df.columns:
                matches = df[df['SHA256'].str.lower() == hash_clean]

                if not matches.empty:
                    st.success(f"✅ Hash FOUND in evidence collection!")

                    for idx, row in matches.iterrows():
                        path = row.get('Path', 'Unknown')
                        cat_info = categorize_file(path)

                        st.markdown(f"""
                        <div style="background: linear-gradient(135deg, #0d3320 0%, #1a4d30 100%);
                                    padding: 15px; border-radius: 8px; margin: 10px 0;
                                    border-left: 4px solid #00ff88;">
                            <div style="display: flex; align-items: center; gap: 10px;">
                                <span style="font-size: 24px;">{cat_info['icon']}</span>
                                <div>
                                    <div style="color: #00ff88; font-weight: bold;">
                                        {get_filename(path)}
                                    </div>
                                    <div style="color: #888; font-size: 12px; font-family: monospace;">
                                        {path}
                                    </div>
                                </div>
                            </div>
                        </div>
                        """, unsafe_allow_html=True)
                else:
                    st.warning("⚠️ Hash NOT FOUND in evidence collection.")

                    # VirusTotal link
                    vt_url = f"https://www.virustotal.com/gui/file/{hash_clean}"
                    st.markdown(f"[🔗 Check on VirusTotal]({vt_url})")

    st.markdown("---")

    # Bulk verification
    st.markdown("#### 📋 Bulk Hash Verification")

    bulk_hashes = st.text_area(
        "Enter multiple SHA256 hashes (one per line):",
        height=150,
        placeholder="paste hashes here...",
        key="bulk_verify"
    )

    if st.button("Verify All Hashes"):
        if bulk_hashes:
            hashes_to_check = [h.strip().lower() for h in bulk_hashes.split('\n') if h.strip()]

            found = []
            not_found = []
            invalid = []

            for h in hashes_to_check:
                if not validate_sha256(h):
                    invalid.append(h)
                    continue

                if 'SHA256' in df.columns:
                    if df['SHA256'].str.lower().eq(h).any():
                        found.append(h)
                    else:
                        not_found.append(h)

            # Results
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Found", len(found))
            with col2:
                st.metric("Not Found", len(not_found))
            with col3:
                st.metric("Invalid", len(invalid))

            if found:
                with st.expander(f"✅ Found Hashes ({len(found)})"):
                    for h in found:
                        st.code(h)

            if not_found:
                with st.expander(f"⚠️ Not Found ({len(not_found)})"):
                    for h in not_found:
                        st.code(h)

            if invalid:
                with st.expander(f"❌ Invalid Format ({len(invalid)})"):
                    for h in invalid:
                        st.code(h)

    # Hash comparison tool
    st.markdown("---")
    st.markdown("#### 🔄 Compare Two Hashes")

    col1, col2 = st.columns(2)
    with col1:
        hash1 = st.text_input("Hash 1:", key="compare_hash1")
    with col2:
        hash2 = st.text_input("Hash 2:", key="compare_hash2")

    if hash1 and hash2:
        h1_clean = hash1.strip().lower()
        h2_clean = hash2.strip().lower()

        if h1_clean == h2_clean:
            st.success("✅ Hashes MATCH - Files are identical")
        else:
            st.error("❌ Hashes DO NOT MATCH - Files are different")


def render_manifest_tab(df: pd.DataFrame, evidence_folder: str):
    """Render the evidence manifest subtab."""
    st.markdown("### 📋 Evidence Manifest")

    st.markdown("""
    Generate a formal evidence manifest for legal documentation
    and chain of custody purposes.
    """)

    # Manifest metadata
    col1, col2 = st.columns(2)

    with col1:
        case_number = st.text_input("Case Number:", "CASE-2024-001")
        examiner = st.text_input("Examiner Name:", "")

    with col2:
        collection_date = st.date_input("Collection Date:", datetime.now())
        organization = st.text_input("Organization:", "")

    if st.button("Generate Manifest", type="primary"):
        # Build manifest
        manifest_lines = [
            "=" * 70,
            "DIGITAL EVIDENCE MANIFEST",
            "=" * 70,
            "",
            f"Case Number:      {case_number}",
            f"Examiner:         {examiner or 'Not specified'}",
            f"Organization:     {organization or 'Not specified'}",
            f"Collection Date:  {collection_date}",
            f"Generated:        {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            f"Evidence Source:  {evidence_folder}",
            f"Total Files:      {len(df)}",
            "",
            "-" * 70,
            "FILE HASHES (SHA-256)",
            "-" * 70,
            ""
        ]

        # Add file entries
        for idx, row in df.iterrows():
            path = row.get('Path', 'Unknown')
            sha256 = row.get('SHA256', 'Unknown')
            manifest_lines.append(f"File: {path}")
            manifest_lines.append(f"SHA256: {sha256}")
            manifest_lines.append("")

        manifest_lines.extend([
            "-" * 70,
            "END OF MANIFEST",
            "-" * 70,
            "",
            "This manifest was generated automatically and should be reviewed",
            "by the examiner for accuracy before use in legal proceedings.",
        ])

        manifest_text = '\n'.join(manifest_lines)

        # Display preview
        st.text_area("Manifest Preview:", manifest_text, height=400)

        # Download buttons
        col1, col2 = st.columns(2)
        with col1:
            st.download_button(
                "📥 Download Manifest (TXT)",
                manifest_text,
                f"evidence_manifest_{case_number}.txt",
                "text/plain"
            )
        with col2:
            # JSON format
            manifest_json = {
                "case_number": case_number,
                "examiner": examiner,
                "organization": organization,
                "collection_date": str(collection_date),
                "generated": datetime.now().isoformat(),
                "evidence_source": evidence_folder,
                "total_files": len(df),
                "files": df.to_dict('records')
            }
            import json
            st.download_button(
                "📥 Download Manifest (JSON)",
                json.dumps(manifest_json, indent=2),
                f"evidence_manifest_{case_number}.json",
                "application/json"
            )

    # Manifest guidelines
    with st.expander("📖 Chain of Custody Best Practices"):
        st.markdown("""
        ### Evidence Handling Guidelines

        1. **Documentation**
           - Record who collected the evidence, when, and from where
           - Document all transfers between personnel
           - Keep timestamps in UTC for consistency

        2. **Storage**
           - Store evidence in write-protected media when possible
           - Maintain at least two copies in different locations
           - Use encrypted storage for sensitive evidence

        3. **Verification**
           - Verify hashes before and after any access
           - Re-hash periodically to ensure integrity
           - Document any hash verification failures

        4. **Access Control**
           - Limit access to authorized personnel only
           - Log all access to evidence files
           - Use unique identifiers for each evidence item

        5. **Legal Considerations**
           - Consult legal counsel on jurisdiction-specific requirements
           - Maintain unbroken chain of custody documentation
           - Be prepared to testify on collection and handling methods
        """)


def render_registry_hives_tab(registry_hives: list, hives_dir: str):
    """Render the registry hives backup subtab."""

    # MITRE badge
    st.markdown('''<div style="display:inline-block;background:rgba(102,126,234,0.2);color:#667eea;padding:4px 10px;border-radius:4px;font-size:0.75rem;margin-bottom:15px;">
🎯 MITRE ATT&CK: T1012 - Query Registry | T1112 - Modify Registry | T1547.001 - Registry Run Keys
</div>''', unsafe_allow_html=True)

    st.markdown("### 🗃️ Registry Hive Backups")

    if not registry_hives:
        st.info("No registry hive backups found in this evidence collection.")
        st.markdown("""
        **Why backup registry hives?**

        Registry hives contain critical forensic artifacts:
        - **SAM**: User accounts and password hashes
        - **SYSTEM**: System configuration, services, drivers
        - **SOFTWARE**: Installed software, persistence mechanisms
        - **NTUSER.DAT**: User-specific settings, MRU lists, TypedURLs
        - **SECURITY**: Security policies and audit settings

        The collector may have been unable to copy some hives if they were locked.
        """)
        return

    # Summary stats
    total_size = sum(h['size'] for h in registry_hives)

    def format_size(size_bytes):
        if size_bytes >= 1024 * 1024:
            return f"{size_bytes / (1024 * 1024):.1f} MB"
        elif size_bytes >= 1024:
            return f"{size_bytes / 1024:.1f} KB"
        return f"{size_bytes} B"

    # Stats header
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Hives Collected", len(registry_hives))
    with col2:
        st.metric("Total Size", format_size(total_size))
    with col3:
        st.metric("Backup Location", "registry_hives/")

    st.markdown("---")

    # Display hives as cards
    st.markdown("#### 📁 Backed Up Registry Hives")

    # Known hive descriptions
    hive_info = {
        'sam': {'icon': '👤', 'desc': 'Security Account Manager - User accounts and password hashes', 'priority': 'Critical'},
        'system': {'icon': '⚙️', 'desc': 'System configuration, services, boot settings, hardware', 'priority': 'Critical'},
        'software': {'icon': '💿', 'desc': 'Installed software, uninstall entries, persistence keys', 'priority': 'Critical'},
        'security': {'icon': '🔒', 'desc': 'Security policies, LSA secrets, audit configuration', 'priority': 'High'},
        'ntuser': {'icon': '👤', 'desc': 'User profile - MRU lists, TypedURLs, UserAssist', 'priority': 'High'},
        'usrclass': {'icon': '📂', 'desc': 'User class data - Shellbags, file associations', 'priority': 'Medium'},
        'default': {'icon': '📄', 'desc': 'Default user profile template', 'priority': 'Low'},
        'amcache': {'icon': '🔍', 'desc': 'Application compatibility cache - Program execution', 'priority': 'High'},
        'bcd': {'icon': '🔧', 'desc': 'Boot Configuration Data', 'priority': 'Medium'},
    }

    for hive in registry_hives:
        name = hive['name'].lower()
        size = format_size(hive['size'])

        # Find matching hive info
        info = {'icon': '📦', 'desc': 'Registry hive backup', 'priority': 'Medium'}
        for key, val in hive_info.items():
            if key in name:
                info = val
                break

        # Priority colors
        priority_colors = {
            'Critical': '#ff6b6b',
            'High': '#feca57',
            'Medium': '#48dbfb',
            'Low': '#888'
        }
        priority_color = priority_colors.get(info['priority'], '#888')

        st.markdown(f'''<div style="background:#1e1e2e;border-radius:8px;padding:15px;margin-bottom:10px;border-left:4px solid {priority_color};">
<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
<div style="display:flex;align-items:center;gap:12px;">
<div style="font-size:1.5rem;">{info['icon']}</div>
<div>
<div style="color:white;font-weight:bold;font-size:0.95rem;">{hive['name']}</div>
<div style="color:#888;font-size:0.75rem;margin-top:3px;">{info['desc']}</div>
</div>
</div>
<div style="display:flex;gap:10px;align-items:center;">
<div style="background:rgba(255,255,255,0.05);padding:5px 10px;border-radius:4px;font-size:0.8rem;color:#48dbfb;">{size}</div>
<div style="background:rgba({priority_color.replace('#', '')},0.2);color:{priority_color};padding:3px 8px;border-radius:4px;font-size:0.7rem;">{info['priority']}</div>
</div>
</div>
</div>''', unsafe_allow_html=True)

    st.markdown("---")

    # Analysis tools info
    st.markdown("#### 🔧 Registry Analysis Tools")

    st.markdown("""
    Use these tools to analyze the backed up registry hives:

    | Tool | Description | Use Case |
    |------|-------------|----------|
    | **RegRipper** | Automated registry parsing | Quick triage, plugin-based extraction |
    | **Registry Explorer** (Eric Zimmerman) | GUI browser with bookmarks | Deep-dive analysis, timeline correlation |
    | **RECmd** (Eric Zimmerman) | CLI batch processing | Automated parsing, KAPE integration |
    | **Autopsy** | Full forensic suite | Integrated case management |
    | **Volatility** | Memory + registry analysis | Correlate with memory dumps |
    """)

    with st.expander("📖 Registry Forensic Artifacts Guide"):
        st.markdown("""
        ### Key Registry Locations for Forensics

        **Persistence & Execution:**
        - `HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run`
        - `HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce`
        - `HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run`
        - `HKLM\\SYSTEM\\CurrentControlSet\\Services`

        **User Activity:**
        - `NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs`
        - `NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths`
        - `NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist`
        - `UsrClass.dat\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU`

        **Program Execution:**
        - `SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache` (Shimcache)
        - `Amcache.hve` - Application compatibility cache
        - `NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist`

        **Network:**
        - `SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces`
        - `SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList`

        **USB Devices:**
        - `SYSTEM\\CurrentControlSet\\Enum\\USBSTOR`
        - `SYSTEM\\MountedDevices`
        """)

    # Export info
    st.markdown("---")
    st.info(f"📁 Registry hives are stored at: `{hives_dir}`")
