"""
Centralized evidence data cache for fast dashboard performance.
Loads all evidence files once and stores in session state.
"""
import os
import streamlit as st
from typing import Dict, Any, Optional

from core.data_loader import load_json, load_text_file


# List of all evidence files to preload
EVIDENCE_FILES = [
    # Core artifacts
    ("processes", "processes.json"),
    ("network", "network_connections.json"),
    ("events", "all_events.json"),
    ("recent_files", "recent_files.json"),
    ("dns", "dns_cache.json"),
    ("arp", "arp_table.json"),

    # Persistence
    ("registry", "registry_persistence.json"),
    ("tasks", "scheduled_tasks.json"),
    ("services", "services.json"),
    ("wmi", "wmi_persistence.json"),
    ("startup", "startup_files.json"),

    # Execution
    ("userassist", "userassist.json"),
    ("prefetch", "prefetch.json"),
    ("lnk_files", "lnk_files.json"),
    ("powershell", "powershell_history.json"),
    ("shimcache", "shimcache.json"),

    # Browser
    ("browser_history", "browser_history.json"),
    ("browser_cookies", "browser_cookies.json"),
    ("firefox_history", "firefox_history.json"),
    ("firefox_cookies", "firefox_cookies.json"),
    ("browser_downloads", "browser_downloads.json"),

    # Files
    ("jump_lists", "jump_lists.json"),
    ("shellbags", "shellbags.json"),

    # Network
    ("bits_jobs", "bits_jobs.json"),

    # USB
    ("usb_devices", "usb_devices.json"),
    ("usb_history", "usb_history.json"),

    # Software
    ("installed_software", "installed_software.json"),

    # Hashes
    ("file_hashes", "file_hashes.json"),

    # Audit
    ("audit_log", "audit_log.json"),
]

TEXT_FILES = [
    ("hosts_file", "hosts_file_backup"),
]


def get_cache_key(folder: str) -> str:
    """Generate a unique cache key for the evidence folder."""
    return f"evidence_cache_{os.path.basename(folder)}"


def is_cache_valid(folder: str) -> bool:
    """Check if the cache is valid for the given folder."""
    cache_key = get_cache_key(folder)
    if cache_key not in st.session_state:
        return False
    cached = st.session_state[cache_key]
    return cached.get("folder") == folder and cached.get("loaded", False)


def load_all_evidence(folder: str, force_reload: bool = False) -> Dict[str, Any]:
    """
    Load all evidence files into session state cache.

    Args:
        folder: Path to the evidence folder
        force_reload: Force reload even if cached

    Returns:
        Dictionary with all loaded evidence data
    """
    cache_key = get_cache_key(folder)

    # Return cached data if valid
    if not force_reload and is_cache_valid(folder):
        return st.session_state[cache_key]["data"]

    # Load all evidence files
    data = {}

    for key, filename in EVIDENCE_FILES:
        data[key] = load_json(folder, filename)

    for key, filename in TEXT_FILES:
        data[key] = load_text_file(folder, filename)

    # Check for registry hives directory
    hives_dir = os.path.join(folder, "registry_hives")
    registry_hives = []
    if os.path.exists(hives_dir):
        try:
            for f in os.listdir(hives_dir):
                fpath = os.path.join(hives_dir, f)
                if os.path.isfile(fpath):
                    registry_hives.append({
                        'name': f,
                        'path': fpath,
                        'size': os.path.getsize(fpath)
                    })
        except Exception:
            pass
    data["registry_hives"] = registry_hives
    data["registry_hives_dir"] = hives_dir

    # Store in session state
    st.session_state[cache_key] = {
        "folder": folder,
        "loaded": True,
        "data": data
    }

    return data


def get_evidence(folder: str, key: str) -> Optional[Any]:
    """
    Get a specific evidence type from the cache.

    Args:
        folder: Path to the evidence folder
        key: Evidence key (e.g., 'processes', 'network')

    Returns:
        Evidence data or None
    """
    cache_key = get_cache_key(folder)

    if cache_key not in st.session_state:
        load_all_evidence(folder)

    cached = st.session_state.get(cache_key, {})
    data = cached.get("data", {})
    return data.get(key)


def clear_cache(folder: str = None):
    """Clear the evidence cache."""
    if folder:
        cache_key = get_cache_key(folder)
        if cache_key in st.session_state:
            del st.session_state[cache_key]
    else:
        # Clear all evidence caches
        keys_to_delete = [k for k in st.session_state.keys() if k.startswith("evidence_cache_")]
        for key in keys_to_delete:
            del st.session_state[key]
