import os
"""
GhostMesh Dashboard
Streamlit-based threat intelligence dashboard.
"""

import streamlit as st
import sqlite3
import json
import pandas as pd
import time
import sys
from pathlib import Path
from datetime import datetime, timedelta

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from analyzer.clustering import run_clustering, get_session_analysis
from analyzer.llm_reporter import generate_session_report, generate_cluster_report, generate_executive_summary
from geoip.enricher import enrich_all_sessions, get_country_stats

DB_PATH = Path(os.environ.get("GHOSTMESH_DATA_DIR", "data")) / "ghostmesh.db"

st.set_page_config(
    page_title="GhostMesh — Threat Intelligence",
    page_icon="👻",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─── Custom CSS ──────────────────────────────────────────────────────────────
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Rajdhani:wght@400;600;700&display=swap');

    .stApp { background-color: #0a0e1a; color: #e0e6f0; }

    h1, h2, h3 { font-family: 'Rajdhani', sans-serif !important; letter-spacing: 2px; }

    .metric-card {
        background: linear-gradient(135deg, #0f1729 0%, #1a2340 100%);
        border: 1px solid #1e3a5f;
        border-radius: 8px;
        padding: 16px 20px;
        text-align: center;
        box-shadow: 0 0 20px rgba(30, 100, 200, 0.1);
    }
    .metric-value {
        font-family: 'JetBrains Mono', monospace;
        font-size: 2.2em;
        font-weight: 700;
        color: #4fc3f7;
        line-height: 1;
    }
    .metric-label {
        font-family: 'Rajdhani', sans-serif;
        font-size: 0.85em;
        color: #7ca0c0;
        text-transform: uppercase;
        letter-spacing: 1.5px;
        margin-top: 4px;
    }
    .threat-critical { color: #ff4444 !important; }
    .threat-high { color: #ff8800 !important; }
    .threat-medium { color: #ffcc00 !important; }
    .threat-low { color: #44ff88 !important; }

    .session-row {
        background: #0f1729;
        border: 1px solid #1e3a5f;
        border-radius: 6px;
        padding: 10px 14px;
        margin: 4px 0;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.85em;
    }
    .tag-mitre {
        display: inline-block;
        background: #1a2f50;
        border: 1px solid #2a4f80;
        border-radius: 4px;
        padding: 2px 8px;
        margin: 2px;
        font-size: 0.78em;
        color: #4fc3f7;
        font-family: 'JetBrains Mono', monospace;
    }
    .protocol-ssh { color: #4fc3f7; }
    .protocol-ftp { color: #a5d6a7; }
    .protocol-http { color: #ffcc80; }

    .sidebar-title {
        font-family: 'Rajdhani', sans-serif;
        font-size: 1.6em;
        font-weight: 700;
        color: #4fc3f7;
        letter-spacing: 3px;
        text-align: center;
        padding: 10px 0;
    }
    div[data-testid="stSidebar"] {
        background: #080c18 !important;
        border-right: 1px solid #1e3a5f;
    }
    .stButton > button {
        background: linear-gradient(135deg, #1a3a6a 0%, #0d2244 100%);
        color: #4fc3f7;
        border: 1px solid #2a5a9a;
        border-radius: 6px;
        font-family: 'Rajdhani', sans-serif;
        font-weight: 600;
        letter-spacing: 1px;
        transition: all 0.2s;
    }
    .stButton > button:hover {
        background: linear-gradient(135deg, #2a4a8a 0%, #1a3264 100%);
        border-color: #4fc3f7;
        box-shadow: 0 0 12px rgba(79, 195, 247, 0.3);
    }
    .report-box {
        background: #0c1220;
        border: 1px solid #1e3a5f;
        border-radius: 8px;
        padding: 20px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.82em;
        line-height: 1.6;
        max-height: 600px;
        overflow-y: auto;
    }
    .stDataFrame { background: #0f1729 !important; }
    .stSelectbox > div { background: #0f1729 !important; }
    .live-indicator {
        display: inline-block;
        width: 8px; height: 8px;
        background: #44ff88;
        border-radius: 50%;
        animation: pulse 1.5s infinite;
        margin-right: 6px;
    }
    @keyframes pulse {
        0%, 100% { opacity: 1; box-shadow: 0 0 6px #44ff88; }
        50% { opacity: 0.4; box-shadow: none; }
    }
    .attack-map-placeholder {
        background: linear-gradient(135deg, #0a1628 0%, #0d1e38 100%);
        border: 1px solid #1e3a5f;
        border-radius: 8px;
        padding: 30px;
        text-align: center;
        color: #4fc3f7;
        font-family: 'Rajdhani', sans-serif;
        font-size: 1.1em;
    }
    .stTabs [data-baseweb="tab"] {
        font-family: 'Rajdhani', sans-serif;
        font-weight: 600;
        letter-spacing: 1px;
        color: #7ca0c0;
    }
    .stTabs [aria-selected="true"] {
        color: #4fc3f7 !important;
    }
</style>
""", unsafe_allow_html=True)


# ─── DB Helpers ──────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def get_stats():
    if not DB_PATH.exists():
        return {}
    try:
        conn = get_db()
        total = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        unique_ips = conn.execute("SELECT COUNT(DISTINCT ip) FROM sessions").fetchone()[0]
        total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        total_creds = conn.execute("SELECT COUNT(*) FROM credentials").fetchone()[0]
        total_payloads = conn.execute("SELECT COUNT(*) FROM payloads").fetchone()[0]
        high_threat = conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE threat_score >= 70"
        ).fetchone()[0]
        protocols = conn.execute(
            "SELECT protocol, COUNT(*) as c FROM sessions GROUP BY protocol"
        ).fetchall()
        clusters = conn.execute(
            "SELECT COUNT(DISTINCT cluster_id) FROM sessions WHERE cluster_id >= 0"
        ).fetchone()[0]
        top_countries = conn.execute(
            "SELECT country, COUNT(*) as c FROM sessions WHERE country IS NOT NULL GROUP BY country ORDER BY c DESC LIMIT 5"
        ).fetchall()
        conn.close()
        return {
            "total_sessions": total,
            "unique_ips": unique_ips,
            "total_events": total_events,
            "total_creds": total_creds,
            "total_payloads": total_payloads,
            "high_threat_count": high_threat,
            "protocol_breakdown": {r["protocol"]: r["c"] for r in protocols},
            "num_clusters": clusters,
            "top_countries": [{"country": r["country"], "count": r["c"]} for r in top_countries if r["country"]],
        }
    except Exception:
        return {}


def get_recent_sessions(limit=50):
    if not DB_PATH.exists():
        return []
    try:
        conn = get_db()
        rows = conn.execute(
            """SELECT session_id, ip, port, protocol, started_at, duration_seconds,
                      country, threat_score, cluster_id, mitre_tags
               FROM sessions
               ORDER BY started_at DESC
               LIMIT ?""",
            (limit,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def get_all_events():
    if not DB_PATH.exists():
        return []
    try:
        conn = get_db()
        rows = conn.execute(
            """SELECT e.event_type, e.timestamp, e.raw_command, e.data,
                      s.ip, s.protocol, s.country
               FROM events e
               JOIN sessions s ON e.session_id = s.session_id
               ORDER BY e.timestamp DESC
               LIMIT 500"""
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def get_top_credentials():
    if not DB_PATH.exists():
        return []
    try:
        conn = get_db()
        rows = conn.execute(
            """SELECT username, password, COUNT(*) as attempts
               FROM credentials
               GROUP BY username, password
               ORDER BY attempts DESC
               LIMIT 30"""
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def get_cluster_data():
    if not DB_PATH.exists():
        return []
    try:
        conn = get_db()
        rows = conn.execute(
            """SELECT cluster_id,
                      COUNT(*) as size,
                      AVG(threat_score) as avg_threat,
                      GROUP_CONCAT(DISTINCT country) as countries,
                      GROUP_CONCAT(DISTINCT protocol) as protocols,
                      GROUP_CONCAT(DISTINCT ip) as ips
               FROM sessions
               WHERE cluster_id >= 0
               GROUP BY cluster_id
               ORDER BY avg_threat DESC"""
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def get_timeline_data():
    if not DB_PATH.exists():
        return []
    try:
        conn = get_db()
        rows = conn.execute(
            """SELECT strftime('%Y-%m-%d %H:00:00', started_at) as hour,
                      protocol,
                      COUNT(*) as count
               FROM sessions
               GROUP BY hour, protocol
               ORDER BY hour"""
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def get_payload_stats():
    if not DB_PATH.exists():
        return []
    try:
        conn = get_db()
        rows = conn.execute(
            """SELECT detected_type, COUNT(*) as count
               FROM payloads
               GROUP BY detected_type
               ORDER BY count DESC"""
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


# ─── Sidebar ─────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown('<div class="sidebar-title">👻 GHOSTMESH</div>', unsafe_allow_html=True)
    st.markdown("---")
    st.markdown(
        '<span class="live-indicator"></span><span style="font-family:Rajdhani;color:#7ca0c0;font-size:0.9em;">HONEYPOT ACTIVE</span>',
        unsafe_allow_html=True
    )
    st.markdown("---")

    page = st.radio(
        "Navigation",
        ["📊 Overview", "🔴 Live Feed", "🧬 Clusters", "🔑 Credentials", "⚠️ Payloads", "🤖 AI Reports"],
        label_visibility="collapsed"
    )

    st.markdown("---")

    col1, col2 = st.columns(2)
    with col1:
        if st.button("⟳ Enrich GeoIP", use_container_width=True):
            with st.spinner("Enriching..."):
                n = enrich_all_sessions()
                st.success(f"Updated {n} sessions")

    with col2:
        if st.button("🧬 Re-cluster", use_container_width=True):
            with st.spinner("Clustering..."):
                result = run_clustering()
                st.success(f"{result['num_clusters']} clusters")

    st.markdown("---")
    st.markdown(
        '<div style="font-family:JetBrains Mono;font-size:0.7em;color:#3a5a7a;text-align:center;">'
        f'v1.0 · {datetime.utcnow().strftime("%Y-%m-%d %H:%M")} UTC</div>',
        unsafe_allow_html=True
    )

# ─── Auto-refresh placeholder ────────────────────────────────────────────────
stats = get_stats()

# ─── PAGE: Overview ──────────────────────────────────────────────────────────
if page == "📊 Overview":
    st.markdown("# 📊 Threat Dashboard")

    # KPI Cards
    cols = st.columns(6)
    kpis = [
        ("SESSIONS", stats.get("total_sessions", 0), None),
        ("UNIQUE IPs", stats.get("unique_ips", 0), None),
        ("EVENTS", stats.get("total_events", 0), None),
        ("CRED ATTEMPTS", stats.get("total_creds", 0), None),
        ("HIGH THREAT", stats.get("high_threat_count", 0), "threat-high"),
        ("CLUSTERS", stats.get("num_clusters", 0), None),
    ]
    for col, (label, value, cls) in zip(cols, kpis):
        color_class = cls or ""
        col.markdown(
            f'<div class="metric-card"><div class="metric-value {color_class}">{value:,}</div>'
            f'<div class="metric-label">{label}</div></div>',
            unsafe_allow_html=True
        )

    st.markdown("<br>", unsafe_allow_html=True)

    # Protocol breakdown + Country stats
    col1, col2, col3 = st.columns([1, 1, 2])

    with col1:
        st.markdown("### Protocol Breakdown")
        proto = stats.get("protocol_breakdown", {})
        if proto:
            df_proto = pd.DataFrame(
                [{"Protocol": k, "Sessions": v} for k, v in proto.items()]
            )
            st.dataframe(df_proto, use_container_width=True, hide_index=True)
        else:
            st.info("No data yet")

    with col2:
        st.markdown("### Top Countries")
        countries = stats.get("top_countries", [])
        if countries:
            df_countries = pd.DataFrame(countries)
            df_countries.columns = ["Country", "Sessions"]
            st.dataframe(df_countries, use_container_width=True, hide_index=True)
        else:
            st.info("No data yet")

    with col3:
        st.markdown("### Payload Type Distribution")
        payloads = get_payload_stats()
        if payloads:
            df_p = pd.DataFrame(payloads)
            df_p.columns = ["Type", "Count"]
            st.bar_chart(df_p.set_index("Type"))
        else:
            st.info("No payloads captured yet")

    # Timeline
    st.markdown("### Session Timeline")
    timeline = get_timeline_data()
    if timeline:
        df_t = pd.DataFrame(timeline)
        df_t["hour"] = pd.to_datetime(df_t["hour"])
        df_t_pivot = df_t.pivot_table(index="hour", columns="protocol", values="count", fill_value=0)
        st.line_chart(df_t_pivot)
    else:
        st.info("No timeline data yet — sessions will appear here after the honeypot captures traffic.")

    # Recent sessions table
    st.markdown("### Recent Sessions")
    sessions = get_recent_sessions(20)
    if sessions:
        rows = []
        for s in sessions:
            mitre_tags = json.loads(s.get("mitre_tags") or "[]")
            score = s.get("threat_score", 0) or 0
            rows.append({
                "Time": s["started_at"][:19] if s["started_at"] else "",
                "IP": s["ip"],
                "Protocol": s["protocol"],
                "Country": s.get("country") or "?",
                "Duration(s)": round(s.get("duration_seconds") or 0, 1),
                "Threat Score": f"{score:.0f}",
                "Cluster": s.get("cluster_id", -1),
                "MITRE Tags": len(mitre_tags),
            })
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.markdown(
            '<div class="attack-map-placeholder">'
            '🎯 No sessions captured yet<br>'
            '<span style="font-size:0.8em;opacity:0.6">Start the honeypot and connect to SSH:2222, FTP:2121, or HTTP:8080</span>'
            '</div>',
            unsafe_allow_html=True
        )

# ─── PAGE: Live Feed ─────────────────────────────────────────────────────────
elif page == "🔴 Live Feed":
    st.markdown("# 🔴 Live Event Feed")

    auto_refresh = st.checkbox("Auto-refresh (5s)", value=False)

    events = get_all_events()
    if events:
        for e in events[:100]:
            proto_color = {
                "SSH": "#4fc3f7", "FTP": "#a5d6a7", "HTTP": "#ffcc80"
            }.get(e.get("protocol", ""), "#7ca0c0")

            data_str = ""
            if e.get("raw_command"):
                data_str = f'<span style="color:#a5d6a7"> $ {e["raw_command"][:80]}</span>'
            elif e.get("data"):
                try:
                    d = json.loads(e["data"])
                    data_str = f'<span style="color:#7ca0c0"> {str(d)[:80]}</span>'
                except Exception:
                    pass

            st.markdown(
                f'<div class="session-row">'
                f'<span style="color:#3a5a7a">{e["timestamp"][:19]}</span> '
                f'<span style="color:{proto_color};font-weight:700">[{e.get("protocol","?")}]</span> '
                f'<span style="color:#e0e6f0">{e["ip"]}</span> '
                f'<span style="color:#5a7aa0">{e.get("country","?")}</span> '
                f'<span style="color:#ffcc80">{e["event_type"]}</span>'
                f'{data_str}'
                f'</div>',
                unsafe_allow_html=True
            )
    else:
        st.info("Waiting for attacker events... Honeypot is listening on SSH:2222, FTP:2121, HTTP:8080")

    if auto_refresh:
        time.sleep(5)
        st.rerun()

# ─── PAGE: Clusters ──────────────────────────────────────────────────────────
elif page == "🧬 Clusters":
    st.markdown("# 🧬 Behavioral Clusters")
    st.caption("TF-IDF + DBSCAN fingerprinting of attacker behavior")

    if st.button("🔄 Run Clustering Now"):
        with st.spinner("Vectorizing sessions and running DBSCAN..."):
            result = run_clustering()
        st.success(f"Found {result['num_clusters']} clusters from {result['total']} sessions ({result['noise']} noise)")
        st.rerun()

    clusters = get_cluster_data()

    if clusters:
        for c in clusters:
            score = c.get("avg_threat", 0) or 0
            if score >= 70:
                badge_color = "#ff4444"
                badge_label = "CRITICAL"
            elif score >= 50:
                badge_color = "#ff8800"
                badge_label = "HIGH"
            elif score >= 25:
                badge_color = "#ffcc00"
                badge_label = "MEDIUM"
            else:
                badge_color = "#44ff88"
                badge_label = "LOW"

            with st.expander(
                f"Cluster #{c['cluster_id']} — {c['size']} sessions — "
                f"Avg Threat: {score:.0f}/100 [{badge_label}]"
            ):
                col1, col2 = st.columns(2)
                with col1:
                    st.markdown(f"**Sessions:** {c['size']}")
                    st.markdown(f"**Avg Threat Score:** {score:.1f}/100")
                    st.markdown(f"**Protocols:** {c.get('protocols', 'N/A')}")
                    countries = (c.get("countries") or "").split(",")[:5]
                    st.markdown(f"**Countries:** {', '.join(countries)}")
                with col2:
                    ips = (c.get("ips") or "").split(",")[:10]
                    st.markdown(f"**Sample IPs:**")
                    for ip in ips:
                        if ip.strip():
                            st.code(ip.strip(), language=None)

                if st.button(f"🤖 Generate AI Report for Cluster #{c['cluster_id']}", key=f"cluster_report_{c['cluster_id']}"):
                    cluster_detail = {
                        "cluster_id": c["cluster_id"],
                        "size": c["size"],
                        "avg_threat_score": score,
                        "attack_pattern": "Credential Brute Force",
                        "top_countries": {},
                        "top_commands": [],
                        "payload_types": {},
                        "total_cred_attempts": 0,
                        "mitre_tags": []
                    }
                    with st.spinner("Generating LLM threat intelligence report..."):
                        report = generate_cluster_report(cluster_detail)
                    st.markdown('<div class="report-box">', unsafe_allow_html=True)
                    st.markdown(report)
                    st.markdown('</div>', unsafe_allow_html=True)
    else:
        st.info("No clusters yet. Run clustering after capturing some sessions.")
        st.markdown("""
        **How clustering works:**
        1. Session commands are tokenized and vectorized with TF-IDF
        2. Numeric behavioral features (recon/persistence/lateral/download scores) are appended
        3. DBSCAN groups sessions with similar command patterns and behaviors
        4. Clusters represent distinct attacker groups or automated campaigns
        """)

# ─── PAGE: Credentials ───────────────────────────────────────────────────────
elif page == "🔑 Credentials":
    st.markdown("# 🔑 Credential Intelligence")
    st.caption("Usernames and passwords attempted by attackers")

    creds = get_top_credentials()
    if creds:
        df = pd.DataFrame(creds)
        df.columns = ["Username", "Password", "Attempts"]
        df = df.sort_values("Attempts", ascending=False)

        col1, col2 = st.columns(2)
        with col1:
            st.markdown("### Top Username/Password Pairs")
            st.dataframe(df.head(20), use_container_width=True, hide_index=True)

        with col2:
            st.markdown("### Top Usernames")
            top_users = df.groupby("Username")["Attempts"].sum().sort_values(ascending=False).head(15)
            st.bar_chart(top_users)

        st.markdown("### Top Passwords")
        top_passwords = df.groupby("Password")["Attempts"].sum().sort_values(ascending=False).head(15)
        st.bar_chart(top_passwords)
    else:
        st.info("No credentials captured yet. Attackers' login attempts will appear here.")

# ─── PAGE: Payloads ───────────────────────────────────────────────────────────
elif page == "⚠️ Payloads":
    st.markdown("# ⚠️ Captured Payloads")

    if not DB_PATH.exists():
        st.info("No data yet.")
    else:
        conn = get_db()
        payloads = conn.execute(
            """SELECT p.session_id, p.content, p.hash, p.detected_type, p.timestamp,
                      s.ip, s.country, s.protocol
               FROM payloads p
               JOIN sessions s ON p.session_id = s.session_id
               ORDER BY p.timestamp DESC
               LIMIT 100"""
        ).fetchall()
        conn.close()

        if payloads:
            type_filter = st.selectbox(
                "Filter by type",
                ["All", "dropper", "reverse_shell", "recon", "destructive", "persistence", "unknown"]
            )

            for p in payloads:
                if type_filter != "All" and p["detected_type"] != type_filter:
                    continue

                color = {
                    "dropper": "#ff8800",
                    "reverse_shell": "#ff4444",
                    "recon": "#4fc3f7",
                    "destructive": "#ff0000",
                    "persistence": "#aa44ff",
                }.get(p["detected_type"], "#7ca0c0")

                with st.expander(
                    f"[{p['detected_type'].upper()}] {p['ip']} ({p.get('country','?')}) — {p['timestamp'][:19]}"
                ):
                    st.markdown(
                        f'<span style="color:{color};font-family:JetBrains Mono;font-size:0.85em">'
                        f'Type: {p["detected_type"]}</span><br>'
                        f'<span style="color:#7ca0c0;font-size:0.75em">SHA256: {p["hash"]}</span>',
                        unsafe_allow_html=True
                    )
                    st.code(p["content"][:1000], language="bash")
        else:
            st.info("No payloads captured yet.")

# ─── PAGE: AI Reports ────────────────────────────────────────────────────────
elif page == "🤖 AI Reports":
    st.markdown("# 🤖 AI-Powered Threat Intelligence")
    st.caption("LLM-generated MITRE ATT&CK reports via Groq API")

    tab1, tab2 = st.tabs(["📋 Session Report", "🌐 Executive Summary"])

    with tab1:
        sessions = get_recent_sessions(100)
        if sessions:
            session_options = {
                f"{s['ip']} [{s['protocol']}] {s['started_at'][:16]} — Score:{s.get('threat_score',0):.0f}": s["session_id"]
                for s in sessions
            }
            selected = st.selectbox("Select session for analysis", list(session_options.keys()))
            session_id = session_options[selected]

            if st.button("🚀 Generate MITRE ATT&CK Report", use_container_width=True):
                with st.spinner("Analyzing session with LLM..."):
                    report = generate_session_report(session_id)
                st.markdown("---")
                st.markdown(report)

                # Show raw features
                with st.expander("🔬 Raw Session Features"):
                    features = get_session_analysis(session_id)
                    st.json({k: v for k, v in features.items()
                             if k not in ["command_text", "username_text"]})
        else:
            st.info("No sessions available for analysis yet.")

    with tab2:
        if st.button("🌐 Generate Executive Summary", use_container_width=True):
            with st.spinner("Generating executive threat summary..."):
                summary = generate_executive_summary(stats)
            st.markdown("---")
            st.markdown(summary)
        else:
            st.info("Click to generate an AI-powered executive summary of all honeypot activity.")
