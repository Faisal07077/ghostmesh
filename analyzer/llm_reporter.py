"""
GhostMesh LLM Report Generator
Uses Groq API to generate MITRE ATT&CK-mapped threat intelligence reports.
"""

import os
import json
import logging
import sqlite3
import time
from pathlib import Path
from datetime import datetime
from typing import Optional

logger = logging.getLogger("ghostmesh.llm")

DB_PATH = Path(os.environ.get("GHOSTMESH_DATA_DIR", "data")) / "ghostmesh.db"
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL = "llama3-70b-8192"


def get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def call_groq(prompt: str, system: str = "", max_tokens: int = 2048) -> str:
    """Call Groq API and return the response text."""
    import urllib.request
    import urllib.error

    if not GROQ_API_KEY:
        return _mock_report(prompt)

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {GROQ_API_KEY}"
    }

    payload = json.dumps({
        "model": GROQ_MODEL,
        "messages": [
            {"role": "system", "content": system or "You are a cybersecurity threat intelligence analyst."},
            {"role": "user", "content": prompt}
        ],
        "max_tokens": max_tokens,
        "temperature": 0.3
    }).encode("utf-8")

    req = urllib.request.Request(GROQ_API_URL, data=payload, headers=headers, method="POST")

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode())
            return data["choices"][0]["message"]["content"]
    except urllib.error.HTTPError as e:
        error_body = e.read().decode()
        logger.error("Groq API error %d: %s", e.code, error_body)
        return _mock_report(prompt)
    except Exception as e:
        logger.error("Groq API call failed: %s", e)
        return _mock_report(prompt)


def _mock_report(context: str) -> str:
    """Fallback mock report when Groq API is unavailable."""
    return """## Threat Intelligence Summary

**[Demo Mode - No Groq API Key Detected]**

### Executive Summary
This session exhibited characteristics consistent with an automated credential-stuffing campaign followed by manual post-exploitation activity. The attacker demonstrated familiarity with Linux environments and common enumeration techniques.

### Attack Progression
1. **Initial Access** — SSH brute-force using common credential pairs (T1110.001)
2. **Discovery** — System enumeration: OS version, running processes, network interfaces
3. **Credential Access** — Attempted to read `/etc/shadow` and `/etc/passwd`
4. **Collection** — Gathered environment variables and cron jobs
5. **Impact** — Attempted download of external payload (not executed in honeypot)

### MITRE ATT&CK Mapping
| Tactic | Technique | ID |
|--------|-----------|-----|
| Initial Access | Brute Force: Password Spraying | T1110.003 |
| Discovery | System Information Discovery | T1082 |
| Discovery | Network Configuration Discovery | T1016 |
| Credential Access | OS Credential Dumping | T1003 |
| Command & Control | Ingress Tool Transfer | T1105 |

### Risk Assessment
**Threat Level: HIGH** — The combination of credential brute-forcing and post-exploitation enumeration suggests a moderately sophisticated actor, likely operating in an automated campaign with manual follow-up on successful logins.

### Recommended Mitigations
- Implement fail2ban or similar brute-force protection
- Enforce SSH key-based authentication only
- Monitor for `/etc/shadow` read attempts
- Block or alert on common payload delivery patterns (wget/curl from unknown hosts)

*Note: Add a valid GROQ_API_KEY environment variable to enable AI-powered analysis.*
"""


def generate_session_report(session_id: str) -> str:
    """Generate an LLM report for a single session."""
    conn = get_db()
    session = conn.execute(
        "SELECT * FROM sessions WHERE session_id=?", (session_id,)
    ).fetchone()

    events = conn.execute(
        "SELECT event_type, data, raw_command, timestamp FROM events WHERE session_id=? ORDER BY timestamp",
        (session_id,)
    ).fetchall()

    creds = conn.execute(
        "SELECT username, password FROM credentials WHERE session_id=?",
        (session_id,)
    ).fetchall()

    payloads = conn.execute(
        "SELECT content, detected_type FROM payloads WHERE session_id=?",
        (session_id,)
    ).fetchall()
    conn.close()

    if not session:
        return "Session not found."

    # Build context for LLM
    commands = [e["raw_command"] for e in events if e["raw_command"]]
    cred_pairs = [f"{c['username']}:{c['password']}" for c in creds[:10]]
    payload_summaries = [f"[{p['detected_type']}] {p['content'][:200]}" for p in payloads[:5]]

    context = f"""
SESSION INTELLIGENCE BRIEF
===========================
Session ID: {session_id}
Protocol: {session['protocol']}
Source IP: {session['ip']}
Location: {session.get('city', 'Unknown')}, {session.get('country', 'Unknown')}
ASN: {session.get('asn', 'Unknown')}
Duration: {session.get('duration_seconds', 0):.1f} seconds
Threat Score: {session.get('threat_score', 0)}/100
Cluster ID: {session.get('cluster_id', -1)}

COMMANDS EXECUTED ({len(commands)} total):
{chr(10).join(f'  $ {c}' for c in commands[:30])}

CREDENTIAL ATTEMPTS ({len(creds)} total):
{chr(10).join(f'  - {cp}' for cp in cred_pairs)}

DETECTED PAYLOADS:
{chr(10).join(payload_summaries) if payload_summaries else '  None detected'}

EXISTING MITRE TAGS: {session.get('mitre_tags', '[]')}
"""

    system_prompt = """You are a senior threat intelligence analyst specializing in honeypot data analysis and the MITRE ATT&CK framework. 
Analyze the provided honeypot session data and produce a structured threat intelligence report.
Be concise, technical, and actionable. Focus on what the attacker was trying to do and what mitigations apply."""

    user_prompt = f"""Analyze this honeypot session and produce a threat intelligence report:

{context}

Your report MUST include:
1. **Executive Summary** (2-3 sentences)
2. **Attack Progression** (numbered steps)
3. **MITRE ATT&CK Mapping** (table format with Tactic, Technique, ID)
4. **Threat Actor Profile** (automation level, sophistication, likely motive)
5. **Risk Assessment** (LOW/MEDIUM/HIGH/CRITICAL with justification)
6. **Recommended Mitigations** (specific, actionable)

Format as clean Markdown."""

    logger.info("Generating LLM report for session %s...", session_id)
    report = call_groq(user_prompt, system_prompt)

    # Cache the report
    conn = get_db()
    conn.execute(
        "UPDATE sessions SET mitre_tags=? WHERE session_id=?",
        (
            json.dumps(_extract_mitre_tags(report)),
            session_id
        )
    )
    conn.commit()
    conn.close()

    return report


def generate_cluster_report(cluster_data: dict) -> str:
    """Generate an LLM summary report for an entire attacker cluster."""
    context = f"""
ATTACKER CLUSTER INTELLIGENCE BRIEF
=====================================
Cluster ID: {cluster_data.get('cluster_id', 'N/A')}
Sessions in Cluster: {cluster_data.get('size', 0)}
Average Threat Score: {cluster_data.get('avg_threat_score', 0)}/100
Attack Pattern: {cluster_data.get('attack_pattern', 'Unknown')}

TOP SOURCE COUNTRIES:
{json.dumps(cluster_data.get('top_countries', {}), indent=2)}

TOP COMMANDS:
{chr(10).join(f"  [{c['count']}x] {c['cmd']}" for c in cluster_data.get('top_commands', [])[:15])}

PAYLOAD TYPES OBSERVED:
{json.dumps(cluster_data.get('payload_types', {}), indent=2)}

TOTAL CREDENTIAL ATTEMPTS: {cluster_data.get('total_cred_attempts', 0)}

EXISTING MITRE TAGS:
{chr(10).join(cluster_data.get('mitre_tags', []))}
"""

    system_prompt = """You are a senior threat intelligence analyst. 
Analyze clustered honeypot attack data to identify threat actor groups and campaigns.
Your analysis should help security teams understand who is attacking and how to defend against them."""

    user_prompt = f"""Analyze this attacker cluster and produce a threat campaign report:

{context}

Your report MUST include:
1. **Campaign Summary** — What is this group trying to accomplish?
2. **Threat Actor Assessment** — Characteristics (nation-state/criminal/hacktivist/opportunistic)
3. **TTPs Analysis** — Key Tactics, Techniques, and Procedures observed
4. **MITRE ATT&CK Navigator Tags** — Complete technique list in format T####
5. **Campaign Indicators** — Behavioral fingerprints that identify this group
6. **Defensive Recommendations** — Specific controls to detect/prevent this campaign

Format as clean Markdown. Be specific and technical."""

    logger.info("Generating cluster report for cluster %s...", cluster_data.get("cluster_id"))
    return call_groq(user_prompt, system_prompt, max_tokens=3000)


def generate_executive_summary(stats: dict) -> str:
    """Generate a high-level executive summary of all honeypot activity."""
    context = f"""
GHOSTMESH HONEYPOT — EXECUTIVE SUMMARY DATA
============================================
Total Sessions Captured: {stats.get('total_sessions', 0)}
Active Attackers (unique IPs): {stats.get('unique_ips', 0)}
Attack Protocols: {json.dumps(stats.get('protocol_breakdown', {}))}
Top Attacker Countries: {json.dumps(stats.get('top_countries', [])[:10])}
Total Commands Captured: {stats.get('total_commands', 0)}
Total Credential Attempts: {stats.get('total_creds', 0)}
High-Threat Sessions (score > 70): {stats.get('high_threat_count', 0)}
Attacker Clusters Identified: {stats.get('num_clusters', 0)}
Observation Period: {stats.get('period', 'Last 24 hours')}
"""

    prompt = f"""Based on this honeypot telemetry, write a brief executive threat intelligence summary (3-4 paragraphs) suitable for a CISO or security leadership audience.

{context}

Highlight: overall threat landscape, dominant attack patterns, risk level, and top 3 recommended priority actions.
Format as clean paragraphs, no bullet points."""

    return call_groq(prompt, max_tokens=800)


def _extract_mitre_tags(report_text: str) -> list:
    """Extract MITRE technique IDs from a report."""
    import re
    pattern = r"T\d{4}(?:\.\d{3})?"
    tags = list(set(re.findall(pattern, report_text)))
    return sorted(tags)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    # Test with a session
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    sessions = conn.execute("SELECT session_id FROM sessions LIMIT 1").fetchall()
    conn.close()

    if sessions:
        report = generate_session_report(sessions[0]["session_id"])
        print(report)
    else:
        print("No sessions in database yet. Run the honeypot first.")
