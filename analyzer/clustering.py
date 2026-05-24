import os
"""
GhostMesh Behavioral Clustering Engine
Fingerprints threat actors using TF-IDF vectorization + DBSCAN clustering.
"""

import sqlite3
import logging
import json
import numpy as np
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Optional
from collections import Counter

logger = logging.getLogger("ghostmesh.analyzer")

DB_PATH = Path(os.environ.get("GHOSTMESH_DATA_DIR", "data")) / "ghostmesh.db"


def get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


# ─── Feature Extraction ──────────────────────────────────────────────────────

def extract_session_features(session_id: str) -> dict:
    """Extract behavioral features from a session."""
    conn = get_db()

    events = conn.execute(
        "SELECT event_type, data, raw_command FROM events WHERE session_id=? ORDER BY timestamp",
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

    session = conn.execute(
        "SELECT * FROM sessions WHERE session_id=?",
        (session_id,)
    ).fetchone()
    conn.close()

    if not session:
        return {}

    commands = [e["raw_command"] for e in events if e["raw_command"]]
    event_types = [e["event_type"] for e in events]
    payload_types = [p["detected_type"] for p in payloads]
    usernames = [c["username"] for c in creds if c["username"]]
    passwords = [c["password"] for c in creds if c["password"]]

    # Build text corpus for TF-IDF
    command_text = " ".join(commands)
    username_text = " ".join(usernames)

    # Categorize commands
    recon_cmds = sum(1 for c in commands if any(
        k in c.lower() for k in ["whoami", "id", "uname", "hostname", "ifconfig", "ip a", "netstat", "ps ", "cat /etc"]
    ))
    lateral_cmds = sum(1 for c in commands if any(
        k in c.lower() for k in ["ssh ", "scp ", "rsync", "pscp", "plink"]
    ))
    persistence_cmds = sum(1 for c in commands if any(
        k in c.lower() for k in ["crontab", "systemctl", "service ", "rc.local", ".bashrc", ".profile"]
    ))
    download_cmds = sum(1 for c in commands if any(
        k in c.lower() for k in ["wget", "curl", "tftp", "ftp "]
    ))
    crypto_cmds = sum(1 for c in commands if any(
        k in c.lower() for k in ["xmrig", "minerd", "cryptonight", "monero", "mining"]
    ))

    return {
        "session_id": session_id,
        "protocol": session["protocol"],
        "ip": session["ip"],
        "country": session["country"] or "Unknown",
        "duration": session["duration_seconds"] or 0,
        "num_commands": len(commands),
        "num_events": len(event_types),
        "num_cred_attempts": len(creds),
        "num_payloads": len(payloads),
        "recon_score": recon_cmds,
        "lateral_score": lateral_cmds,
        "persistence_score": persistence_cmds,
        "download_score": download_cmds,
        "crypto_score": crypto_cmds,
        "payload_types": list(set(payload_types)),
        "command_text": command_text,
        "username_text": username_text,
        "unique_usernames": len(set(usernames)),
        "commands": commands,
        "usernames": usernames,
        "passwords": passwords[:10],  # cap for privacy
    }


def compute_threat_score(features: dict) -> float:
    """Compute a threat score (0-100) from session features."""
    score = 0.0

    # Base connection score
    score += min(features.get("num_commands", 0) * 2, 20)
    score += min(features.get("num_cred_attempts", 0) * 1.5, 15)

    # Technique scores
    score += features.get("recon_score", 0) * 3
    score += features.get("lateral_score", 0) * 4
    score += features.get("persistence_score", 0) * 5
    score += features.get("download_score", 0) * 4
    score += features.get("crypto_score", 0) * 6

    # Payload type bonuses
    payload_types = features.get("payload_types", [])
    if "reverse_shell" in payload_types:
        score += 20
    if "dropper" in payload_types:
        score += 15
    if "destructive" in payload_types:
        score += 25
    if "persistence" in payload_types:
        score += 12

    return min(round(score, 1), 100.0)


# ─── TF-IDF + DBSCAN Clustering ─────────────────────────────────────────────

def vectorize_sessions(features_list: List[dict]):
    """
    Build a TF-IDF-style feature matrix from session command corpora.
    Returns (matrix, vocabulary) for DBSCAN.
    """
    # Collect all tokens across sessions
    all_tokens = Counter()
    session_tokens = []

    for f in features_list:
        tokens = tokenize(f.get("command_text", "") + " " + f.get("username_text", ""))
        session_tokens.append(tokens)
        all_tokens.update(tokens)

    # Build vocabulary (top 200 terms)
    vocab = [word for word, _ in all_tokens.most_common(200)]
    vocab_index = {w: i for i, w in enumerate(vocab)}

    # TF-IDF matrix
    n = len(features_list)
    v = len(vocab)
    tf_matrix = np.zeros((n, v), dtype=float)

    for i, tokens in enumerate(session_tokens):
        token_counts = Counter(tokens)
        total = max(len(tokens), 1)
        for token, count in token_counts.items():
            if token in vocab_index:
                tf_matrix[i, vocab_index[token]] = count / total

    # IDF
    doc_freq = np.sum(tf_matrix > 0, axis=0) + 1
    idf = np.log(n / doc_freq) + 1
    tfidf_matrix = tf_matrix * idf

    # Add numeric features
    numeric = np.array([[
        f.get("recon_score", 0) / 10,
        f.get("lateral_score", 0) / 10,
        f.get("persistence_score", 0) / 10,
        f.get("download_score", 0) / 10,
        f.get("crypto_score", 0) / 10,
        min(f.get("num_commands", 0) / 50, 1.0),
        min(f.get("num_cred_attempts", 0) / 20, 1.0),
        min(f.get("duration", 0) / 300, 1.0),
    ] for f in features_list], dtype=float)

    combined = np.hstack([tfidf_matrix, numeric])
    return combined


def tokenize(text: str) -> List[str]:
    """Simple tokenizer for command strings."""
    import re
    text = text.lower()
    text = re.sub(r"[^\w\s/.-]", " ", text)
    tokens = text.split()
    # Keep meaningful tokens
    tokens = [t for t in tokens if len(t) > 2 and not t.isdigit()]
    return tokens


def dbscan_cluster(matrix: np.ndarray, eps: float = 0.4, min_samples: int = 2) -> np.ndarray:
    """
    Pure-numpy DBSCAN implementation.
    Returns array of cluster labels (-1 = noise).
    """
    n = matrix.shape[0]
    labels = np.full(n, -1, dtype=int)

    # Cosine distance
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    norms[norms == 0] = 1e-10
    normalized = matrix / norms
    similarity = np.dot(normalized, normalized.T)
    distance = 1 - np.clip(similarity, 0, 1)

    visited = np.zeros(n, dtype=bool)
    cluster_id = 0

    def region_query(idx):
        return np.where(distance[idx] <= eps)[0]

    def expand_cluster(idx, neighbors, cid):
        labels[idx] = cid
        i = 0
        while i < len(neighbors):
            point = neighbors[i]
            if not visited[point]:
                visited[point] = True
                new_neighbors = region_query(point)
                if len(new_neighbors) >= min_samples:
                    neighbors = np.union1d(neighbors, new_neighbors)
            if labels[point] == -1:
                labels[point] = cid
            i += 1

    for idx in range(n):
        if visited[idx]:
            continue
        visited[idx] = True
        neighbors = region_query(idx)
        if len(neighbors) < min_samples:
            labels[idx] = -1  # noise
        else:
            expand_cluster(idx, neighbors, cluster_id)
            cluster_id += 1

    return labels


def describe_cluster(cluster_sessions: List[dict]) -> dict:
    """Generate a behavioral profile for a cluster."""
    all_commands = []
    for s in cluster_sessions:
        all_commands.extend(s.get("commands", []))

    top_commands = Counter(all_commands).most_common(10)
    countries = Counter(s.get("country", "Unknown") for s in cluster_sessions)
    payload_types = Counter()
    for s in cluster_sessions:
        for pt in s.get("payload_types", []):
            payload_types[pt] += 1

    avg_threat = np.mean([compute_threat_score(s) for s in cluster_sessions])
    total_creds = sum(s.get("num_cred_attempts", 0) for s in cluster_sessions)

    # Determine attack pattern
    pattern = classify_attack_pattern(cluster_sessions)
    mitre = map_to_mitre(cluster_sessions)

    return {
        "size": len(cluster_sessions),
        "avg_threat_score": round(float(avg_threat), 1),
        "top_countries": dict(countries.most_common(5)),
        "top_commands": [{"cmd": c, "count": n} for c, n in top_commands],
        "payload_types": dict(payload_types),
        "total_cred_attempts": total_creds,
        "attack_pattern": pattern,
        "mitre_tags": mitre,
        "ips": list(set(s["ip"] for s in cluster_sessions))[:20],
    }


def classify_attack_pattern(sessions: List[dict]) -> str:
    """Classify the dominant attack pattern for a group of sessions."""
    scores = {
        "Credential Brute Force": sum(s.get("num_cred_attempts", 0) for s in sessions),
        "Cryptomining Deployment": sum(s.get("crypto_score", 0) for s in sessions),
        "Lateral Movement": sum(s.get("lateral_score", 0) for s in sessions),
        "Persistence Mechanism": sum(s.get("persistence_score", 0) for s in sessions),
        "Payload Dropper": sum(s.get("download_score", 0) for s in sessions),
        "Reconnaissance": sum(s.get("recon_score", 0) for s in sessions),
    }
    if all(v == 0 for v in scores.values()):
        return "Generic Scanning"
    return max(scores, key=scores.get)


def map_to_mitre(sessions: List[dict]) -> List[str]:
    """Map session behaviors to MITRE ATT&CK techniques."""
    tags = set()

    for s in sessions:
        cmds = " ".join(s.get("commands", [])).lower()
        payload_types = s.get("payload_types", [])

        if s.get("num_cred_attempts", 0) > 2:
            tags.add("T1110 - Brute Force")
        if any(k in cmds for k in ["whoami", "id", "uname", "hostname"]):
            tags.add("T1082 - System Information Discovery")
        if any(k in cmds for k in ["ps aux", "tasklist"]):
            tags.add("T1057 - Process Discovery")
        if any(k in cmds for k in ["netstat", "ss -", "ip a", "ifconfig"]):
            tags.add("T1049 - System Network Connections Discovery")
        if any(k in cmds for k in ["cat /etc/passwd", "cat /etc/shadow"]):
            tags.add("T1003 - OS Credential Dumping")
        if any(k in cmds for k in ["wget", "curl"]):
            tags.add("T1105 - Ingress Tool Transfer")
        if any(k in cmds for k in ["crontab", "systemctl enable", ".bashrc"]):
            tags.add("T1053 - Scheduled Task/Job")
        if any(k in cmds for k in ["bash -i", "nc ", "netcat", "/dev/tcp"]):
            tags.add("T1059 - Command and Scripting Interpreter")
        if any(k in cmds for k in ["ssh ", "scp "]):
            tags.add("T1021 - Remote Services")
        if "cryptominer" in payload_types or "xmrig" in cmds:
            tags.add("T1496 - Resource Hijacking")
        if "dropper" in payload_types:
            tags.add("T1204 - User Execution")
        if "reverse_shell" in payload_types:
            tags.add("T1071 - Application Layer Protocol")
        if any(k in cmds for k in ["rm -rf", "shred", "dd if="]):
            tags.add("T1485 - Data Destruction")

    return sorted(list(tags))


# ─── Main Analysis Pipeline ──────────────────────────────────────────────────

def run_clustering() -> dict:
    """Run the full clustering pipeline on all sessions."""
    conn = get_db()
    sessions = conn.execute(
        "SELECT session_id FROM sessions WHERE ended_at IS NOT NULL"
    ).fetchall()
    conn.close()

    if not sessions:
        logger.warning("No completed sessions to cluster.")
        return {"clusters": [], "noise": 0, "total": 0}

    session_ids = [s["session_id"] for s in sessions]
    logger.info("Extracting features from %d sessions...", len(session_ids))

    features_list = []
    for sid in session_ids:
        f = extract_session_features(sid)
        if f:
            f["threat_score"] = compute_threat_score(f)
            features_list.append(f)

    if len(features_list) < 2:
        logger.warning("Not enough sessions for clustering (need >= 2)")
        # Still update threat scores
        for f in features_list:
            conn = get_db()
            conn.execute(
                "UPDATE sessions SET threat_score=?, cluster_id=-1, mitre_tags=? WHERE session_id=?",
                (f["threat_score"], json.dumps([]), f["session_id"])
            )
            conn.commit()
            conn.close()
        return {"clusters": [], "noise": len(features_list), "total": len(features_list)}

    logger.info("Vectorizing sessions with TF-IDF...")
    matrix = vectorize_sessions(features_list)

    logger.info("Running DBSCAN clustering...")
    labels = dbscan_cluster(matrix, eps=0.45, min_samples=2)

    # Update DB with cluster assignments and threat scores
    conn = get_db()
    for i, f in enumerate(features_list):
        cluster_id = int(labels[i])
        mitre_tags = map_to_mitre([f])
        conn.execute(
            "UPDATE sessions SET threat_score=?, cluster_id=?, mitre_tags=? WHERE session_id=?",
            (f["threat_score"], cluster_id, json.dumps(mitre_tags), f["session_id"])
        )
    conn.commit()
    conn.close()

    # Build cluster profiles
    clusters = {}
    for i, f in enumerate(features_list):
        cid = int(labels[i])
        if cid not in clusters:
            clusters[cid] = []
        clusters[cid].append(f)

    cluster_profiles = []
    for cid, sessions_in_cluster in clusters.items():
        if cid == -1:
            continue
        profile = describe_cluster(sessions_in_cluster)
        profile["cluster_id"] = cid
        cluster_profiles.append(profile)

    noise_count = int(np.sum(labels == -1))

    result = {
        "total": len(features_list),
        "num_clusters": len(cluster_profiles),
        "noise": noise_count,
        "clusters": sorted(cluster_profiles, key=lambda x: x["avg_threat_score"], reverse=True),
        "run_at": datetime.utcnow().isoformat()
    }

    logger.info(
        "Clustering complete: %d clusters, %d noise sessions",
        len(cluster_profiles), noise_count
    )
    return result


def get_session_analysis(session_id: str) -> dict:
    """Get full analysis for a single session."""
    features = extract_session_features(session_id)
    if not features:
        return {}
    features["threat_score"] = compute_threat_score(features)
    features["mitre_tags"] = map_to_mitre([features])
    features["attack_pattern"] = classify_attack_pattern([features])
    return features


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    result = run_clustering()
    print(json.dumps(result, indent=2))
