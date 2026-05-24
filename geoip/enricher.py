import os
"""
GhostMesh GeoIP Enrichment
Enriches attacker IPs with geographic and ASN information.
Uses ip-api.com (free, no key required) with caching.
"""

import sqlite3
import logging
import json
import time
import urllib.request
import urllib.error
from pathlib import Path
from typing import Optional

logger = logging.getLogger("ghostmesh.geoip")

DB_PATH = Path(os.environ.get("GHOSTMESH_DATA_DIR", "data")) / "ghostmesh.db"
GEOIP_CACHE: dict = {}
RATE_LIMIT_DELAY = 1.5  # seconds between API calls


def get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def lookup_ip(ip: str) -> dict:
    """Lookup GeoIP data for an IP address."""
    if ip in GEOIP_CACHE:
        return GEOIP_CACHE[ip]

    # Skip private/loopback IPs
    if ip.startswith(("10.", "192.168.", "127.", "172.16.", "172.17.", "172.18.",
                       "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                       "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                       "172.29.", "172.30.", "172.31.", "::1", "fd", "fc")):
        result = {
            "country": "Private",
            "city": "Local",
            "asn": "N/A",
            "org": "Private Network",
            "lat": 0.0,
            "lon": 0.0,
            "isp": "Private",
            "timezone": "UTC"
        }
        GEOIP_CACHE[ip] = result
        return result

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon,isp,org,as,timezone,regionName"
        req = urllib.request.Request(url, headers={"User-Agent": "GhostMesh/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())

        if data.get("status") == "success":
            result = {
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "region": data.get("regionName", ""),
                "asn": data.get("as", "Unknown"),
                "org": data.get("org", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "lat": data.get("lat", 0.0),
                "lon": data.get("lon", 0.0),
                "timezone": data.get("timezone", "UTC"),
            }
        else:
            result = _unknown_result()

        GEOIP_CACHE[ip] = result
        time.sleep(RATE_LIMIT_DELAY)
        return result

    except Exception as e:
        logger.warning("GeoIP lookup failed for %s: %s", ip, e)
        result = _unknown_result()
        GEOIP_CACHE[ip] = result
        return result


def _unknown_result():
    return {
        "country": "Unknown",
        "city": "Unknown",
        "region": "",
        "asn": "Unknown",
        "org": "Unknown",
        "isp": "Unknown",
        "lat": 0.0,
        "lon": 0.0,
        "timezone": "UTC"
    }


def enrich_all_sessions():
    """Enrich all sessions that don't have GeoIP data yet."""
    conn = get_db()
    rows = conn.execute(
        "SELECT session_id, ip FROM sessions WHERE country IS NULL OR country = ''"
    ).fetchall()
    conn.close()

    logger.info("Enriching %d sessions with GeoIP data...", len(rows))
    enriched = 0

    for row in rows:
        session_id = row["session_id"]
        ip = row["ip"]
        geo = lookup_ip(ip)

        conn = get_db()
        conn.execute(
            """UPDATE sessions SET country=?, city=?, asn=? WHERE session_id=?""",
            (geo["country"], geo["city"], geo.get("asn", ""), session_id)
        )
        conn.commit()
        conn.close()
        enriched += 1

    logger.info("GeoIP enrichment complete: %d sessions updated", enriched)
    return enriched


def get_country_stats() -> list:
    """Return top countries by attack count."""
    conn = get_db()
    rows = conn.execute(
        """SELECT country, COUNT(*) as count
           FROM sessions
           WHERE country IS NOT NULL AND country != 'Unknown'
           GROUP BY country
           ORDER BY count DESC
           LIMIT 20"""
    ).fetchall()
    conn.close()
    return [{"country": r["country"], "count": r["count"]} for r in rows]


def get_ip_details(ip: str) -> dict:
    """Get enriched details for a specific IP."""
    geo = lookup_ip(ip)
    conn = get_db()
    sessions = conn.execute(
        """SELECT COUNT(*) as total_sessions,
                  SUM(duration_seconds) as total_duration,
                  GROUP_CONCAT(DISTINCT protocol) as protocols,
                  MAX(started_at) as last_seen
           FROM sessions WHERE ip = ?""",
        (ip,)
    ).fetchone()
    creds = conn.execute(
        """SELECT COUNT(*) as attempts,
                  GROUP_CONCAT(DISTINCT username) as usernames
           FROM credentials c
           JOIN sessions s ON c.session_id = s.session_id
           WHERE s.ip = ?""",
        (ip,)
    ).fetchone()
    conn.close()

    return {
        "ip": ip,
        "geo": geo,
        "sessions": dict(sessions) if sessions else {},
        "credentials": dict(creds) if creds else {}
    }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    enrich_all_sessions()
