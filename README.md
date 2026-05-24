# 👻 GhostMesh — Adaptive Honeypot & Attacker Profiling System

A full-stack cybersecurity research platform for capturing, analyzing, and profiling real attacker behavior using adaptive honeypots, behavioral clustering, and LLM-powered threat intelligence.

---

## 🏗️ Architecture

```
ghostmesh/
├── honeypot/
│   └── honeypot.py          # SSH (2222), FTP (2121), HTTP (8080) honeypots
├── analyzer/
│   ├── clustering.py        # TF-IDF + DBSCAN behavioral clustering
│   └── llm_reporter.py      # Groq LLM MITRE ATT&CK report generation
├── geoip/
│   └── enricher.py          # GeoIP enrichment via ip-api.com
├── dashboard/
│   └── app.py               # Streamlit threat intelligence dashboard
├── docker/
│   ├── Dockerfile.honeypot
│   └── Dockerfile.dashboard
├── simulator.py             # Realistic attack traffic simulator (for demo/dev)
├── docker-compose.yml
└── requirements.txt
```

---

## 🚀 Quick Start

### Option A: Docker Compose (Recommended)

```bash
# 1. Clone and configure
cp .env.example .env
# Add your Groq API key to .env (free at https://console.groq.com)

# 2. Launch all services
docker-compose up -d

# 3. Open the dashboard
open http://localhost:8501

# Honeypot is now listening on:
#   SSH  → localhost:2222
#   FTP  → localhost:2121
#   HTTP → localhost:8080
```

### Option B: Run Locally

```bash
# Install dependencies
pip install -r requirements.txt

# Initialize DB and run demo simulation
python simulator.py --sessions 100 --hours 48

# Start dashboard
streamlit run dashboard/app.py

# (Optional) Run live honeypot in separate terminal
python honeypot/honeypot.py
```

---

## 🔬 How It Works

### 1. Honeypot Services

| Service | Port | Emulates |
|---------|------|---------|
| SSH | 2222 | OpenSSH 8.9 on Ubuntu 22.04 |
| FTP | 2121 | ProFTPD 1.3.8 |
| HTTP | 8080 | Apache 2.4.52 + WordPress |

Each service captures:
- Source IP, port, timestamps
- All credential attempts (username/password)
- Every command executed
- Payloads and their type (dropper, reverse_shell, recon, persistence, destructive)

### 2. Behavioral Clustering

```
Commands → TF-IDF Vectorization → [Feature Matrix]
                                          +
                         Numeric Features (recon/lateral/persistence scores)
                                          ↓
                                      DBSCAN
                                          ↓
                              Attacker Cluster Profiles
```

- **TF-IDF**: Converts command corpora into term-frequency vectors (top 200 tokens, IDF-weighted)
- **Numeric features**: Recon score, lateral movement, persistence, downloader, cryptominer, credential attempt rate
- **DBSCAN**: Density-based clustering (no need to specify K), identifies noise/outliers
- **Pure numpy**: No sklearn dependency — cosine-distance DBSCAN implemented from scratch

### 3. GeoIP Enrichment

Uses `ip-api.com` (free, no API key required) to enrich attacker IPs with:
- Country, city, region
- ASN and ISP
- Coordinates (for future map view)

### 4. LLM Reports (Groq API)

Generates structured Markdown reports including:
- Executive summary
- Attack progression timeline
- MITRE ATT&CK technique table
- Threat actor profile (nation-state / criminal / opportunistic)
- Risk level (LOW / MEDIUM / HIGH / CRITICAL)
- Actionable mitigations

**Demo mode** (no API key): Returns a pre-written illustrative report.

---

## 📊 Dashboard Pages

| Page | Description |
|------|-------------|
| 📊 Overview | KPI cards, protocol breakdown, timeline, recent sessions |
| 🔴 Live Feed | Real-time event stream with auto-refresh |
| 🧬 Clusters | Behavioral clusters with drill-down and AI reports |
| 🔑 Credentials | Top username/password pairs, frequency charts |
| ⚠️ Payloads | Captured payloads by type (dropper/shell/recon/etc.) |
| 🤖 AI Reports | Per-session and cluster LLM threat intelligence reports |

---

## 🎯 MITRE ATT&CK Techniques Detected

| Behavior | Technique |
|----------|-----------|
| SSH brute force | T1110 - Brute Force |
| `whoami`, `uname`, `hostname` | T1082 - System Information Discovery |
| `ps aux`, `tasklist` | T1057 - Process Discovery |
| `netstat`, `ifconfig` | T1049 - Network Connections Discovery |
| `cat /etc/passwd` | T1003 - OS Credential Dumping |
| `wget`, `curl` | T1105 - Ingress Tool Transfer |
| `crontab`, `systemctl enable` | T1053 - Scheduled Task/Job |
| `bash -i`, `nc` | T1059 - Command and Scripting Interpreter |
| `ssh`, `scp` | T1021 - Remote Services |
| XMRig commands | T1496 - Resource Hijacking |
| Shell payload | T1204 - User Execution |
| Reverse shell | T1071 - Application Layer Protocol |
| `rm -rf`, `shred` | T1485 - Data Destruction |

---

## ⚙️ Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `GROQ_API_KEY` | (empty) | Groq API key for LLM reports |

---

## 🧪 Simulated Attack Profiles

The simulator includes 8 realistic attacker profiles:

- **Russian SSH Bruteforcer** — credential stuffing + dropper deployment
- **Chinese Cryptominer Campaign** — XMRig deployment, cron persistence
- **WordPress Scanner** — HTTP enumeration, admin panel probing
- **Iranian APT Recon** — deep system enumeration, careful footprint
- **Brazilian FTP Probe** — anonymous FTP access, directory traversal
- **US Script Kiddie** — noisy commands, reverse shell attempts
- **NK-style Persistence Actor** — SSH backdoor, hidden SUID binaries
- **Generic Port Scanner** — minimal interaction, no commands

---

## 📄 License

MIT License — for research, education, and portfolio use.

**⚠️ Important:** Deploy honeypots only on isolated systems or networks you own. Never on production infrastructure.
