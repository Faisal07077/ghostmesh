#!/bin/bash
# GhostMesh — Run locally without Docker

set -e

echo "👻 GhostMesh — Local Setup"
echo "=========================="

# 1. Create data directory
mkdir -p data

# 2. Install dependencies
echo "📦 Installing dependencies..."
pip install numpy streamlit pandas --quiet

# 3. Copy .env if not exists
if [ ! -f .env ]; then
  cp .env.example .env
  echo "📝 Created .env — add your GROQ_API_KEY for AI reports (optional)"
fi

# 4. Load env
export $(grep -v '^#' .env | xargs) 2>/dev/null || true

# 5. Override DB path to local ./data/
export GHOSTMESH_DATA_DIR="$(pwd)/data"

# 6. Seed demo data if DB is empty
SESSION_COUNT=$(python3 -c "
import sqlite3, os
db = os.path.join('data', 'ghostmesh.db')
if not os.path.exists(db):
    print(0)
else:
    c = sqlite3.connect(db)
    print(c.execute('SELECT COUNT(*) FROM sessions').fetchone()[0])
    c.close()
" 2>/dev/null || echo "0")

if [ "$SESSION_COUNT" -lt "5" ]; then
  echo "🎭 Seeding demo attack data (100 sessions)..."
  python3 simulator.py --sessions 100 --hours 48
else
  echo "✅ Database already has $SESSION_COUNT sessions"
fi

echo ""
echo "🚀 Choose what to run:"
echo "  1) Dashboard only (demo data, no live honeypot)"
echo "  2) Live honeypot + dashboard"
echo ""
read -p "Enter 1 or 2: " CHOICE

if [ "$CHOICE" = "2" ]; then
  echo "🕵️  Starting live honeypot in background..."
  echo "   SSH  → localhost:2222"
  echo "   FTP  → localhost:2121"
  echo "   HTTP → localhost:8080"
  python3 honeypot/honeypot.py &
  HONEYPOT_PID=$!
  echo "   Honeypot PID: $HONEYPOT_PID"
  sleep 1
fi

echo ""
echo "📊 Starting Streamlit dashboard at http://localhost:8501"
echo "   Press Ctrl+C to stop"
echo ""

streamlit run dashboard/app.py \
  --server.port=8501 \
  --server.address=localhost \
  --browser.gatherUsageStats=false

# Cleanup on exit
if [ ! -z "$HONEYPOT_PID" ]; then
  kill $HONEYPOT_PID 2>/dev/null || true
fi
