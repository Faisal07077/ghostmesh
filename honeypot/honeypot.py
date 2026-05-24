import os
"""
GhostMesh Honeypot Engine
Emulates SSH, FTP, and HTTP services to capture attacker behavior.
"""

import asyncio
import logging
import json
import sqlite3
import hashlib
import random
import string
from datetime import datetime
from pathlib import Path
import socket

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s"
)
logger = logging.getLogger("ghostmesh.honeypot")

DB_PATH = Path(os.environ.get("GHOSTMESH_DATA_DIR", "data")) / "ghostmesh.db"


def get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = get_db()
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT UNIQUE NOT NULL,
            ip TEXT NOT NULL,
            port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            duration_seconds REAL,
            country TEXT,
            city TEXT,
            asn TEXT,
            threat_score REAL DEFAULT 0,
            cluster_id INTEGER DEFAULT -1,
            mitre_tags TEXT
        );

        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            data TEXT,
            raw_command TEXT,
            FOREIGN KEY(session_id) REFERENCES sessions(session_id)
        );

        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            username TEXT,
            password TEXT,
            success INTEGER DEFAULT 0,
            timestamp TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS payloads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            content TEXT,
            hash TEXT,
            detected_type TEXT,
            timestamp TEXT NOT NULL
        );
    """)
    conn.commit()
    conn.close()
    logger.info("Database initialized at %s", DB_PATH)


def generate_session_id():
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=16))


def log_session(session_id, ip, port, protocol):
    conn = get_db()
    conn.execute(
        """INSERT OR IGNORE INTO sessions
           (session_id, ip, port, protocol, started_at)
           VALUES (?, ?, ?, ?, ?)""",
        (session_id, ip, port, protocol, datetime.utcnow().isoformat())
    )
    conn.commit()
    conn.close()


def log_event(session_id, event_type, data=None, raw_command=None):
    conn = get_db()
    conn.execute(
        """INSERT INTO events (session_id, event_type, timestamp, data, raw_command)
           VALUES (?, ?, ?, ?, ?)""",
        (session_id, event_type, datetime.utcnow().isoformat(),
         json.dumps(data) if data else None, raw_command)
    )
    conn.commit()
    conn.close()


def log_credentials(session_id, username, password, success=False):
    conn = get_db()
    conn.execute(
        """INSERT INTO credentials (session_id, username, password, success, timestamp)
           VALUES (?, ?, ?, ?, ?)""",
        (session_id, username, password, int(success), datetime.utcnow().isoformat())
    )
    conn.commit()
    conn.close()


def log_payload(session_id, content):
    h = hashlib.sha256(content.encode()).hexdigest()
    detected = detect_payload_type(content)
    conn = get_db()
    conn.execute(
        """INSERT INTO payloads (session_id, content, hash, detected_type, timestamp)
           VALUES (?, ?, ?, ?, ?)""",
        (session_id, content[:4096], h, detected, datetime.utcnow().isoformat())
    )
    conn.commit()
    conn.close()


def detect_payload_type(content):
    content_lower = content.lower()
    if any(k in content_lower for k in ["wget", "curl", "/tmp/", "chmod +x", "bash -i"]):
        return "dropper"
    if any(k in content_lower for k in ["nc ", "netcat", "/dev/tcp", "socat"]):
        return "reverse_shell"
    if any(k in content_lower for k in ["cat /etc/passwd", "id;", "whoami", "uname -a"]):
        return "recon"
    if any(k in content_lower for k in ["rm -rf", "dd if=", "mkfs", "shred"]):
        return "destructive"
    if any(k in content_lower for k in ["crontab", "/etc/cron", "at ", "systemctl"]):
        return "persistence"
    return "unknown"


def close_session(session_id, start_time):
    duration = (datetime.utcnow() - start_time).total_seconds()
    conn = get_db()
    conn.execute(
        """UPDATE sessions SET ended_at=?, duration_seconds=? WHERE session_id=?""",
        (datetime.utcnow().isoformat(), duration, session_id)
    )
    conn.commit()
    conn.close()


# ─── SSH Honeypot ───────────────────────────────────────────────────────────

SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"

FAKE_MOTD = """
Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/advantage

Last login: Mon Jan 15 09:23:11 2024 from 192.168.1.100
"""

SSH_FAKE_RESPONSES = {
    "ls": "bin  boot  dev  etc  home  lib  lib32  lib64  media  mnt  opt  proc  root  run  srv  sys  tmp  usr  var\r\n",
    "ls -la": "total 68\r\ndrwxr-xr-x  19 root root 4096 Jan 10 08:00 .\r\ndrwxr-xr-x  19 root root 4096 Jan 10 08:00 ..\r\ndrwxr-xr-x   2 root root 4096 Jan 10 08:00 bin\r\n",
    "pwd": "/root\r\n",
    "whoami": "root\r\n",
    "id": "uid=0(root) gid=0(root) groups=0(root)\r\n",
    "uname -a": "Linux ubuntu-server 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\r\n",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\r\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\r\n",
    "ifconfig": "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\r\n        inet 10.0.0.50  netmask 255.255.255.0  broadcast 10.0.0.255\r\n",
    "ps aux": "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\r\nroot         1  0.0  0.1  16944  3456 ?        Ss   08:00   0:01 /sbin/init\r\nroot       423  0.0  0.2  72296  8192 ?        Ss   08:00   0:00 /usr/sbin/sshd\r\n",
    "env": "SHELL=/bin/bash\r\nPWD=/root\r\nHOME=/root\r\nUSER=root\r\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\r\n",
    "history": "    1  apt-get update\r\n    2  ls /var/www/html\r\n    3  systemctl status nginx\r\n    4  cat /etc/nginx/nginx.conf\r\n    5  exit\r\n",
    "cat /etc/shadow": "root:$6$rounds=4096$salt$hashed_password_here:19000:0:99999:7:::\r\n",
    "netstat -an": "Active Internet connections (servers and established)\r\nProto Recv-Q Send-Q Local Address           Foreign Address         State\r\ntcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\r\ntcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\r\n",
    "crontab -l": "# no crontab for root\r\n",
    "df -h": "Filesystem      Size  Used Avail Use% Mounted on\r\n/dev/sda1        50G   12G   36G  25% /\r\ntmpfs           2.0G     0  2.0G   0% /dev/shm\r\n",
    "free -m": "               total        used        free      shared  buff/cache   available\r\nMem:            3923        1234         987          23        1702        2412\r\nSwap:           2047           0        2047\r\n",
}


class SSHHoneypot(asyncio.Protocol):
    def __init__(self):
        self.transport = None
        self.session_id = generate_session_id()
        self.ip = None
        self.port = None
        self.start_time = datetime.utcnow()
        self.authenticated = False
        self.username = None
        self.buffer = b""
        self.state = "banner"
        self.command_history = []

    def connection_made(self, transport):
        self.transport = transport
        peer = transport.get_extra_info("peername")
        self.ip = peer[0] if peer else "unknown"
        self.port = peer[1] if peer else 0
        log_session(self.session_id, self.ip, self.port, "SSH")
        log_event(self.session_id, "connection_opened", {"ip": self.ip, "port": self.port})
        logger.info("SSH connection from %s:%s [%s]", self.ip, self.port, self.session_id)
        # Send SSH banner
        self.transport.write(SSH_BANNER)
        self.state = "auth"

    def data_received(self, data):
        self.buffer += data
        self._process_buffer()

    def _process_buffer(self):
        if self.state == "auth":
            decoded = self.buffer.decode("utf-8", errors="replace").strip()
            if decoded:
                log_event(self.session_id, "data_received", {"raw": decoded[:512]})
                # Simulate auth: accept after a few tries
                parts = decoded.split()
                if len(parts) >= 2:
                    username = parts[0] if len(parts) > 0 else "unknown"
                    password = parts[1] if len(parts) > 1 else ""
                    self.username = username
                    log_credentials(self.session_id, username, password)
                    log_event(self.session_id, "login_attempt",
                              {"username": username, "password": password})

                # After "auth", send fake shell
                self.authenticated = True
                self.state = "shell"
                self.transport.write(
                    f"\r\n{FAKE_MOTD}\r\nroot@ubuntu-server:~# ".encode()
                )
            self.buffer = b""

        elif self.state == "shell":
            decoded = self.buffer.decode("utf-8", errors="replace")
            lines = decoded.replace("\r\n", "\n").split("\n")
            for line in lines:
                cmd = line.strip()
                if cmd:
                    self.command_history.append(cmd)
                    log_event(self.session_id, "command_executed",
                              {"command": cmd}, raw_command=cmd)
                    log_payload(self.session_id, cmd)
                    response = SSH_FAKE_RESPONSES.get(cmd, f"bash: {cmd.split()[0]}: command not found\r\n")
                    self.transport.write(
                        (response + "root@ubuntu-server:~# ").encode()
                    )
            self.buffer = b""

    def connection_lost(self, exc):
        log_event(self.session_id, "connection_closed",
                  {"commands_executed": len(self.command_history)})
        close_session(self.session_id, self.start_time)
        logger.info("SSH disconnected %s [%s cmds]", self.ip, len(self.command_history))


# ─── FTP Honeypot ───────────────────────────────────────────────────────────

FTP_RESPONSES = {
    "USER": "331 Password required for {arg}\r\n",
    "PASS": "230 User logged in\r\n",
    "PWD":  '257 "/" is current directory\r\n',
    "LIST": "150 Here comes the directory listing.\r\n226 Directory send OK.\r\n",
    "CWD":  "250 Directory successfully changed.\r\n",
    "TYPE": "200 Switching to Binary mode.\r\n",
    "PASV": "227 Entering Passive Mode (10,0,0,50,195,149).\r\n",
    "RETR": "550 Failed to open file.\r\n",
    "STOR": "553 Could not create file.\r\n",
    "QUIT": "221 Goodbye.\r\n",
    "SYST": "215 UNIX Type: L8\r\n",
    "FEAT": "211-Features:\r\n PASV\r\n UTF8\r\n211 End\r\n",
    "NOOP": "200 NOOP ok.\r\n",
    "MKD":  "257 Directory created.\r\n",
    "RMD":  "250 Directory removed.\r\n",
    "DELE": "250 Delete operation successful.\r\n",
    "SIZE": "213 1024\r\n",
    "NLST": "150 Here comes the directory listing.\r\n226 Directory send OK.\r\n",
}


class FTPHoneypot(asyncio.Protocol):
    def __init__(self):
        self.transport = None
        self.session_id = generate_session_id()
        self.ip = None
        self.buffer = b""
        self.start_time = datetime.utcnow()
        self.username = None

    def connection_made(self, transport):
        self.transport = transport
        peer = transport.get_extra_info("peername")
        self.ip = peer[0] if peer else "unknown"
        port = peer[1] if peer else 0
        log_session(self.session_id, self.ip, port, "FTP")
        log_event(self.session_id, "connection_opened", {"ip": self.ip})
        logger.info("FTP connection from %s [%s]", self.ip, self.session_id)
        self.transport.write(b"220 ProFTPD 1.3.8 Server (Debian) [::ffff:10.0.0.50]\r\n")

    def data_received(self, data):
        self.buffer += data
        while b"\r\n" in self.buffer or b"\n" in self.buffer:
            sep = b"\r\n" if b"\r\n" in self.buffer else b"\n"
            line, self.buffer = self.buffer.split(sep, 1)
            self._handle_command(line.decode("utf-8", errors="replace").strip())

    def _handle_command(self, line):
        if not line:
            return
        parts = line.split(" ", 1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        log_event(self.session_id, "ftp_command", {"command": cmd, "arg": arg}, raw_command=line)

        if cmd == "USER":
            self.username = arg
            log_credentials(self.session_id, arg, "")
        elif cmd == "PASS":
            log_credentials(self.session_id, self.username or "", arg)

        resp = FTP_RESPONSES.get(cmd, "502 Command not implemented.\r\n")
        resp = resp.replace("{arg}", arg)
        self.transport.write(resp.encode())

    def connection_lost(self, exc):
        log_event(self.session_id, "connection_closed", {})
        close_session(self.session_id, self.start_time)


# ─── HTTP Honeypot ──────────────────────────────────────────────────────────

FAKE_PAGES = {
    "/": b"""HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.52 (Ubuntu)\r\nX-Powered-By: PHP/8.1.2\r\n\r\n<html><head><title>Welcome to Apache2 Ubuntu Default Page</title></head>
<body><h1>Apache2 Ubuntu Default Page</h1><p>It works!</p>
<p>This is the default welcome page used to test the correct operation of the Apache2 server.</p></body></html>""",

    "/wp-login.php": b"""HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.52 (Ubuntu)\r\nX-Powered-By: PHP/8.1.2\r\n\r\n<html><head><title>WordPress &rsaquo; Log In</title></head>
<body class="login"><div id="login"><h1><a href="#">WordPress</a></h1>
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<input type="text" name="log" placeholder="Username"><input type="password" name="pwd" placeholder="Password">
<input type="submit" value="Log In"></form></div></body></html>""",

    "/admin": b"HTTP/1.1 302 Found\r\nLocation: /admin/login\r\n\r\n",
    "/admin/login": b"""HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.52 (Ubuntu)\r\n\r\n<html><head><title>Admin Login</title></head><body><h2>Admin Panel</h2><form method='POST'><input name='user' placeholder='Username'><input type='password' name='pass' placeholder='Password'><button>Login</button></form></body></html>""",
    "/phpmyadmin": b"""HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.52 (Ubuntu)\r\n\r\n<html><head><title>phpMyAdmin</title></head><body><h2>phpMyAdmin Login</h2></body></html>""",
    "/.env": b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nAPP_ENV=production\r\nAPP_KEY=base64:FAKE_KEY_FOR_HONEYPOT\r\nDB_PASSWORD=honeypot_fake_password\r\n",
    "/robots.txt": b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nUser-agent: *\r\nDisallow: /admin\r\nDisallow: /phpmyadmin\r\nDisallow: /.env\r\n",
}


class HTTPHoneypot(asyncio.Protocol):
    def __init__(self):
        self.transport = None
        self.session_id = generate_session_id()
        self.ip = None
        self.buffer = b""
        self.start_time = datetime.utcnow()

    def connection_made(self, transport):
        self.transport = transport
        peer = transport.get_extra_info("peername")
        self.ip = peer[0] if peer else "unknown"
        port = peer[1] if peer else 0
        log_session(self.session_id, self.ip, port, "HTTP")
        log_event(self.session_id, "connection_opened", {"ip": self.ip})
        logger.info("HTTP connection from %s [%s]", self.ip, self.session_id)

    def data_received(self, data):
        self.buffer += data
        if b"\r\n\r\n" in self.buffer or b"\n\n" in self.buffer:
            self._handle_request()

    def _handle_request(self):
        try:
            header_section = self.buffer.split(b"\r\n\r\n")[0].decode("utf-8", errors="replace")
            lines = header_section.split("\r\n")
            if not lines:
                return

            request_line = lines[0]
            parts = request_line.split(" ")
            method = parts[0] if len(parts) > 0 else "GET"
            path = parts[1] if len(parts) > 1 else "/"

            # Parse headers
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()

            # Extract POST body
            body = ""
            if b"\r\n\r\n" in self.buffer:
                body = self.buffer.split(b"\r\n\r\n", 1)[1].decode("utf-8", errors="replace")

            log_event(self.session_id, "http_request", {
                "method": method,
                "path": path,
                "user_agent": headers.get("User-Agent", ""),
                "host": headers.get("Host", ""),
                "body_preview": body[:256] if body else ""
            }, raw_command=f"{method} {path}")

            if body:
                log_payload(self.session_id, f"{method} {path}\n{body}")

            # Serve fake page
            response = FAKE_PAGES.get(path)
            if response is None:
                response = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nServer: Apache/2.4.52 (Ubuntu)\r\n\r\n<html><body><h1>404 Not Found</h1></body></html>"

            self.transport.write(response)
        except Exception as e:
            logger.warning("HTTP parse error: %s", e)
        finally:
            self.buffer = b""
            try:
                self.transport.close()
            except Exception:
                pass

    def connection_lost(self, exc):
        log_event(self.session_id, "connection_closed", {})
        close_session(self.session_id, self.start_time)


# ─── Main ────────────────────────────────────────────────────────────────────

async def main():
    init_db()
    loop = asyncio.get_running_loop()

    ssh_server = await loop.create_server(
        lambda: SSHHoneypot(), "0.0.0.0", 2222
    )
    ftp_server = await loop.create_server(
        lambda: FTPHoneypot(), "0.0.0.0", 2121
    )
    http_server = await loop.create_server(
        lambda: HTTPHoneypot(), "0.0.0.0", 8080
    )

    logger.info("GhostMesh Honeypot active — SSH:2222 | FTP:2121 | HTTP:8080")

    async with ssh_server, ftp_server, http_server:
        await asyncio.gather(
            ssh_server.serve_forever(),
            ftp_server.serve_forever(),
            http_server.serve_forever(),
        )


if __name__ == "__main__":
    asyncio.run(main())
