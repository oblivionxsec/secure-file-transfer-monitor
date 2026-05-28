"""
server.py — SFTS Central Server
- Auth system (UID + password, roles: admin / client)
- Agent socket listener (port 9999)
- Offline encrypted bundle decryption + import
- REST API (port 8000) for dashboard
- SQLite: events, machines, users, groups, group_members, rules, violation_rules
"""

import os, json, socket, sqlite3, threading, logging, gzip, hashlib, secrets
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from cryptography.fernet import Fernet

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.json")
with open(CONFIG_PATH) as f:
    CONFIG = json.load(f)

AGENT_PORT = CONFIG["server"]["port"]
API_PORT   = CONFIG["server"]["api_port"]
BUFFER     = CONFIG["server"]["buffer_size"]
DB_PATH    = CONFIG["server"]["db_path"]
FKEY       = CONFIG["server"]["offline_fernet_key"].encode()

os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
os.makedirs("logs", exist_ok=True)

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [SERVER] %(message)s",
    handlers=[logging.FileHandler("logs/server.log", encoding="utf-8"), logging.StreamHandler()])
logger = logging.getLogger("server")


# ── Password hashing ───────────────────────────────────────────────────────────
def hash_password(password: str, salt: str = None) -> tuple:
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000)
    return dk.hex(), salt

def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    dk, _ = hash_password(password, salt)
    return dk == stored_hash


# ── DB ─────────────────────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        uid TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        role TEXT DEFAULT 'client',
        active INTEGER DEFAULT 1,
        created_at TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT, received_at TEXT,
        machine_hostname TEXT, machine_ip TEXT, machine_os TEXT,
        username TEXT, event_type TEXT,
        src_path TEXT, dest_path TEXT, process TEXT,
        severity TEXT, suspicious INTEGER DEFAULT 0,
        usb_involved INTEGER DEFAULT 0,
        reasons TEXT,
        pre_hash TEXT, post_hash TEXT, integrity_status TEXT,
        network_url TEXT DEFAULT '', network_dest_ip TEXT DEFAULT '',
        network_port INTEGER,
        file_source_url TEXT DEFAULT '',
        file_source_meta TEXT DEFAULT '{}',
        matched_rule_id INTEGER
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS machines (
        hostname TEXT PRIMARY KEY, ip TEXT, os TEXT,
        last_seen TEXT, agent_status TEXT DEFAULT 'active'
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS groups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL,
        description TEXT DEFAULT '',
        created_at TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS group_members (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        group_id INTEGER NOT NULL,
        ip_address TEXT NOT NULL,
        hostname TEXT DEFAULT '',
        note TEXT DEFAULT '',
        FOREIGN KEY(group_id) REFERENCES groups(id) ON DELETE CASCADE
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        group_id INTEGER,
        ip_address TEXT DEFAULT 'all',
        port INTEGER,
        protocol TEXT DEFAULT 'any',
        file_types TEXT DEFAULT 'any',
        event_types TEXT DEFAULT 'any',
        direction TEXT DEFAULT 'any',
        action TEXT DEFAULT 'alert',
        severity TEXT DEFAULT 'WARNING',
        enabled INTEGER DEFAULT 1,
        created_at TEXT,
        FOREIGN KEY(group_id) REFERENCES groups(id) ON DELETE SET NULL
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS violation_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        file_extensions TEXT DEFAULT '',
        double_extensions TEXT DEFAULT '',
        keywords TEXT DEFAULT '',
        min_size_mb REAL,
        max_size_mb REAL,
        severity TEXT DEFAULT 'CRITICAL',
        enabled INTEGER DEFAULT 1,
        created_at TEXT
    )""")

    # Default admin user (uid: admin, password: Admin@1234)
    existing = c.execute("SELECT id FROM users WHERE uid='admin'").fetchone()
    if not existing:
        h, s = hash_password("Admin@1234")
        c.execute("INSERT INTO users (uid,password_hash,salt,role,created_at) VALUES (?,?,?,'admin',?)",
                  ("admin", h, s, datetime.now().isoformat()))
        logger.info("Default admin created — uid: admin  password: Admin@1234  (change immediately)")

    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ── Rule matching ──────────────────────────────────────────────────────────────
def match_rules(conn, event: dict):
    c = conn.cursor()
    rules = [dict(r) for r in c.execute("SELECT * FROM rules WHERE enabled=1").fetchall()]
    src_ip = event.get("machine_ip", "")
    port   = event.get("network_port")
    fname  = os.path.basename(event.get("src_path", "")).lower()
    ext    = os.path.splitext(fname)[1].lower()
    etype  = event.get("event_type", "").upper()

    for rule in rules:
        rule_ip = rule.get("ip_address", "all")
        if rule_ip != "all" and rule_ip != src_ip:
            if rule.get("group_id"):
                gips = [r["ip_address"] for r in c.execute(
                    "SELECT ip_address FROM group_members WHERE group_id=?",
                    (rule["group_id"],)).fetchall()]
                if src_ip not in gips:
                    continue
            else:
                continue

        if rule.get("port") and port and int(rule["port"]) != int(port):
            continue

        if rule.get("file_types") and rule["file_types"] != "any":
            allowed = [t.strip().lower() for t in rule["file_types"].split(",")]
            if ext not in allowed:
                continue

        if rule.get("event_types") and rule["event_types"] != "any":
            allowed = [t.strip().upper() for t in rule["event_types"].split(",")]
            if etype not in allowed and "ANY" not in allowed:
                continue

        return rule["id"]
    return None


def check_violation_rules(conn, event: dict):
    c = conn.cursor()
    vrules = [dict(r) for r in c.execute("SELECT * FROM violation_rules WHERE enabled=1").fetchall()]
    fname = os.path.basename(event.get("src_path", "")).lower()
    ext   = os.path.splitext(fname)[1].lower()
    severity_upgrade = None

    for vr in vrules:
        # Double extension check (e.g. .txt.exe)
        if vr.get("double_extensions"):
            for de in vr["double_extensions"].split(","):
                de = de.strip().lower()
                if fname.endswith(de):
                    severity_upgrade = vr["severity"]

        # File extension check
        if vr.get("file_extensions"):
            for fe in vr["file_extensions"].split(","):
                fe = fe.strip().lower()
                if ext == fe or fname.endswith(fe):
                    severity_upgrade = vr["severity"]

        # Keyword check
        if vr.get("keywords"):
            for kw in vr["keywords"].split(","):
                if kw.strip().lower() in fname:
                    severity_upgrade = vr["severity"]

    return severity_upgrade


def save_event(event: dict):
    conn = get_db()
    c = conn.cursor()

    c.execute("""INSERT INTO machines (hostname,ip,os,last_seen,agent_status)
        VALUES (?,?,?,?,'active') ON CONFLICT(hostname) DO UPDATE SET
        ip=excluded.ip, last_seen=excluded.last_seen, agent_status='active'""",
        (event.get("machine_hostname","?"), event.get("machine_ip","?"),
         event.get("machine_os","?"), datetime.now().isoformat()))

    matched_rule = match_rules(conn, event)
    viol_sev     = check_violation_rules(conn, event)

    severity = event.get("severity", "INFO")
    if viol_sev:
        sev_rank = {"INFO": 0, "WARNING": 1, "CRITICAL": 2}
        if sev_rank.get(viol_sev, 0) > sev_rank.get(severity, 0):
            severity = viol_sev

    c.execute("""INSERT INTO events (
        timestamp, received_at, machine_hostname, machine_ip, machine_os,
        username, event_type, src_path, dest_path, process,
        severity, suspicious, usb_involved, reasons,
        pre_hash, post_hash, integrity_status,
        network_url, network_dest_ip, network_port,
        file_source_url, file_source_meta, matched_rule_id
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
        event.get("timestamp",""), datetime.now().isoformat(),
        event.get("machine_hostname",""), event.get("machine_ip",""),
        event.get("machine_os",""), event.get("username",""),
        event.get("event_type",""), event.get("src_path",""),
        event.get("dest_path",""), event.get("process",""),
        severity, int(event.get("suspicious", False)),
        int(event.get("usb_involved", False)),
        json.dumps(event.get("reasons", [])),
        event.get("pre_hash",""), event.get("post_hash",""),
        event.get("integrity_status",""),
        event.get("network_url",""), event.get("network_dest_ip",""),
        event.get("network_port"), event.get("file_source_url",""),
        json.dumps(event.get("file_source_meta", {})), matched_rule
    ))
    conn.commit()
    conn.close()


# ── Agent socket ───────────────────────────────────────────────────────────────
def handle_agent(conn, addr):
    try:
        data = b""
        while chunk := conn.recv(BUFFER):
            data += chunk
        if data.startswith(b"OFFLINE:"):
            bundle = data[8:]
            events = json.loads(gzip.decompress(Fernet(FKEY).decrypt(bundle)))
            for ev in events:
                save_event(ev)
            logger.info(f"[OFFLINE SYNC] {len(events)} events from {addr[0]}")
        else:
            event = json.loads(data.decode())
            save_event(event)
            logger.info(f"[{event.get('severity','?')}] {event.get('machine_hostname')} "
                        f"| {event.get('event_type')} | {event.get('src_path','')}")
    except Exception as e:
        logger.warning(f"Agent error {addr}: {e}")
    finally:
        conn.close()


def agent_listener():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", AGENT_PORT))
    srv.listen(100)
    logger.info(f"Agent listener: :{AGENT_PORT}")
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle_agent, args=(conn, addr), daemon=True).start()


# ── REST API ───────────────────────────────────────────────────────────────────
class API(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _json(self, data, status=200):
        body = json.dumps(data, default=str).encode()
        self.send_response(status)
        for h, v in [("Content-Type","application/json"),
                     ("Content-Length",len(body)),
                     ("Access-Control-Allow-Origin","*"),
                     ("Access-Control-Allow-Methods","GET,POST,DELETE,PUT,OPTIONS"),
                     ("Access-Control-Allow-Headers","Content-Type")]:
            self.send_header(h, v)
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self): self._json({})

    def _body(self):
        n = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(n)) if n else {}

    def do_POST(self):
        b    = self._body()
        path = urlparse(self.path).path
        conn = get_db(); c = conn.cursor(); now = datetime.now().isoformat()

        if path == "/api/auth":
            row = c.execute("SELECT * FROM users WHERE uid=? AND active=1",
                            (b.get("uid",""),)).fetchone()
            if row and verify_password(b.get("password",""), row["password_hash"], row["salt"]):
                self._json({"role": row["role"], "uid": row["uid"], "status": "ok"})
            else:
                self._json({"status": "fail", "message": "Invalid UID or password"}, 401)

        elif path == "/api/users":
            h, s = hash_password(b["password"])
            c.execute("INSERT INTO users (uid,password_hash,salt,role,created_at) VALUES (?,?,?,?,?)",
                      (b["uid"], h, s, b.get("role","client"), now))
            conn.commit(); self._json({"id": c.lastrowid, "status": "created"})

        elif path == "/api/groups":
            c.execute("INSERT INTO groups (name,description,created_at) VALUES (?,?,?)",
                      (b["name"], b.get("description",""), now))
            conn.commit(); self._json({"id": c.lastrowid, "status": "created"})

        elif path == "/api/groups/member":
            c.execute("INSERT INTO group_members (group_id,ip_address,hostname,note) VALUES (?,?,?,?)",
                      (b["group_id"], b["ip_address"], b.get("hostname",""), b.get("note","")))
            conn.commit(); self._json({"status": "member added"})

        elif path == "/api/rules":
            c.execute("""INSERT INTO rules
                (name,group_id,ip_address,port,protocol,file_types,
                 event_types,direction,action,severity,enabled,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (
                b["name"], b.get("group_id"), b.get("ip_address","all"),
                b.get("port"), b.get("protocol","any"), b.get("file_types","any"),
                b.get("event_types","any"), b.get("direction","any"),
                b.get("action","alert"), b.get("severity","WARNING"), 1, now))
            conn.commit(); self._json({"id": c.lastrowid, "status": "created"})

        elif path == "/api/violation_rules":
            c.execute("""INSERT INTO violation_rules
                (name,file_extensions,double_extensions,keywords,
                 min_size_mb,max_size_mb,severity,enabled,created_at)
                VALUES (?,?,?,?,?,?,?,?,?)""", (
                b["name"], b.get("file_extensions",""), b.get("double_extensions",""),
                b.get("keywords",""), b.get("min_size_mb"), b.get("max_size_mb"),
                b.get("severity","CRITICAL"), 1, now))
            conn.commit(); self._json({"id": c.lastrowid, "status": "created"})

        else: self._json({"error": "unknown"}, 404)
        conn.close()

    def do_PUT(self):
        b    = self._body()
        path = urlparse(self.path).path
        conn = get_db(); c = conn.cursor()
        parts = path.strip("/").split("/")

        if len(parts) == 3 and parts[0] == "api":
            table_map = {"rules": "rules", "violation_rules": "violation_rules",
                         "users": "users", "groups": "groups"}
            table = table_map.get(parts[1])
            if table:
                sets   = ", ".join(f"{k}=?" for k in b if k != "id")
                values = [v for k, v in b.items() if k != "id"] + [int(parts[2])]
                c.execute(f"UPDATE {table} SET {sets} WHERE id=?", values)
                conn.commit(); self._json({"status": "updated"})
                conn.close(); return
        self._json({"error": "unknown"}, 404); conn.close()

    def do_DELETE(self):
        path   = urlparse(self.path).path
        parts  = path.strip("/").split("/")
        conn   = get_db(); c = conn.cursor()
        tables = {"rules":"rules","groups":"groups",
                  "violation_rules":"violation_rules","users":"users",
                  "group_members":"group_members"}
        if len(parts) == 3 and parts[0] == "api" and parts[1] in tables:
            c.execute(f"DELETE FROM {tables[parts[1]]} WHERE id=?", (int(parts[2]),))
            conn.commit(); self._json({"status": "deleted"})
        else:
            self._json({"error": "unknown"}, 404)
        conn.close()

    def do_GET(self):
        parsed = urlparse(self.path)
        qs     = parse_qs(parsed.query)
        path   = parsed.path
        conn   = get_db(); c = conn.cursor()

        def rows(sql, params=()):
            return [dict(r) for r in c.execute(sql, params).fetchall()]

        if path == "/api/stats":
            self._json({
                "total"          : c.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "critical"       : c.execute("SELECT COUNT(*) FROM events WHERE severity='CRITICAL'").fetchone()[0],
                "warning"        : c.execute("SELECT COUNT(*) FROM events WHERE severity='WARNING'").fetchone()[0],
                "usb_events"     : c.execute("SELECT COUNT(*) FROM events WHERE usb_involved=1").fetchone()[0],
                "integrity_fail" : c.execute("SELECT COUNT(*) FROM events WHERE integrity_status='MISMATCH'").fetchone()[0],
                "network_events" : c.execute("SELECT COUNT(*) FROM events WHERE network_url!='' OR network_dest_ip!=''").fetchone()[0],
                "machines_active": c.execute("SELECT COUNT(*) FROM machines WHERE agent_status='active'").fetchone()[0],
                "rules_active"   : c.execute("SELECT COUNT(*) FROM rules WHERE enabled=1").fetchone()[0],
            })
        elif path == "/api/events":
            limit    = int(qs.get("limit",["200"])[0])
            severity = qs.get("severity",[None])[0]
            hostname = qs.get("hostname",[None])[0]
            group_id = qs.get("group_id",[None])[0]
            usb_only = qs.get("usb_only",["0"])[0]=="1"
            net_only = qs.get("net_only",["0"])[0]=="1"
            sql="SELECT * FROM events WHERE 1=1"; p=[]
            if severity: sql+=" AND severity=?"; p.append(severity)
            if hostname: sql+=" AND machine_hostname=?"; p.append(hostname)
            if usb_only: sql+=" AND usb_involved=1"
            if net_only: sql+=" AND (network_url!='' OR network_dest_ip!='')"
            if group_id:
                sql+=" AND machine_ip IN (SELECT ip_address FROM group_members WHERE group_id=?)"
                p.append(group_id)
            sql+=" ORDER BY id DESC LIMIT ?"; p.append(limit)
            self._json(rows(sql, p))
        elif path == "/api/machines":
            self._json(rows("SELECT * FROM machines ORDER BY last_seen DESC"))
        elif path == "/api/groups":
            gs = rows("SELECT * FROM groups ORDER BY name")
            for g in gs:
                g["members"] = rows("SELECT * FROM group_members WHERE group_id=?", (g["id"],))
            self._json(gs)
        elif path == "/api/rules":
            self._json(rows("SELECT r.*,g.name as group_name FROM rules r "
                            "LEFT JOIN groups g ON r.group_id=g.id ORDER BY r.id DESC"))
        elif path == "/api/violation_rules":
            self._json(rows("SELECT * FROM violation_rules ORDER BY id DESC"))
        elif path == "/api/users":
            self._json(rows("SELECT id,uid,role,active,created_at FROM users ORDER BY id"))
        elif path == "/api/usb":
            self._json(rows("SELECT * FROM events WHERE usb_involved=1 ORDER BY id DESC LIMIT 200"))
        elif path == "/api/violations":
            self._json(rows("SELECT * FROM events WHERE severity IN ('CRITICAL','WARNING','INTEGRITY_FAIL') ORDER BY id DESC LIMIT 200"))
        elif path == "/api/network":
            self._json(rows("SELECT * FROM events WHERE network_url!='' OR network_dest_ip!='' ORDER BY id DESC LIMIT 200"))
        elif path == "/api/timeline":
            self._json(rows("SELECT date(timestamp) as day, severity, COUNT(*) as count FROM events GROUP BY day,severity ORDER BY day"))
        else:
            self._json({"error": "unknown endpoint"}, 404)
        conn.close()


def main():
    init_db()
    threading.Thread(target=agent_listener, daemon=True).start()
    logger.info("=" * 60)
    logger.info(f"  SFTS Server ready")
    logger.info(f"  Agent port : {AGENT_PORT}")
    logger.info(f"  API port   : {API_PORT}")
    logger.info("=" * 60)
    HTTPServer(("0.0.0.0", API_PORT), API).serve_forever()

if __name__ == "__main__":
    main()