"""
agent.py — SFTS Agent (SFTSAgent.exe when built)
Startup flow:
  1. Login window (UID + password)  → POST /api/auth
  2a. Admin role   → open dashboard in browser + optionally monitor
  2b. Client role  → server IP dialog → connect test → minimize to tray
  3. Tray icon: green (connected) / red (disconnected)
  4. Watchdog monitors file system; psutil monitors network connections
  5. Downloaded files: reads Windows Zone.Identifier ADS for source URL
  6. Offline: events encrypted (Fernet) + compressed (gzip) locally
     → auto-flushed when connection restored, file deleted after sync
"""

import os, sys, json, socket, gzip, hashlib, time, threading, platform
import getpass, webbrowser, logging, fnmatch, re
from datetime import datetime
from cryptography.fernet import Fernet
import psutil
import requests
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# ── Config ─────────────────────────────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
STATE_PATH  = os.path.join(BASE_DIR, "agent_state.json")
QUEUE_PATH  = os.path.join(BASE_DIR, "logs", "offline.enc")

with open(CONFIG_PATH) as f:
    CONFIG = json.load(f)

FKEY     = CONFIG["server"]["offline_fernet_key"].encode()
FERNET   = Fernet(FKEY)
os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [AGENT] %(message)s",
    handlers=[logging.FileHandler(os.path.join(BASE_DIR,"logs","agent.log"),
                                  encoding="utf-8"), logging.StreamHandler()])
logger = logging.getLogger("agent")

# ── Shared state ───────────────────────────────────────────────────────────────
_state = {
    "server_ip"  : "",
    "server_port": CONFIG["server"]["port"],
    "api_port"   : CONFIG["server"]["api_port"],
    "connected"  : False,
    "uid"        : "",
    "role"       : "",
    "offline_q"  : [],          # in-memory event queue when offline
}

def load_state():
    if os.path.exists(STATE_PATH):
        with open(STATE_PATH) as f:
            saved = json.load(f)
            _state["server_ip"] = saved.get("server_ip", "")

def save_state():
    with open(STATE_PATH, "w") as f:
        json.dump({"server_ip": _state["server_ip"]}, f)


# ── Auth ───────────────────────────────────────────────────────────────────────
def auth(uid: str, password: str, server_ip: str) -> dict:
    try:
        r = requests.post(
            f"http://{server_ip}:{_state['api_port']}/api/auth",
            json={"uid": uid, "password": password}, timeout=5)
        return r.json()
    except Exception as e:
        return {"status": "fail", "message": str(e)}


# ── Network helpers ────────────────────────────────────────────────────────────
def test_connection(ip: str) -> bool:
    try:
        s = socket.create_connection((ip, _state["server_port"]), timeout=3)
        s.close(); return True
    except Exception:
        return False


def send_to_server(event: dict) -> bool:
    ip = _state["server_ip"]
    if not ip:
        return False
    try:
        conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        conn.settimeout(5)
        conn.connect((ip, _state["server_port"]))
        conn.sendall(json.dumps(event).encode())
        conn.close()
        return True
    except Exception:
        return False


# ── Offline queue ──────────────────────────────────────────────────────────────
def _load_offline_queue() -> list:
    if os.path.exists(QUEUE_PATH):
        try:
            with open(QUEUE_PATH, "rb") as f:
                data = f.read()
            return json.loads(gzip.decompress(FERNET.decrypt(data)))
        except Exception:
            return []
    return []


def _save_offline_queue(events: list):
    os.makedirs(os.path.dirname(QUEUE_PATH), exist_ok=True)
    data = FERNET.encrypt(gzip.compress(json.dumps(events).encode()))
    with open(QUEUE_PATH, "wb") as f:
        f.write(data)


def queue_event(event: dict):
    """Store event locally when server unreachable."""
    _state["offline_q"].append(event)
    all_events = _load_offline_queue() + _state["offline_q"]
    _save_offline_queue(all_events)
    logger.debug(f"Queued offline: {event.get('event_type')} | {event.get('src_path','')}")


def flush_offline_queue():
    """Try to send all queued events. Delete file on success."""
    ip = _state["server_ip"]
    if not ip or not test_connection(ip):
        return
    queued = _load_offline_queue() + _state["offline_q"]
    if not queued:
        return
    try:
        payload = FERNET.encrypt(gzip.compress(json.dumps(queued).encode()))
        conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        conn.settimeout(10)
        conn.connect((ip, _state["server_port"]))
        conn.sendall(b"OFFLINE:" + payload)
        conn.close()
        _state["offline_q"].clear()
        if os.path.exists(QUEUE_PATH):
            os.remove(QUEUE_PATH)
        _state["connected"] = True
        logger.info(f"[OFFLINE SYNC] Sent {len(queued)} queued events to server")
    except Exception as e:
        logger.warning(f"Flush failed: {e}")


def offline_flush_loop():
    """Background thread: retry flush every 30 seconds."""
    while True:
        time.sleep(30)
        flush_offline_queue()


# ── Machine info ───────────────────────────────────────────────────────────────
def get_machine():
    return {
        "machine_hostname": socket.gethostname(),
        "machine_ip"      : socket.gethostbyname(socket.gethostname()),
        "machine_os"      : platform.system() + " " + platform.release(),
        "username"        : getpass.getuser(),
    }

MACHINE = get_machine()


# ── File hash ─────────────────────────────────────────────────────────────────
def file_hash(path: str) -> str:
    if not path or not os.path.isfile(path):
        return ""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while c := f.read(65536):
                h.update(c)
        return h.hexdigest()
    except Exception:
        return ""


# ── Windows Zone.Identifier (download source URL) ─────────────────────────────
def get_download_source(path: str) -> dict:
    """
    Read Windows ADS Zone.Identifier to get source URL and referrer.
    This is written automatically by browsers when downloading files.
    Returns dict with url, referrer, zone.
    """
    result = {"url": "", "referrer": "", "zone": "", "meta": {}}
    if platform.system() != "Windows":
        return result
    ads_path = path + ":Zone.Identifier"
    try:
        with open(ads_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line.startswith("HostUrl="):
                    result["url"] = line[8:]
                elif line.startswith("ReferrerUrl="):
                    result["referrer"] = line[12:]
                elif line.startswith("ZoneId="):
                    result["zone"] = line[7:]
        if result["url"]:
            result["meta"] = {
                "source_url"  : result["url"],
                "referrer"    : result["referrer"],
                "zone_id"     : result["zone"],
                "detected_at" : datetime.now().isoformat(),
            }
    except Exception:
        pass
    return result


# ── USB detection ──────────────────────────────────────────────────────────────
def get_removable_drives() -> list:
    drives = []
    for part in psutil.disk_partitions(all=False):
        if "removable" in part.opts.lower() or (
            platform.system() == "Windows" and part.fstype
            and part.mountpoint not in ["C:\\", "D:\\"]
            and len(part.mountpoint) == 3
        ):
            drives.append(part.mountpoint)
    return drives


def is_usb(path: str, drives: list) -> bool:
    if not path: return False
    return any(os.path.normpath(path).startswith(os.path.normpath(d)) for d in drives)


# ── Process name ──────────────────────────────────────────────────────────────
def get_process(path: str) -> str:
    try:
        for proc in psutil.process_iter(["pid", "name", "open_files"]):
            try:
                for f in (proc.info.get("open_files") or []):
                    if os.path.normpath(f.path) == os.path.normpath(path):
                        return f"{proc.info['name']} (PID {proc.info['pid']})"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception:
        pass
    return "unknown"


# ── Network monitor ────────────────────────────────────────────────────────────
SENSITIVE_PORTS = {80: "HTTP", 443: "HTTPS", 21: "FTP", 22: "SSH",
                   25: "SMTP", 3389: "RDP", 445: "SMB", 139: "NetBIOS"}

_seen_connections = set()

def network_monitor_loop():
    """Continuously check psutil network connections for new outbound activity."""
    while True:
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status != "ESTABLISHED" or not conn.raddr:
                    continue
                key = (conn.laddr, conn.raddr, conn.pid)
                if key in _seen_connections:
                    continue
                _seen_connections.add(key)

                rip   = conn.raddr.ip
                rport = conn.raddr.port

                # Skip loopback and private ranges
                if rip.startswith(("127.", "::1")):
                    continue

                proto   = SENSITIVE_PORTS.get(rport, "")
                reasons = []
                severity= "INFO"

                if rport in (80, 443):
                    reasons.append(f"Outbound {proto} to {rip}:{rport}")
                    severity = "WARNING"
                elif rport == 21:
                    reasons.append(f"Outbound FTP to {rip}:{rport}")
                    severity = "CRITICAL"
                elif rport in (445, 139):
                    reasons.append(f"SMB share access to {rip}:{rport}")
                    severity = "WARNING"
                elif rport == 3389:
                    reasons.append(f"RDP connection to {rip}:{rport}")
                    severity = "CRITICAL"
                else:
                    continue  # Only report known-sensitive ports

                try:
                    proc = psutil.Process(conn.pid)
                    pname = f"{proc.name()} (PID {conn.pid})"
                except Exception:
                    pname = f"PID {conn.pid}"

                event = {
                    **MACHINE,
                    "timestamp"       : datetime.now().isoformat(),
                    "event_type"      : "NETWORK",
                    "src_path"        : "",
                    "dest_path"       : "",
                    "process"         : pname,
                    "severity"        : severity,
                    "suspicious"      : True,
                    "usb_involved"    : False,
                    "reasons"         : reasons,
                    "pre_hash"        : "",
                    "post_hash"       : "",
                    "integrity_status": "",
                    "network_url"     : "",
                    "network_dest_ip" : rip,
                    "network_port"    : rport,
                    "file_source_url" : "",
                    "file_source_meta": {},
                }
                dispatch(event)
        except Exception:
            pass
        time.sleep(3)


# ── Dispatch ───────────────────────────────────────────────────────────────────
def dispatch(event: dict):
    """Send event to server. Queue locally if unreachable."""
    if not send_to_server(event):
        _state["connected"] = False
        queue_event(event)
    else:
        _state["connected"] = True
        if _state["offline_q"] or os.path.exists(QUEUE_PATH):
            flush_offline_queue()


# ── Watchdog ───────────────────────────────────────────────────────────────────
class AgentHandler(FileSystemEventHandler):
    def __init__(self):
        self._pre_hashes = {}
        self._drives     = get_removable_drives()
        self._drive_ts   = time.time()

    def _refresh_drives(self):
        if time.time() - self._drive_ts > 10:
            self._drives  = get_removable_drives()
            self._drive_ts = time.time()

    def on_created(self, e):
        if not e.is_directory: self._handle("CREATE", e.src_path)
    def on_modified(self, e):
        if not e.is_directory:
            if e.src_path not in self._pre_hashes:
                self._pre_hashes[e.src_path] = file_hash(e.src_path)
            self._handle("MODIFY", e.src_path)
    def on_deleted(self, e):
        if not e.is_directory: self._handle("DELETE", e.src_path)
    def on_moved(self, e):
        if not e.is_directory: self._handle("MOVE", e.src_path, e.dest_path)

    def _handle(self, etype: str, src: str, dest: str = None):
        self._refresh_drives()
        pre_hash  = self._pre_hashes.pop(src, file_hash(src))
        target    = dest if dest else src
        post_hash = file_hash(target)
        integrity = "MISMATCH" if (pre_hash and post_hash and pre_hash != post_hash) else "VERIFIED"
        usb_dest  = is_usb(dest or "", self._drives)
        usb_src   = is_usb(src, self._drives)
        reasons   = []
        severity  = "INFO"

        if usb_dest:
            reasons.append("File copied TO removable/USB drive"); severity = "CRITICAL"
        if usb_src:
            reasons.append("File originated FROM removable/USB drive")
            if severity == "INFO": severity = "WARNING"
        if integrity == "MISMATCH":
            reasons.append("Hash mismatch — possible tampering"); severity = "CRITICAL"

        # Check download source URL (Windows Zone.Identifier)
        dl_source = get_download_source(target)
        is_third_party = bool(dl_source["url"]) and dl_source["zone"] == "3"
        if is_third_party:
            reasons.append(f"Third-party download from: {dl_source['url']}")
            if severity == "INFO": severity = "WARNING"

        ext = os.path.splitext(src)[1].lower()
        sensitive_exts = {".xlsx",".csv",".pdf",".docx",".pem",".key",
                          ".pfx",".zip",".tar",".db",".sql",".bak"}
        if ext in sensitive_exts:
            reasons.append(f"Sensitive file type: {ext}")
            if severity == "INFO": severity = "WARNING"

        event = {
            **MACHINE,
            "timestamp"       : datetime.now().isoformat(),
            "event_type"      : etype,
            "src_path"        : src,
            "dest_path"       : dest or "",
            "process"         : get_process(src),
            "severity"        : severity,
            "suspicious"      : bool(reasons),
            "usb_involved"    : usb_dest or usb_src,
            "reasons"         : reasons,
            "pre_hash"        : pre_hash,
            "post_hash"       : post_hash,
            "integrity_status": integrity,
            "network_url"     : "",
            "network_dest_ip" : "",
            "network_port"    : None,
            "file_source_url" : dl_source["url"],
            "file_source_meta": dl_source["meta"],
        }
        dispatch(event)


def get_watch_dirs() -> list:
    home = os.path.expanduser("~")
    dirs = []
    for sub in [home, "Desktop", "Documents", "Downloads"]:
        p = os.path.join(home, sub) if sub != home else home
        if os.path.isdir(p): dirs.append(p)
    for drive in get_removable_drives():
        if os.path.isdir(drive): dirs.append(drive)
    for extra in CONFIG.get("agent", {}).get("extra_watched_dirs", []):
        ex = os.path.expandvars(os.path.expanduser(extra))
        if os.path.isdir(ex): dirs.append(ex)
    return list(dict.fromkeys(dirs))


def start_monitoring():
    dirs = get_watch_dirs()
    obs  = Observer()
    for d in dirs:
        obs.schedule(AgentHandler(), d, recursive=True)
        logger.info(f"Watching: {d}")
    obs.start()
    logger.info(f"Watchdog active on {len(dirs)} directories")
    threading.Thread(target=network_monitor_loop, daemon=True).start()
    threading.Thread(target=offline_flush_loop,   daemon=True).start()
    return obs


# ── Tray icon ──────────────────────────────────────────────────────────────────
def make_icon(connected: bool):
    from PIL import Image, ImageDraw
    img  = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    color = (46, 139, 87) if connected else (200, 50, 50)
    # Shield shape
    draw.polygon([(32,4),(58,16),(58,38),(32,60),(6,38),(6,16)], fill=color)
    draw.polygon([(32,14),(50,22),(50,38),(32,52),(14,38),(14,22)], fill=(255,255,255,60))
    return img


def setup_tray(observer, role: str, server_ip: str):
    import pystray
    from pystray import MenuItem as Item

    def open_dashboard(icon, item):
        webbrowser.open(f"http://{server_ip}:{_state['api_port']}")

    def reconnect(icon, item):
        ok = test_connection(server_ip)
        _state["connected"] = ok
        icon.icon = make_icon(ok)
        icon.notify("Reconnected ✓" if ok else "Still offline ✗",
                    "SFTS Agent")

    def status(icon, item):
        state_str = "Connected" if _state["connected"] else "Offline (queuing)"
        queued    = len(_load_offline_queue())
        icon.notify(f"Status: {state_str}\nQueued events: {queued}", "SFTS Agent")

    def on_exit(icon, item):
        observer.stop()
        icon.stop()

    menu_items = [
        Item("Status",         status),
        Item("Reconnect",      reconnect),
    ]
    if role == "admin":
        menu_items.insert(1, Item("Open Dashboard", open_dashboard))
    menu_items.append(Item("Exit", on_exit))

    icon = pystray.Icon(
        "SFTS Agent",
        make_icon(_state["connected"]),
        "SFTS Monitor",
        menu=pystray.Menu(*menu_items)
    )
    return icon


# ── Notification helper ────────────────────────────────────────────────────────
def notify(title: str, message: str):
    try:
        from plyer import notification
        notification.notify(title=title, message=message,
                            app_name="SFTS Agent", timeout=6)
    except Exception:
        logger.info(f"[NOTIFY] {title}: {message}")


# ── Login + IP UI (tkinter) ───────────────────────────────────────────────────
def run_login_ui():
    import tkinter as tk
    from tkinter import ttk, messagebox

    load_state()
    result = {"uid": None, "role": None, "server_ip": None}

    # ── Login window ──────────────────────────────────────────────────────────
    root = tk.Tk()
    root.title("SFTS — Login")
    root.geometry("360x280")
    root.resizable(False, False)
    root.configure(bg="#1e1e2e")

    tk.Label(root, text="🛡  Secure File Transfer Monitor",
             bg="#1e1e2e", fg="#cdd6f4", font=("Segoe UI", 13, "bold")).pack(pady=(20, 4))
    tk.Label(root, text="Sign in to continue",
             bg="#1e1e2e", fg="#a6adc8", font=("Segoe UI", 9)).pack(pady=(0, 16))

    frame = tk.Frame(root, bg="#1e1e2e")
    frame.pack(padx=30, fill="x")

    def lbl(text):
        tk.Label(frame, text=text, bg="#1e1e2e", fg="#a6adc8",
                 font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(8,1))

    lbl("User ID")
    uid_var = tk.StringVar()
    uid_entry = ttk.Entry(frame, textvariable=uid_var, font=("Segoe UI", 10))
    uid_entry.pack(fill="x", ipady=4)

    lbl("Password")
    pwd_var = tk.StringVar()
    pwd_entry = ttk.Entry(frame, textvariable=pwd_var,
                          show="•", font=("Segoe UI", 10))
    pwd_entry.pack(fill="x", ipady=4)

    lbl("Server IP")
    ip_var = tk.StringVar(value=_state["server_ip"] or "127.0.0.1")
    ip_entry = ttk.Entry(frame, textvariable=ip_var, font=("Segoe UI", 10))
    ip_entry.pack(fill="x", ipady=4)

    err_lbl = tk.Label(root, text="", bg="#1e1e2e", fg="#f38ba8",
                       font=("Segoe UI", 9))
    err_lbl.pack(pady=(6,0))

    def do_login():
        uid = uid_var.get().strip()
        pwd = pwd_var.get()
        ip  = ip_var.get().strip()
        if not uid or not pwd or not ip:
            err_lbl.config(text="All fields are required")
            return
        btn.config(state="disabled", text="Connecting…")
        root.update()

        auth_result = auth(uid, pwd, ip)
        if auth_result.get("status") == "ok":
            result["uid"]      = uid
            result["role"]     = auth_result["role"]
            result["server_ip"]= ip
            _state["server_ip"]= ip
            save_state()
            root.destroy()
        else:
            msg = auth_result.get("message", "Login failed")
            err_lbl.config(text=msg)
            btn.config(state="normal", text="Connect")

    btn = tk.Button(root, text="Connect", command=do_login,
                    bg="#89b4fa", fg="#1e1e2e",
                    font=("Segoe UI", 10, "bold"),
                    relief="flat", padx=10, pady=5, cursor="hand2")
    btn.pack(pady=(8, 0))
    uid_entry.focus()
    root.bind("<Return>", lambda e: do_login())

    root.mainloop()
    return result


# ── Connection failure notification window ────────────────────────────────────
def show_connection_error(server_ip: str) -> str:
    """Show a retry/change-IP dialog when connection test fails."""
    import tkinter as tk
    from tkinter import simpledialog, messagebox

    root = tk.Tk()
    root.withdraw()
    answer = messagebox.askretrycancel(
        "Connection Failed",
        f"Cannot reach server at {server_ip}.\n\n"
        "• Make sure the server is running\n"
        "• Check your network connection\n\n"
        "Retry connection or Cancel to change IP.",
        parent=root
    )
    if answer is None:
        new_ip = simpledialog.askstring("Change Server IP",
                                        "Enter new server IP address:",
                                        initialvalue=server_ip, parent=root)
        root.destroy()
        return new_ip or server_ip
    root.destroy()
    return server_ip if answer else None


# ── Main ───────────────────────────────────────────────────────────────────────
def main():
    login = run_login_ui()
    if not login["uid"]:
        sys.exit(0)

    uid  = login["uid"]
    role = login["role"]
    ip   = login["server_ip"]

    _state["uid"]       = uid
    _state["role"]      = role
    _state["server_ip"] = ip

    # Test connection
    if not test_connection(ip):
        new_ip = show_connection_error(ip)
        if new_ip is None:
            sys.exit(0)
        if new_ip != ip:
            ip = new_ip
            _state["server_ip"] = ip
            save_state()
        if not test_connection(ip):
            notify("SFTS Agent — Offline",
                   f"Server at {ip} is unreachable. Running in offline mode.")
            _state["connected"] = False
        else:
            _state["connected"] = True
    else:
        _state["connected"] = True
        flush_offline_queue()

    # Admin: open dashboard in browser
    if role == "admin":
        webbrowser.open(f"http://{ip}:{_state['api_port']}")

    # Start monitoring
    observer = start_monitoring()
    logger.info(f"Agent running as {role} ({uid}) → server {ip}")

    # Tray icon (runs on main thread — blocks until Exit)
    icon = setup_tray(observer, role, ip)
    notify("SFTS Agent Active",
           f"Monitoring started. Server: {ip} ({'Online' if _state['connected'] else 'Offline mode'})")
    icon.run()

    observer.stop()
    observer.join()


if __name__ == "__main__":
    main()