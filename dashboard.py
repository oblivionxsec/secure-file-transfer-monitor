"""
dashboard.py — SFTS Admin Dashboard (Streamlit)
All data is live from REST API — nothing static.
Run: streamlit run dashboard.py
"""

import time, json, os
import requests, pandas as pd
import streamlit as st
from datetime import datetime

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.json")
with open(CONFIG_PATH) as f:
    CONFIG = json.load(f)

API  = f"http://{CONFIG['server']['ip']}:{CONFIG['server']['api_port']}"
REFS = CONFIG.get("dashboard",{}).get("refresh_seconds", 5)

st.set_page_config(page_title="SFTS Admin", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="expanded")


# ── Session auth ───────────────────────────────────────────────────────────────
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
    st.session_state.role          = ""
    st.session_state.uid           = ""

if not st.session_state.authenticated:
    st.title("🛡️ SFTS Admin Dashboard")
    with st.form("login"):
        st.subheader("Sign in")
        uid = st.text_input("User ID")
        pwd = st.text_input("Password", type="password")
        if st.form_submit_button("Login"):
            try:
                r = requests.post(f"{API}/api/auth",
                                  json={"uid": uid, "password": pwd}, timeout=5)
                data = r.json()
                if data.get("status") == "ok":
                    if data["role"] != "admin":
                        st.error("Admin access required.")
                    else:
                        st.session_state.authenticated = True
                        st.session_state.role          = data["role"]
                        st.session_state.uid           = data["uid"]
                        st.rerun()
                else:
                    st.error(data.get("message", "Login failed"))
            except Exception as e:
                st.error(f"Cannot reach server: {e}")
    st.stop()


# ── API helpers ────────────────────────────────────────────────────────────────
def api(endpoint, params=None):
    try:
        r = requests.get(f"{API}{endpoint}", params=params, timeout=5)
        return r.json()
    except Exception as e:
        st.error(f"API error: {e}")
        return None

def api_post(endpoint, body):
    try:
        r = requests.post(f"{API}{endpoint}", json=body, timeout=5)
        return r.json()
    except Exception as e:
        st.error(f"POST error: {e}")
        return None

def api_delete(endpoint):
    try:
        r = requests.delete(f"{API}{endpoint}", timeout=5)
        return r.json()
    except Exception as e:
        st.error(f"DELETE error: {e}")
        return None

def api_put(endpoint, body):
    try:
        r = requests.put(f"{API}{endpoint}", json=body, timeout=5)
        return r.json()
    except Exception as e:
        st.error(f"PUT error: {e}")
        return None

def df_from(data):
    if not data: return pd.DataFrame()
    df = pd.DataFrame(data)
    if "reasons" in df.columns:
        df["reasons"] = df["reasons"].apply(
            lambda x: ", ".join(json.loads(x)) if x and str(x).startswith("[") else str(x))
    return df

SEV_CSS = {
    "CRITICAL"      : "background-color:#FCEBEB",
    "WARNING"       : "background-color:#FAEEDA",
    "INTEGRITY_FAIL": "background-color:#F3E8FF",
    "INFO"          : "",
}

def color_rows(row):
    c = SEV_CSS.get(row.get("severity",""),"")
    return [c]*len(row)


# ── Sidebar ────────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown(f"### 🛡️ SFTS Admin")
    st.caption(f"Signed in as **{st.session_state.uid}**")
    st.divider()
    page = st.radio("Navigation", [
        "📊 Overview",
        "🗂 Events",
        "🚨 Violations",
        "💾 USB Events",
        "🌐 Network Events",
        "🛡 Rule Engine",
        "🖥 Machines",
        "🔑 Integrity",
        "👥 Users",
    ])
    st.divider()
    if st.button("Sign out"):
        st.session_state.authenticated = False
        st.rerun()
    st.caption(f"Auto-refresh: {REFS}s")


# ════════════════════════════════════════════════════════════
# OVERVIEW
# ════════════════════════════════════════════════════════════
if page == "📊 Overview":
    st.title("📊 Live Network Overview")
    st.caption(f"Updated: {datetime.now().strftime('%H:%M:%S')}")

    stats = api("/api/stats") or {}
    c1,c2,c3,c4,c5,c6,c7 = st.columns(7)
    c1.metric("Total Events",       stats.get("total",0))
    c2.metric("🔴 Critical",        stats.get("critical",0))
    c3.metric("🟡 Warnings",        stats.get("warning",0))
    c4.metric("💾 USB",             stats.get("usb_events",0))
    c5.metric("🌐 Network",         stats.get("network_events",0))
    c6.metric("🔑 Integrity Fails", stats.get("integrity_fail",0))
    c7.metric("🖥 Machines",        stats.get("machines_active",0))

    st.divider()
    df = df_from(api("/api/events", {"limit":50}))
    if not df.empty:
        st.subheader("Recent events")
        cols = [c for c in ["timestamp","machine_hostname","machine_ip","username",
                             "event_type","severity","src_path","dest_path",
                             "process","usb_involved","integrity_status"] if c in df.columns]
        st.dataframe(df[cols].style.apply(color_rows,axis=1),
                     use_container_width=True, height=320)

        usb_df = df_from(api("/api/usb"))
        if not usb_df.empty:
            st.error(f"⚠️ {len(usb_df)} USB transfer event(s) detected!")

        ch1,ch2,ch3 = st.columns(3)
        with ch1:
            st.subheader("By severity")
            st.bar_chart(df["severity"].value_counts())
        with ch2:
            st.subheader("By machine")
            if "machine_hostname" in df.columns:
                st.bar_chart(df["machine_hostname"].value_counts())
        with ch3:
            st.subheader("By event type")
            st.bar_chart(df["event_type"].value_counts())


# ════════════════════════════════════════════════════════════
# ALL EVENTS
# ════════════════════════════════════════════════════════════
elif page == "🗂 Events":
    st.title("🗂 All Events")

    machines  = api("/api/machines") or []
    groups    = api("/api/groups") or []
    hostnames = ["All"] + [m["hostname"] for m in machines]
    grp_opts  = {"All groups": None} | {g["name"]: g["id"] for g in groups}

    f1,f2,f3,f4 = st.columns(4)
    sev   = f1.selectbox("Severity", ["All","CRITICAL","WARNING","INFO","INTEGRITY_FAIL"])
    host  = f2.selectbox("Machine", hostnames)
    grp   = f3.selectbox("Group", list(grp_opts.keys()))
    limit = f4.slider("Rows", 50, 1000, 200, 50)

    df = df_from(api("/api/events", {
        "limit"   : limit,
        "severity": None if sev  == "All" else sev,
        "hostname": None if host == "All" else host,
        "group_id": grp_opts[grp],
    }))

    if df.empty:
        st.info("No events match.")
    else:
        st.caption(f"{len(df)} events")
        st.dataframe(df.style.apply(color_rows,axis=1),
                     use_container_width=True, height=500)
        st.download_button("⬇️ Export CSV",
                           df.to_csv(index=False).encode(),
                           "events.csv", "text/csv")


# ════════════════════════════════════════════════════════════
# VIOLATIONS
# ════════════════════════════════════════════════════════════
elif page == "🚨 Violations":
    st.title("🚨 Violations")
    df = df_from(api("/api/violations"))
    if df.empty:
        st.success("✅ No violations recorded.")
    else:
        st.error(f"{len(df)} violation(s)")
        for _,row in df.iterrows():
            icon = "🔴" if row.get("severity")=="CRITICAL" else "🟡"
            with st.expander(f"{icon} [{row.get('severity')}]  {row.get('machine_hostname')} — {row.get('username')} — {str(row.get('timestamp',''))[:19]}"):
                ca,cb = st.columns(2)
                ca.markdown(f"**Machine:** `{row.get('machine_hostname')}` ({row.get('machine_ip')})")
                ca.markdown(f"**User:** `{row.get('username')}`")
                ca.markdown(f"**Process:** `{row.get('process')}`")
                ca.markdown(f"**Event:** `{row.get('event_type')}`")
                cb.markdown(f"**Source:** `{row.get('src_path')}`")
                if row.get("dest_path"):
                    cb.markdown(f"**Dest:** `{row.get('dest_path')}`")
                cb.markdown(f"**USB:** {'✅' if row.get('usb_involved') else 'No'}")
                cb.markdown(f"**Integrity:** `{row.get('integrity_status')}`")
                if row.get("file_source_url"):
                    st.markdown(f"**Source URL:** `{row.get('file_source_url')}`")
                st.markdown(f"**Reason:** {row.get('reasons','N/A')}")


# ════════════════════════════════════════════════════════════
# USB EVENTS
# ════════════════════════════════════════════════════════════
elif page == "💾 USB Events":
    st.title("💾 USB Transfers")
    df = df_from(api("/api/usb"))
    if df.empty:
        st.success("✅ No USB events.")
    else:
        st.error(f"⚠️ {len(df)} USB event(s)")
        for _,row in df.iterrows():
            with st.expander(f"🔴 {row.get('machine_hostname')} | {row.get('username')} | {str(row.get('timestamp',''))[:19]}"):
                st.markdown(f"**Machine:** `{row.get('machine_hostname')}` — `{row.get('machine_ip')}`")
                st.markdown(f"**User:** `{row.get('username')}`  |  **Process:** `{row.get('process')}`")
                st.markdown(f"**File:** `{row.get('src_path')}`")
                if row.get("dest_path"):
                    st.markdown(f"**USB path:** `{row.get('dest_path')}`")
                st.markdown(f"**Reason:** {row.get('reasons','')}")
                st.code(f"Pre : {row.get('pre_hash','N/A')}\nPost: {row.get('post_hash','N/A')}\nInteg: {row.get('integrity_status','N/A')}", language="text")
        st.download_button("⬇️ Export", df.to_csv(index=False).encode(), "usb.csv","text/csv")


# ════════════════════════════════════════════════════════════
# NETWORK EVENTS
# ════════════════════════════════════════════════════════════
elif page == "🌐 Network Events":
    st.title("🌐 Network Events")
    df = df_from(api("/api/network"))
    if df.empty:
        st.info("No network events recorded yet.")
    else:
        st.warning(f"{len(df)} outbound network event(s) detected")
        cols = [c for c in ["timestamp","machine_hostname","username","process",
                             "network_dest_ip","network_port","severity",
                             "file_source_url","reasons"] if c in df.columns]
        st.dataframe(df[cols].style.apply(color_rows,axis=1),
                     use_container_width=True, height=400)

        # Third-party downloads
        third_party = df[df.get("file_source_url","") != ""] if "file_source_url" in df.columns else pd.DataFrame()
        if not third_party.empty:
            st.subheader("🌍 Third-party downloads detected")
            for _,row in third_party.iterrows():
                with st.expander(f"⬇️ {os.path.basename(row.get('src_path','?'))} — {row.get('machine_hostname')}"):
                    st.markdown(f"**Downloaded from:** `{row.get('file_source_url')}`")
                    meta_raw = row.get("file_source_meta","")
                    if meta_raw:
                        try:
                            meta = json.loads(meta_raw) if isinstance(meta_raw,str) else meta_raw
                            st.json(meta)
                        except Exception:
                            st.code(str(meta_raw))
                    st.markdown(f"**Machine:** `{row.get('machine_hostname')}` | **User:** `{row.get('username')}`")


# ════════════════════════════════════════════════════════════
# RULE ENGINE
# ════════════════════════════════════════════════════════════
elif page == "🛡 Rule Engine":
    st.title("🛡 Rule Engine")

    tab1, tab2, tab3 = st.tabs(["📋 Rules", "🏷 Groups", "⛔ Violation Rules"])

    # ── RULES TAB ──────────────────────────────────────────────────────────────
    with tab1:
        rules  = api("/api/rules") or []
        groups = api("/api/groups") or []
        grp_map = {g["name"]: g["id"] for g in groups}
        grp_map["(no group / all IPs)"] = None

        # Filter bar
        fc1,fc2 = st.columns(2)
        filt_grp = fc1.selectbox("Filter by group", ["All groups"] + list(grp_map.keys()))
        filt_sev = fc2.selectbox("Filter by severity", ["All","CRITICAL","WARNING","INFO"])

        displayed = rules
        if filt_grp != "All groups":
            gid = grp_map.get(filt_grp)
            displayed = [r for r in rules if r.get("group_id") == gid]
        if filt_sev != "All":
            displayed = [r for r in displayed if r.get("severity") == filt_sev]

        if displayed:
            df_r = pd.DataFrame(displayed)
            st.dataframe(df_r, use_container_width=True)
            del_id = st.selectbox("Delete rule by ID", [None]+[r["id"] for r in displayed])
            tog_id = st.selectbox("Toggle enable/disable", [None]+[r["id"] for r in displayed])
            col_d, col_t = st.columns(2)
            if col_d.button("🗑 Delete rule") and del_id:
                api_delete(f"/api/rules/{del_id}")
                st.rerun()
            if col_t.button("⏸ Toggle rule") and tog_id:
                r = next((x for x in rules if x["id"]==tog_id), None)
                if r:
                    api_put(f"/api/rules/{tog_id}", {"enabled": 0 if r["enabled"] else 1})
                    st.rerun()
        else:
            st.info("No rules yet. Add one below.")

        st.divider()
        st.subheader("➕ Add new rule")
        with st.form("add_rule"):
            c1,c2,c3 = st.columns(3)
            rname  = c1.text_input("Rule name *", placeholder="Block USB from finance")
            rip    = c2.text_input("IP address", value="all",
                                   help="'all' = any machine, or specific IP like 192.168.1.5")
            rgrp   = c3.selectbox("Group (optional)", list(grp_map.keys()))
            c4,c5,c6 = st.columns(3)
            rport  = c4.text_input("Port", placeholder="80, 443, 21 — leave blank for any")
            rprot  = c5.selectbox("Protocol", ["any","TCP","UDP","HTTP","HTTPS","FTP","SMB"])
            rdir   = c6.selectbox("Direction", ["any","inbound","outbound"])
            c7,c8,c9 = st.columns(3)
            rftypes = c7.text_input("File types", value="any",
                                    placeholder=".xlsx, .pdf, .csv  or  any")
            retypes = c8.text_input("Event types", value="any",
                                    placeholder="CREATE, MOVE, USB  or  any")
            rsev    = c9.selectbox("Severity", ["WARNING","CRITICAL","INFO"])
            raction = st.selectbox("Action", ["alert","block","log_only"])

            if st.form_submit_button("Add rule"):
                if not rname:
                    st.error("Rule name is required")
                else:
                    body = {
                        "name"       : rname,
                        "ip_address" : rip,
                        "group_id"   : grp_map.get(rgrp),
                        "port"       : int(rport) if rport.strip().isdigit() else None,
                        "protocol"   : rprot,
                        "file_types" : rftypes,
                        "event_types": retypes,
                        "direction"  : rdir,
                        "action"     : raction,
                        "severity"   : rsev,
                    }
                    result = api_post("/api/rules", body)
                    if result and result.get("status") == "created":
                        st.success(f"Rule '{rname}' created (ID {result['id']})")
                        st.rerun()

    # ── GROUPS TAB ─────────────────────────────────────────────────────────────
    with tab2:
        groups = api("/api/groups") or []

        if groups:
            for g in groups:
                with st.expander(f"🏷 {g['name']}  —  {len(g.get('members',[]))} member(s)"):
                    st.caption(g.get("description",""))
                    members = g.get("members", [])
                    if members:
                        st.dataframe(pd.DataFrame(members)[["ip_address","hostname","note"]],
                                     use_container_width=True)
                    else:
                        st.info("No members yet.")

                    st.markdown("**Add IP to this group:**")
                    with st.form(f"add_member_{g['id']}"):
                        m1,m2,m3 = st.columns(3)
                        mip   = m1.text_input("IP address *")
                        mhost = m2.text_input("Hostname (optional)")
                        mnote = m3.text_input("Note")
                        if st.form_submit_button("Add"):
                            if mip:
                                api_post("/api/groups/member",
                                         {"group_id":g["id"],"ip_address":mip,
                                          "hostname":mhost,"note":mnote})
                                st.rerun()

                    if st.button(f"🗑 Delete group '{g['name']}'", key=f"del_grp_{g['id']}"):
                        api_delete(f"/api/groups/{g['id']}")
                        st.rerun()
        else:
            st.info("No groups yet.")

        st.divider()
        st.subheader("➕ Create new group")
        with st.form("add_group"):
            gname = st.text_input("Group name *", placeholder="Finance dept, Remote workers…")
            gdesc = st.text_input("Description")
            if st.form_submit_button("Create group"):
                if not gname:
                    st.error("Name required")
                else:
                    result = api_post("/api/groups",{"name":gname,"description":gdesc})
                    if result and result.get("status")=="created":
                        st.success(f"Group '{gname}' created")
                        st.rerun()

    # ── VIOLATION RULES TAB ────────────────────────────────────────────────────
    with tab3:
        vrules = api("/api/violation_rules") or []

        if vrules:
            df_vr = pd.DataFrame(vrules)
            st.dataframe(df_vr, use_container_width=True)
            vdel = st.selectbox("Delete violation rule", [None]+[r["id"] for r in vrules])
            if st.button("🗑 Delete") and vdel:
                api_delete(f"/api/violation_rules/{vdel}")
                st.rerun()
        else:
            st.info("No violation rules yet.")

        st.divider()
        st.subheader("➕ Add violation rule")
        st.caption("These rules flag files based on their name, extension, or double extension (e.g. `.txt.exe`).")
        with st.form("add_vr"):
            vrname = st.text_input("Rule name *", placeholder="Block double-extension executables")
            c1,c2 = st.columns(2)
            vr_ext  = c1.text_input("File extensions",
                                    placeholder=".exe, .bat, .ps1")
            vr_dext = c2.text_input("Double extensions",
                                    placeholder=".txt.exe, .pdf.bat, .jpg.exe")
            vr_kw   = st.text_input("Keywords in filename",
                                    placeholder="invoice, password, confidential")
            c3,c4,c5 = st.columns(3)
            vr_min  = c3.number_input("Min size (MB)", value=0.0, step=0.1)
            vr_max  = c4.number_input("Max size (MB)", value=0.0, step=1.0,
                                      help="0 = no limit")
            vr_sev  = c5.selectbox("Severity", ["CRITICAL","WARNING"])

            if st.form_submit_button("Add violation rule"):
                if not vrname:
                    st.error("Name required")
                else:
                    result = api_post("/api/violation_rules", {
                        "name"             : vrname,
                        "file_extensions"  : vr_ext,
                        "double_extensions": vr_dext,
                        "keywords"         : vr_kw,
                        "min_size_mb"      : vr_min if vr_min > 0 else None,
                        "max_size_mb"      : vr_max if vr_max > 0 else None,
                        "severity"         : vr_sev,
                    })
                    if result and result.get("status") == "created":
                        st.success(f"Violation rule '{vrname}' added")
                        st.rerun()


# ════════════════════════════════════════════════════════════
# MACHINES
# ════════════════════════════════════════════════════════════
elif page == "🖥 Machines":
    st.title("🖥 Machines")
    df = df_from(api("/api/machines"))
    if df.empty:
        st.info("No machines connected yet.")
    else:
        st.dataframe(df, use_container_width=True)
        evdf = df_from(api("/api/events",{"limit":1000}))
        if not evdf.empty and "machine_hostname" in evdf.columns:
            st.subheader("Events per machine")
            st.bar_chart(evdf["machine_hostname"].value_counts())


# ════════════════════════════════════════════════════════════
# INTEGRITY
# ════════════════════════════════════════════════════════════
elif page == "🔑 Integrity":
    st.title("🔑 Integrity Checks")
    df = df_from(api("/api/events",{"limit":500}))
    if df.empty:
        st.info("No events yet.")
    elif "integrity_status" in df.columns:
        verified   = df[df["integrity_status"]=="VERIFIED"]
        mismatched = df[df["integrity_status"]=="MISMATCH"]
        m1,m2 = st.columns(2)
        m1.metric("✅ Verified",   len(verified))
        m2.metric("❌ Mismatches", len(mismatched))
        if not mismatched.empty:
            st.error(f"{len(mismatched)} integrity failure(s) — possible tampering!")
            for _,row in mismatched.iterrows():
                with st.expander(f"❌ {row.get('machine_hostname')} | {row.get('src_path','')}"):
                    st.markdown(f"**Machine:** `{row.get('machine_hostname')}`  **User:** `{row.get('username')}`")
                    st.code(f"File      : {row.get('src_path')}\nPre-hash  : {row.get('pre_hash','N/A')}\nPost-hash : {row.get('post_hash','N/A')}", language="text")
        else:
            st.success("All integrity checks passed.")


# ════════════════════════════════════════════════════════════
# USERS
# ════════════════════════════════════════════════════════════
elif page == "👥 Users":
    st.title("👥 User Management")
    users = api("/api/users") or []
    if users:
        df_u = pd.DataFrame(users)
        st.dataframe(df_u[["id","uid","role","active","created_at"]], use_container_width=True)

        col_d, col_t = st.columns(2)
        del_uid  = col_d.selectbox("Delete user", [None]+[u["uid"] for u in users if u["uid"]!="admin"])
        tog_uid  = col_t.selectbox("Toggle active/inactive", [None]+[u["uid"] for u in users if u["uid"]!="admin"])
        if col_d.button("🗑 Delete user") and del_uid:
            row = next(x for x in users if x["uid"]==del_uid)
            api_delete(f"/api/users/{row['id']}")
            st.rerun()
        if col_t.button("⏸ Toggle") and tog_uid:
            row  = next(x for x in users if x["uid"]==tog_uid)
            api_put(f"/api/users/{row['id']}", {"active": 0 if row["active"] else 1})
            st.rerun()

    st.divider()
    st.subheader("➕ Add user")
    with st.form("add_user"):
        u1,u2,u3 = st.columns(3)
        nuid  = u1.text_input("User ID *")
        npwd  = u2.text_input("Password *", type="password")
        nrole = u3.selectbox("Role", ["client","admin"])
        if st.form_submit_button("Create user"):
            if not nuid or not npwd:
                st.error("UID and password required")
            else:
                result = api_post("/api/users",{"uid":nuid,"password":npwd,"role":nrole})
                if result and result.get("status")=="created":
                    st.success(f"User '{nuid}' created as {nrole}")
                    st.rerun()


# ── Auto-refresh ───────────────────────────────────────────────────────────────
time.sleep(REFS)
st.rerun()