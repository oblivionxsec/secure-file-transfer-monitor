import streamlit as st
import json, os
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RULES_FILE = os.path.join(BASE_DIR, "rules", "rules.json")
GROUPS_FILE = os.path.join(BASE_DIR, "rules", "groups.json")
LOG_FILE = os.path.join(BASE_DIR, "logs", "events.json")


# ---------- UTIL ----------
def load(file):
    if not os.path.exists(file):
        return []
    with open(file, "r") as f:
        try:
            return json.load(f)
        except:
            return []


# ---------- STYLE ----------
st.set_page_config(layout="wide")

st.markdown("""
<style>
body {
    background-color: #0e1117;
}
.card {
    background: #1c1f26;
    padding: 15px;
    border-radius: 12px;
    text-align: center;
}
.badge-high {color: #ff4b4b; font-weight: bold;}
.badge-medium {color: #ffa600; font-weight: bold;}
.badge-low {color: #00c853; font-weight: bold;}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ SFTS Security Dashboard")

menu = st.sidebar.radio("Navigation", ["Dashboard", "Rules", "Groups", "Logs"])


# ================= DASHBOARD =================
if menu == "Dashboard":

    logs = load(LOG_FILE)
    df = pd.DataFrame(logs) if logs else pd.DataFrame()

    st.subheader("📊 Live Overview")

    c1, c2, c3, c4 = st.columns(4)

    total = len(df)
    high = len(df[df["severity"] == "high"]) if not df.empty else 0
    medium = len(df[df["severity"] == "medium"]) if not df.empty else 0
    usb = len(df[df.get("source") == "usb"]) if not df.empty else 0

    c1.metric("Events", total)
    c2.metric("🔴 High", high)
    c3.metric("🟡 Medium", medium)
    c4.metric("💾 USB", usb)

    # 🚨 ALERT BANNER
    if high > 0:
        st.error(f"🚨 {high} HIGH severity events detected!")

    # 📈 Charts
    if not df.empty:
        st.subheader("📈 Activity")

        col1, col2 = st.columns(2)

        with col1:
            st.bar_chart(df["severity"].value_counts())

        if "event" in df.columns:
            with col2:
                st.bar_chart(df["event"].value_counts())

    # 🕐 Recent Events
    st.subheader("🕐 Recent Events")

    if not df.empty:

        def format_sev(val):
            if val == "high":
                return f"<span class='badge-high'>HIGH</span>"
            elif val == "medium":
                return f"<span class='badge-medium'>MEDIUM</span>"
            return f"<span class='badge-low'>LOW</span>"

        df_display = df.tail(50).copy()

        if "severity" in df_display.columns:
            df_display["severity"] = df_display["severity"].apply(format_sev)

        st.write(df_display.to_html(escape=False, index=False), unsafe_allow_html=True)
    else:
        st.info("No events yet")


# ================= RULES =================
elif menu == "Rules":

    st.subheader("⚙️ Rule Engine")

    rules = load(RULES_FILE)

    # ➕ Add Rule
    with st.expander("➕ Create Rule"):

        col1, col2 = st.columns(2)

        with col1:
            name = st.text_input("Rule Name")
            file_type = st.text_input("File Type (.exe)")
            event = st.selectbox("Event", ["created", "modified", "deleted"])

        with col2:
            source = st.selectbox("Source", ["web", "usb", "local"])
            severity = st.selectbox("Severity", ["low", "medium", "high"])
            ip_scope = st.selectbox("Scope", ["all", "specific", "group"])

        if st.button("Add Rule"):
            rules.append({
                "id": len(rules) + 1,
                "name": name,
                "file_type": file_type,
                "event": event,
                "source": source,
                "severity": severity,
                "ip_scope": ip_scope
            })

            with open(RULES_FILE, "w") as f:
                json.dump(rules, f, indent=4)

            st.success("Rule Added")
            st.rerun()

    st.divider()

    # 📋 Display Rules
    if rules:
        df = pd.DataFrame(rules)
        st.dataframe(df, use_container_width=True)
    else:
        st.info("No rules yet")


# ================= GROUPS =================
elif menu == "Groups":

    st.subheader("👥 Machine Groups")

    groups = load(GROUPS_FILE)

    with st.expander("➕ Create Group"):
        name = st.text_input("Group Name")
        ips = st.text_area("IPs")

        if st.button("Create Group"):
            groups.append({
                "group_name": name,
                "ips": ips.split(",")
            })

            with open(GROUPS_FILE, "w") as f:
                json.dump(groups, f, indent=4)

            st.success("Group Created")
            st.rerun()

    if groups:
        st.dataframe(pd.DataFrame(groups), use_container_width=True)
    else:
        st.info("No groups yet")


# ================= LOGS =================
elif menu == "Logs":

    st.subheader("📑 Logs")

    logs = load(LOG_FILE)

    if logs:
        df = pd.DataFrame(logs)

        # 🔍 Filters
        col1, col2 = st.columns(2)

        severity_filter = col1.selectbox("Severity", ["All", "high", "medium", "low"])
        search = col2.text_input("Search file path")

        if severity_filter != "All":
            df = df[df["severity"] == severity_filter]

        if search:
            df = df[df["file"].str.contains(search, case=False, na=False)]

        st.dataframe(df, use_container_width=True)
    else:
        st.info("No logs yet")