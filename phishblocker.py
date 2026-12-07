import json
import os
import re
import pandas as pd
import streamlit as st

# --- PAGE CONFIG ---
st.set_page_config(
    page_title="PhishBlocker-AI | Threat Defense",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- CUSTOM CYBERSECURITY UI STYLING ---
st.markdown("""
    <style>
    .main {
        background-color: #0E1117;
    }
    .stMetric {
        background-color: #161B22;
        border: 1px solid #30363D;
        padding: 15px;
        border-radius: 10px;
    }
    .shield-header {
        background: linear-gradient(90deg, #0D1117 0%, #161B22 100%);
        border: 1px solid #238636;
        padding: 20px;
        border-radius: 12px;
        margin-bottom: 20px;
    }
    .status-safe {
        background-color: rgba(35, 134, 54, 0.15);
        border-left: 5px solid #238636;
        padding: 15px;
        border-radius: 8px;
        color: #E6EDF3;
    }
    .status-danger {
        background-color: rgba(218, 54, 51, 0.15);
        border-left: 5px solid #DA3633;
        padding: 15px;
        border-radius: 8px;
        color: #E6EDF3;
    }
    </style>
""", unsafe_allow_html=True)

TRUSTED_FILE = "trusted.json"
QUARANTINE_FILE = "quarantine.json"
TICKETS_FILE = "tickets.csv"

# --- DATA PERSISTENCE ---
def load_json(filename, default_data):
    if os.path.exists(filename):
        with open(filename, "r") as f:
            return json.load(f)
    return default_data

def save_json(filename, data):
    with open(filename, "w") as f:
        json.dump(data, f, indent=4)

trusted_senders = load_json(TRUSTED_FILE, ["bank@chase.com", "+15550199", "mom@gmail.com"])
quarantined_msgs = load_json(QUARANTINE_FILE, [])

if "total_scanned" not in st.session_state:
    st.session_state.total_scanned = len(quarantined_msgs) + 3

# --- AI & HEURISTIC SCANNER ---
def analyze_threat(sender: str, message: str):
    # Try real Gemini AI first if API key is configured
    try:
        if "GEMINI_API_KEY" in st.secrets and "paste_your" not in st.secrets["GEMINI_API_KEY"]:
            client = genai.Client(api_key=st.secrets["GEMINI_API_KEY"])
            prompt = f"""
            Analyze this message from an unknown sender for phishing/scam risks.
            Sender: {sender}
            Message: {message}
            
            Format strictly as 3 concise bullet points:
            - **Risk Level:** [LOW / MEDIUM / HIGH]
            - **Detected Red Flags:** [Explain spoofing, urgency, or suspicious links]
            - **Recommended Action:** [Block & Delete / Review Carefully]
            """
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )
            return response.text, "Gemini 2.5 Flash AI"
    except Exception:
        pass

    # Built-in fallback scanner if API key is not added yet
    flags = []
    urgency = ["urgent", "suspended", "verify", "immediately", "winner", "click", "password", "locked", "pin", "gift card"]
    if any(w in message.lower() for w in urgency):
        flags.append("High-pressure or urgent language designed to cause panic.")
    if re.search(r"http[s]?://|bit\.ly|tinyurl|\.xyz|\.info", message.lower()):
        flags.append("Contains an unverified external or shortened link.")
    if "@" in sender and re.search(r"[0-9]", sender.split("@")[0]):
        flags.append("Sender address contains suspicious numbers or domain spoofing.")

    risk = "HIGH" if len(flags) >= 2 else ("MEDIUM" if len(flags) == 1 else "LOW")
    flag_text = " ".join(flags) if flags else "No obvious phishing links detected, but sender is not in your Safe List."
    report = f"""
    - **Risk Level:** {risk}
    - **Detected Red Flags:** {flag_text}
    - **Recommended Action:** Keep Quarantined unless you recognize this sender.
    """
    return report, "Heuristic Shield Engine"

# --- SIDEBAR: TRUSTED SAFE LIST ---
with st.sidebar:
    st.image("https://icons8.com", width=60)
    st.title("Safe List Vault")
    st.caption("Only contacts here bypass the AI quarantine shield.")

    with st.form("add_contact_form", clear_on_submit=True):
        new_contact = st.text_input("Add Email or Phone:", placeholder="e.g., alerts@bank.com")
        submitted = st.form_submit_button("➕ Add to Safe List", use_container_width=True)
        if submitted and new_contact:
            clean = new_contact.strip().lower()
            if clean not in trusted_senders:
                trusted_senders.append(clean)
                save_json(TRUSTED_FILE, trusted_senders)
                st.success(f"Added `{clean}`")
                st.rerun()

    st.divider()
    st.subheader(f"Verified Contacts ({len(trusted_senders)})")
    for idx, contact in enumerate(trusted_senders):
        col_a, col_b = st.columns([4, 1])
        col_a.markdown(f"✅ `{contact}`")
        if col_b.button("✖", key=f"rem_{idx}", help="Remove contact"):
            trusted_senders.pop(idx)
            save_json(TRUSTED_FILE, trusted_senders)
            st.rerun()

# --- MAIN HEADER & METRICS ---
st.markdown("""
    <div class="shield-header">
        <h1 style="margin:0; color:#58A6FF;">🛡️ PhishBlocker-AI</h1>
        <p style="margin:5px 0 0 0; color:#8B949E;">Zero-Trust Communication Firewall & Real-Time Phishing Analyzer</p>
    </div>
""", unsafe_allow_html=True)

m1, m2, m3 = st.columns(3)
m1.metric("🛡️ Trusted Contacts", len(trusted_senders), "Protected")
m2.metric("🚨 Quarantined Threats", len(quarantined_msgs), "Blocked", delta_color="inverse")
m3.metric("🔍 Messages Analyzed", st.session_state.total_scanned, "Active")

st.write("")

# --- MAIN TABS ---
tab1, tab2, tab3 = st.tabs([
    "🔍 Live Threat Scanner",
    f"🚨 Quarantine Vault ({len(quarantined_msgs)})",
    "🎫 Support Tickets"
])

# TAB 1: SCANNER
with tab1:
    st.subheader("Inspect Incoming Message")
    
    # Quick-fill demo buttons for testing
    d1, d2, _ = st.columns([1.2, 1.2, 2])
    if d1.button("🧪 Load Sample Scam", use_container_width=True):
        st.session_state.demo_sender = "security@paypa1-verify.com"
        st.session_state.demo_msg = "URGENT: Your account has been suspended! Click here immediately to verify your password: http://bit.ly"
    if d2.button("🧪 Load Trusted Msg", use_container_width=True):
        st.session_state.demo_sender = trusted_senders[0] if trusted_senders else "mom@gmail.com"
        st.session_state.demo_msg = "Hey! Just checking in to see if you are free for dinner tonight."

    sender_input = st.text_input(
        "Sender Email or Phone Number",
        value=st.session_state.get("demo_sender", ""),
        placeholder="e.g., support@amaz0n-billing.com or +15550199"
    )
    message_input = st.text_area(
        "Message Body",
        value=st.session_state.get("demo_msg", ""),
        height=130,
        placeholder="Paste suspicious SMS, email text, or link here..."
    )

    if st.button("🚀 Run Security Scan", type="primary", use_container_width=True):
        clean_sender = sender_input.strip().lower()
        if not clean_sender or not message_input:
            st.warning("Please enter both a sender and message content to scan.")
        else:
            st.session_state.total_scanned += 1
            if clean_sender in trusted_senders:
                st.markdown(f"""
                    <div class="status-safe">
                        <h4 style="margin:0; color:#3FB950;">✅ VERIFIED SAFE — DELIVERED</h4>
                        <p style="margin:5px 0 0 0;">Sender <b>{clean_sender}</b> matched your Trusted Safe List. Zero phishing risk detected.</p>
                    </div>
                """, unsafe_allow_html=True)
            else:
                with st.spinner("Isolating unknown sender & running AI threat scan..."):
                    report, engine = analyze_threat(clean_sender, message_input)
                
                st.markdown(f"""
                    <div class="status-danger">
                        <h4 style="margin:0; color:#F85149;">🚨 BLOCKED & MOVED TO QUARANTINE</h4>
                        <p style="margin:5px 0 0 0;">Sender <b>{clean_sender}</b> is not on your Safe List. Analyzed by <i>{engine}</i>.</p>
                    </div>
                """, unsafe_allow_html=True)
                st.write("")
                st.markdown(report)

                quarantined_msgs.append({
                    "sender": clean_sender,
                    "message": message_input,
                    "analysis": report
                })
                save_json(QUARANTINE_FILE, quarantined_msgs)

# TAB 2: QUARANTINE VAULT
with tab2:
    st.subheader("Quarantined Communications")
    st.caption("Messages from unknown senders are held here so they cannot steal your data.")
    
    if not quarantined_msgs:
        st.success("🎉 Your Quarantine Vault is clean! No blocked threats waiting.")
    else:
        for i, item in enumerate(quarantined_msgs):
            with st.container(border=True):
                c1, c2 = st.columns([3, 1])
                c1.markdown(f"**From:** `{item['sender']}`")
                c1.write(f"**Content:** {item['message']}")
                with c1.expander("View AI Threat Breakdown"):
                    st.markdown(item["analysis"])
                
                if c2.button("✅ Trust Sender", key=f"trust_{i}", use_container_width=True):
                    if item["sender"] not in trusted_senders:
                        trusted_senders.append(item["sender"])
                        save_json(TRUSTED_FILE, trusted_senders)
                    quarantined_msgs.pop(i)
                    save_json(QUARANTINE_FILE, quarantined_msgs)
                    st.rerun()
                if c2.button("🗑️ Delete Threat", key=f"del_{i}", use_container_width=True):
                    quarantined_msgs.pop(i)
                    save_json(QUARANTINE_FILE, quarantined_msgs)
