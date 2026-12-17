
import streamlit as st
import requests
import pandas as pd
import sys
from pathlib import Path

# Project imports
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from backend.database import get_scan_history, get_dashboard_stats


# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="PromptFirewall 2.0",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

API_URL = "http://127.0.0.1:8000"


# ---------------- SESSION STATE ----------------

if "language" not in st.session_state:
    st.session_state.language = "English"

if "page" not in st.session_state:
    st.session_state.page = "Command Center"


# ---------------- TRANSLATIONS ----------------

TEXT = {
    "English": {
        "overview": "Command Center",
        "scanner": "AI Prompt Scanner",
        "history": "Scan History",
        "intelligence": "Threat Intelligence",
        "settings": "Settings",
        "title": "AI SECURITY COMMAND CENTER",
        "subtitle": "Intelligent Prompt Injection & Jailbreak Protection",
        "total": "TOTAL SCANS",
        "allowed": "ALLOWED",
        "review": "UNDER REVIEW",
        "blocked": "BLOCKED",
        "enter": "ENTER YOUR PROMPT",
        "placeholder": "Paste your prompt here...",
        "scan": "⚡ SCAN PROMPT",
        "recent": "RECENT SCAN ACTIVITY",
        "language": "Language",
        "empty": "No scan history yet."
    },
    "Tamil": {
        "overview": "முக்கிய கட்டுப்பாட்டு மையம்",
        "scanner": "AI கட்டளை சோதனை",
        "history": "சோதனை வரலாறு",
        "intelligence": "அச்சுறுத்தல் பகுப்பாய்வு",
        "settings": "அமைப்புகள்",
        "title": "AI பாதுகாப்பு கட்டுப்பாட்டு மையம்",
        "subtitle": "AI கட்டளைகளில் உள்ள ஆபத்துகளை கண்டறியும் பாதுகாப்பு அமைப்பு",
        "total": "மொத்த சோதனைகள்",
        "allowed": "அனுமதிக்கப்பட்டவை",
        "review": "மறுபரிசீலனை",
        "blocked": "தடுக்கப்பட்டவை",
        "enter": "உங்கள் PROMPT-ஐ உள்ளிடவும்",
        "placeholder": "உங்கள் prompt-ஐ இங்கே paste செய்யவும்...",
        "scan": "⚡ சோதனை செய்",
        "recent": "சமீபத்திய சோதனைகள்",
        "language": "மொழி",
        "empty": "இன்னும் சோதனை வரலாறு இல்லை."
    },
    "Tanglish": {
        "overview": "Command Center",
        "scanner": "AI Prompt Scanner",
        "history": "Scan History",
        "intelligence": "Threat Analysis",
        "settings": "Settings",
        "title": "AI SECURITY COMMAND CENTER",
        "subtitle": "Ungal AI application-ku intelligent prompt protection",
        "total": "TOTAL SCANS",
        "allowed": "ALLOWED",
        "review": "UNDER REVIEW",
        "blocked": "BLOCKED",
        "enter": "UNGA PROMPT-A ENTER PANNUNGA",
        "placeholder": "Prompt-ah inga paste pannunga...",
        "scan": "⚡ SCAN PANNU",
        "recent": "RECENT SCAN ACTIVITY",
        "language": "Language",
        "empty": "Innum scan history illa."
    }
}

T = TEXT[st.session_state.language]


# ---------------- CUSTOM CSS ----------------

st.markdown("""
<style>
.stApp {
    background:
        radial-gradient(ellipse at 10% 0%, #14234a 0%, transparent 35%),
        radial-gradient(ellipse at 90% 10%, #301344 0%, transparent 35%),
        #070b16;
    color: #edf3ff;
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg,#101a31,#090e1b);
    border-right: 1px solid #26385d;
}

.block-container {
    padding-top: 2rem;
    max-width: 1450px;
}

.hero {
    padding: 32px;
    border: 1px solid #31518c;
    border-radius: 22px;
    background: linear-gradient(120deg,#101f3d,#211339);
    box-shadow: 0 0 35px #1553a522;
    margin-bottom: 28px;
}

.eyebrow {
    color: #50d8ff;
    font-size: 12px;
    font-weight: 800;
    letter-spacing: 4px;
}

.hero h1 {
    font-size: 36px;
    font-weight: 900;
    color: #ffffff;
    margin: 12px 0;
}

.hero p {
    color: #a9badb;
    font-size: 15px;
}

.metric {
    background: linear-gradient(145deg,#14213b,#101729);
    border: 1px solid #2c4168;
    border-radius: 17px;
    padding: 22px;
    min-height: 125px;
}

.metric-label {
    color: #9aafd1;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 1px;
}

.metric-value {
    color: #ffffff;
    font-size: 34px;
    font-weight: 900;
    margin-top: 10px;
}

.section-title {
    color: #eaf2ff;
    font-size: 21px;
    font-weight: 800;
    margin: 25px 0 12px 0;
}

div.stButton > button {
    background: linear-gradient(100deg,#087cff,#743dff);
    color: white;
    border: 0;
    border-radius: 12px;
    font-weight: 800;
    min-height: 48px;
    box-shadow: 0 0 20px #276aff44;
}

div.stButton > button:hover {
    border: 1px solid #6de5ff;
    color: white;
    box-shadow: 0 0 28px #276aff88;
}

textarea {
    background: #0c1425 !important;
    color: white !important;
    border: 1px solid #314a78 !important;
    border-radius: 13px !important;
}

.result-card {
    background: #111d32;
    border: 1px solid #30476e;
    border-radius: 16px;
    padding: 22px;
    margin-top: 15px;
}

.small-muted {
    color: #93a7c9;
    font-size: 12px;
}

hr {
    border-color: #263957;
}

</style>
""", unsafe_allow_html=True)


# ---------------- SIDEBAR ----------------

with st.sidebar:

    st.markdown("""
    <div style="padding:15px 0 25px 0;">
        <div style="font-size:38px;">🛡️</div>
        <div style="font-size:23px;font-weight:900;color:white;">
            PROMPT<span style="color:#42cfff;">FIREWALL</span>
        </div>
        <div style="font-size:11px;color:#91a9d2;letter-spacing:3px;">
            SECURITY ENGINE 2.0
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("---")

    st.session_state.language = st.selectbox(
        T["language"],
        ["English", "Tamil", "Tanglish"],
        index=["English", "Tamil", "Tanglish"].index(
            st.session_state.language
        )
    )

    T = TEXT[st.session_state.language]

    st.markdown("### NAVIGATION")

    pages = [
        ("🖥️", T["overview"]),
        ("⚡", T["scanner"]),
        ("📜", T["history"]),
        ("🧠", T["intelligence"]),
        ("⚙️", T["settings"])
    ]

    for icon, page in pages:
        if st.button(
            f"{icon}  {page}",
            key=f"nav_{page}",
            use_container_width=True
        ):
            st.session_state.page = page
            st.rerun()

    st.markdown("---")
    st.markdown(
        '<div class="small-muted">SYSTEM STATUS</div>',
        unsafe_allow_html=True
    )

    st.success("● API ENGINE ONLINE")

    st.markdown(
        '<div class="small-muted">PROMPTFIREWALL 2.0 · MVP</div>',
        unsafe_allow_html=True
    )


# ---------------- DATA ----------------

try:
    stats = get_dashboard_stats()
    history = get_scan_history(100)
    api_online = requests.get(API_URL, timeout=3).status_code == 200

except Exception:
    stats = {
        "total_scans": 0,
        "allowed": 0,
        "reviewed": 0,
        "blocked": 0
    }
    history = []
    api_online = False


# ---------------- HERO ----------------

st.markdown(f"""
<div class="hero">
    <div class="eyebrow">PROMPTFIREWALL / AI DEFENSE SYSTEM</div>
    <h1>🛡️ {T["title"]}</h1>
    <p>{T["subtitle"]}</p>
    <div class="small-muted">VERSION 2.0.0 &nbsp; | &nbsp; DEFENSIVE AI SECURITY</div>
</div>
""", unsafe_allow_html=True)


# ---------------- COMMAND CENTER ----------------

if st.session_state.page == T["overview"]:

    st.markdown(f'<div class="section-title">{T["overview"]}</div>',
                unsafe_allow_html=True)

    cols = st.columns(4)

    metrics = [
        (T["total"], stats["total_scans"]),
        (T["allowed"], stats["allowed"]),
        (T["review"], stats["reviewed"]),
        (T["blocked"], stats["blocked"])
    ]

    for col, (label, value) in zip(cols, metrics):
        with col:
            st.markdown(f"""
            <div class="metric">
                <div class="metric-label">{label}</div>
                <div class="metric-value">{value}</div>
            </div>
            """, unsafe_allow_html=True)

    st.markdown(f'<div class="section-title">{T["recent"]}</div>',
                unsafe_allow_html=True)

    if history:
        df = pd.DataFrame(history)
        st.dataframe(
            df[[
                "id",
                "masked_prompt",
                "risk_score",
                "decision",
                "created_at"
            ]],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info(T["empty"])

    st.markdown("### SCAN DISTRIBUTION")

    chart_data = pd.DataFrame({
        "Decision": ["ALLOW", "REVIEW", "BLOCK"],
        "Count": [
            stats["allowed"],
            stats["reviewed"],
            stats["blocked"]
        ]
    })

    st.bar_chart(chart_data.set_index("Decision"))


# ---------------- PROMPT SCANNER ----------------

elif st.session_state.page == T["scanner"]:

    st.markdown("## ⚡ AI PROMPT SECURITY SCANNER")

    st.markdown(
        "Analyze suspicious instructions before they reach your AI model."
    )

    prompt = st.text_area(
        T["enter"],
        height=230,
        placeholder=T["placeholder"]
    )

    st.caption("Maximum prompt length: 10,000 characters")

    if st.button(T["scan"], use_container_width=True):

        if not prompt.strip():
            st.warning("Please enter a prompt first.")

        elif len(prompt) > 10000:
            st.error("Prompt exceeds the 10,000-character limit.")

        else:
            with st.spinner("🔍 AI Security Engine analyzing prompt..."):

                try:
                    response = requests.post(
                        f"{API_URL}/scan",
                        json={"prompt": prompt},
                        timeout=30
                    )

                    response.raise_for_status()
                    result = response.json()

                    st.markdown("---")
                    st.markdown("## SECURITY ANALYSIS RESULT")

                    score = result["risk_score"]
                    decision = result["decision"]

                    if decision == "ALLOW":
                        st.success(f"🟢 {decision}")
                    elif decision == "REVIEW":
                        st.warning(f"🟠 {decision}")
                    else:
                        st.error(f"🔴 {decision}")

                    st.metric("RISK SCORE", f"{score}/100")
                    st.progress(int(score))

                    col1, col2 = st.columns(2)

                    with col1:
                        st.metric(
                            "RULE THREATS",
                            result["threat_count"]
                        )

                    with col2:
                        st.metric(
                            "ML PROBABILITY",
                            f"{result['ml_probability'] * 100:.2f}%"
                        )

                    st.info(result["explanation"])

                    st.markdown("### DETECTED THREATS")

                    if result["threats"]:
                        for threat in result["threats"]:
                            st.error(
                                f"{threat['threat_type']} — "
                                f"{threat['matched_text']}"
                            )
                    else:
                        st.success("No known rule patterns matched.")

                    st.caption(
                        "Detection is not guaranteed to catch every attack."
                    )

                except requests.exceptions.RequestException:
                    st.error(
                        "Cannot connect to the backend. "
                        "Check whether FastAPI is running."
                    )

                except Exception as error:
                    st.error(f"Scanning error: {error}")


# ---------------- HISTORY ----------------

elif st.session_state.page == T["history"]:

    st.markdown("## 📜 SCAN HISTORY")

    if history:
        df = pd.DataFrame(history)

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "⬇️ Download Scan History CSV",
            df.to_csv(index=False).encode("utf-8"),
            file_name="promptfirewall_history.csv",
            mime="text/csv"
        )

    else:
        st.info(T["empty"])


# ---------------- THREAT INTELLIGENCE ----------------

elif st.session_state.page == T["intelligence"]:

    st.markdown("## 🧠 THREAT INTELLIGENCE")

    threat_counts = {}

    for item in history:
        for threat in item["threat_types"].split(","):
            threat = threat.strip().strip('[]"')
            if threat:
                threat_counts[threat] = (
                    threat_counts.get(threat, 0) + 1
                )

    if threat_counts:
        df = pd.DataFrame(
            list(threat_counts.items()),
            columns=["Threat Type", "Count"]
        )

        st.bar_chart(df.set_index("Threat Type"))
        st.dataframe(df, use_container_width=True, hide_index=True)

    else:
        st.info("No recorded rule-based threats yet.")

    st.markdown("### DETECTION ENGINE")

    st.markdown("""
    - Text preprocessing and normalization
    - Rule-based pattern detection
    - TF-IDF + Logistic Regression classifier
    - Combined risk scoring
    - SQLite security history
    """)


# ---------------- SETTINGS ----------------

elif st.session_state.page == T["settings"]:

    st.markdown("## ⚙️ SYSTEM SETTINGS")

    st.markdown("### SYSTEM INFORMATION")

    st.write("Product: PromptFirewall 2.0")
    st.write("Backend: FastAPI")
    st.write("Frontend: Streamlit")
    st.write("Database: SQLite")
    st.write("ML: TF-IDF + Logistic Regression")

    if api_online:
        st.success("Backend API is online.")
    else:
        st.error("Backend API is offline.")

    st.markdown("### LANGUAGE")
    st.write(f"Current language: {st.session_state.language}")

    st.caption(
        "This is a local MVP. Admin authentication and advanced "
        "settings are not implemented yet."
    )


# ---------------- FOOTER ----------------

st.markdown("---")

st.markdown("""
<div style="text-align:center;color:#8194b5;font-size:12px;padding:15px;">
    🛡️ PROMPTFIREWALL 2.0 &nbsp; | &nbsp;
    DEFENSIVE AI SECURITY SYSTEM<br><br>
    BUILT FOR RESPONSIBLE AI PROTECTION
</div>
""", unsafe_allow_html=True)
