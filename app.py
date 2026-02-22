import streamlit as st
import pandas as pd
import pickle
import re
import sqlite3
import hashlib
import os
from datetime import datetime
from urllib.parse import urlparse

# ==========================================
# 1. DATABASE MANAGEMENT (Robust & Error-Proof)
# ==========================================
def init_db():
    """Initialize database with correct schema."""
    conn = sqlite3.connect('shieldai.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS history (username TEXT, url TEXT, result TEXT, score REAL, timestamp TEXT)''')
    conn.commit()
    conn.close()

def wipe_database():
    """Nuclear option to fix corruption errors."""
    if os.path.exists("shieldai.db"):
        os.remove("shieldai.db")
    init_db()

def register_user(username, password):
    """Registers a new user with SHA-256 hashing."""
    conn = sqlite3.connect('shieldai.db')
    try:
        c = conn.cursor()
        hashed = hashlib.sha256(password.encode()).hexdigest()
        c.execute("INSERT INTO users VALUES (?, ?)", (username, hashed))
        conn.commit()
        return True
    except:
        return False
    finally:
        conn.close()

def authenticate_user(username, password):
    """Verifies login credentials."""
    conn = sqlite3.connect('shieldai.db')
    c = conn.cursor()
    hashed = hashlib.sha256(password.encode()).hexdigest()
    c.execute("SELECT * FROM users WHERE username=? AND password=?", (username, hashed))
    user = c.fetchone()
    conn.close()
    return user is not None

def log_scan(username, url, result, score):
    """Logs the scan result to history."""
    try:
        conn = sqlite3.connect('shieldai.db')
        c = conn.cursor()
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        c.execute("INSERT INTO history (username, url, result, score, timestamp) VALUES (?, ?, ?, ?, ?)", 
                     (username, str(url), str(result), float(score), timestamp))
        conn.commit()
        conn.close()
        return True
    except:
        return False

def get_user_history(username):
    """Fetches history and cleans up any corrupted text characters."""
    try:
        conn = sqlite3.connect('shieldai.db')
        # This lambda function ignores bad characters to prevent app crashes
        conn.text_factory = lambda b: b.decode(errors = 'ignore')
        df = pd.read_sql_query("SELECT timestamp, url, result, score FROM history WHERE username=? ORDER BY timestamp DESC", conn, params=(username,))
        conn.close()
        if not df.empty:
            df.columns = ['Time Scanned', 'Target URL', 'Verdict', 'Risk Score']
        return df
    except:
        return pd.DataFrame()

# Initialize Database on App Start
init_db()

# ==========================================
# 2. INTELLIGENCE ENGINE (The "Genius" Logic)
# ==========================================
@st.cache_resource
def get_model():
    """Loads the ML model if available."""
    try:
        with open('phishing_detector_model.pkl', 'rb') as f:
            return pickle.load(f)
    except:
        return None

# --- A. SEMANTIC REGEX PATTERNS ---
# Catches concepts (Greed, Urgency) instead of just single words
CONCEPTS = {
    'GREED': re.compile(r"(gift|prize|bonus|free|giveaway|winner|cash|reward|btc|crypto|claim|money)", re.IGNORECASE),
    # Added: 'alert', 'signin', 'account', 'security'
    'URGENCY': re.compile(r"(verify|update|suspend|limit|secure|security|login|signin|confirm|action|required|blocked|unusual|alert|account)", re.IGNORECASE),
    'IP_ADDR': re.compile(r'(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}'),
    'TARGETS': re.compile(r"(amazon|paypal|google|apple|facebook|netflix|bank|razorpay|hdfc|sbi|icici)", re.IGNORECASE)
}

# --- B. REPUTATION KNOWLEDGE BASE ---
# Trusted domains to prevent False Positives (The "BookMyShow" Fix)
TRUSTED_DOMAINS = {
    'google.com', 'youtube.com', 'facebook.com', 'amazon.com', 'aws.amazon.com', 'microsoft.com', 
    'github.com', 'linkedin.com', 'razorpay.com', 'paypal.com', 'hdfcbank.com', 'icicibank.com', 
    'sbi.co.in', 'bookmyshow.com', 'netflix.com', 'instagram.com', 'twitter.com', 'x.com', 
    'flipkart.com', 'zomato.com', 'swiggy.com', 'myshopify.com', 'wikipedia.org'
}

def extract_features(url):
    """Extracts features for the ML Model."""
    features = {}
    features['url_length'] = len(url)
    features['dot_count'] = url.count('.')
    features['at_symbol'] = 1 if "@" in url else 0
    features['is_ip'] = 1 if CONCEPTS['IP_ADDR'].search(url) else 0
    
    # Semantic Keyword Counting
    count = 0
    if CONCEPTS['GREED'].search(url): count += 1
    if CONCEPTS['URGENCY'].search(url): count += 1
    features['keyword_count'] = count
    
    features['is_https'] = 1 if urlparse(url).scheme == 'https' else 0
    return pd.DataFrame([features])

def heuristic_audit(url):
    """Performs a manual security audit using Regex."""
    score, triggers = 0.0, []
    url_low = url.lower()
    
    # 1. Technical Checks
    if "@" in url: score += 0.90; triggers.append("Obfuscated URL (@)")
    if CONCEPTS['IP_ADDR'].search(url): score += 0.95; triggers.append("IP Address Detected")
    
    # 2. Semantic Checks
    if CONCEPTS['GREED'].search(url):
        score += 0.80; triggers.append("Suspicious Promotional Content")
        
    if CONCEPTS['URGENCY'].search(url):
        matches = CONCEPTS['URGENCY'].findall(url)
        # Even 1 match is suspicious if it's 'signin' or 'alert'
        if len(matches) >= 1: 
            score += 0.85; triggers.append(f"Urgency/Login Keywords Detected ({len(matches)})")
            
    # 3. Structural Checks
    if url_low.count('-') >= 3: score += 0.75; triggers.append("Excessive Hyphenation")
    
    # 4. Brand Spoofing Check (THE FIX)
    # If Amazon/Google is found, we check for hyphens OR dots.
    if CONCEPTS['TARGETS'].search(url):
        # Fail if: 3+ dots OR 1+ hyphens (Real amazon.com has NO hyphens)
        if url_low.count('.') >= 3 or url_low.count('-') >= 1 or score > 0.5:
             score += 0.95; triggers.append("Brand Impersonation (Hyphen/Dot Attack)")

    return min(score, 1.0), triggers

def is_valid_url(url):
    """Basic URL format validation."""
    regex = re.compile(
        r'^(?:http|ftp)s?://' 
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:[A-Z]{2,6}\.?|[A-Z0-9-]{2,}\.?)|' 
        r'localhost|' 
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})' 
        r'(?::\d+)?' 
        r'(?:/?|[/?]\S+)$', re.IGNORECASE)
    return re.match(regex, url) is not None

# ==========================================
# 3. UI & DASHBOARD CONFIGURATION
# ==========================================
st.set_page_config(
    page_title="ShieldAI | Advanced Phishing Defense", 
    page_icon="🛡️", 
    layout="wide",
    initial_sidebar_state="expanded"
)

# Session State Management
if 'auth_status' not in st.session_state: st.session_state['auth_status'] = False
if 'user' not in st.session_state: st.session_state['user'] = None

def render_login():
    """Renders the Login/Register Page with Confirm Password validation."""
    col1, col2, col3 = st.columns([1,1.2,1])
    with col2:
        st.image("https://cdn-icons-png.flaticon.com/512/2092/2092663.png", width=80)
        st.markdown("<h1 style='text-align: center;'>ShieldAI Secure Access</h1>", unsafe_allow_html=True)
        
        tab1, tab2 = st.tabs(["🔐 Login", "📝 Register"])
        
        # --- LOGIN TAB (Unchanged) ---
        with tab1:
            with st.form("login"):
                u = st.text_input("Username")
                p = st.text_input("Password", type="password")
                if st.form_submit_button("Access Dashboard", use_container_width=True):
                    if authenticate_user(u, p):
                        st.session_state.auth_status = True
                        st.session_state.user = u
                        st.rerun()
                    else: st.error("❌ Invalid Credentials")
        
        # --- REGISTER TAB (Updated) ---
        with tab2:
            with st.form("reg"):
                nu = st.text_input("New Username")
                np = st.text_input("New Password (min 8 chars)", type="password")
                cp = st.text_input("Confirm Password", type="password")  # <--- NEW FIELD
                
                if st.form_submit_button("Create Account", use_container_width=True):
                    if np != cp:
                        st.error("⚠️ Passwords do not match!")
                    elif len(np) < 8: 
                        st.error("⚠️ Password too short! Must be at least 8 characters.")
                    elif register_user(nu, np): 
                        st.success("✅ Registered! Please Login.")
                    else: 
                        st.error("⚠️ Username taken.")

def render_dashboard():
    """Renders the Main Dashboard."""
    model = get_model()
    
    # --- SIDEBAR CONFIGURATION ---
    with st.sidebar:
        st.image("https://cdn-icons-png.flaticon.com/512/2092/2092663.png", width=50)
        st.header(f"👤 {st.session_state.user}")
        st.caption("Security Analyst")
        st.markdown("---")
        
        menu = st.radio("Navigation", ["🔍 New Scan", "📜 Scan History"])
        
        st.markdown("---")
        st.info("ℹ️ **Instructions:**\n1. Select 'New Scan'.\n2. Enter URL.\n3. Click Analyze.")
        
        st.markdown("---")
        if st.button("⚠️ Reset Database", help="Click if History gives errors"):
            wipe_database()
            st.warning("Database reset.")
            st.session_state.auth_status = False
            st.rerun()
            
        if st.button("🚪 Logout", use_container_width=True):
            st.session_state.auth_status = False
            st.rerun()

    # --- MAIN CONTENT ---
    st.title("🛡️ Phishing Website Detection System")

    if menu == "🔍 New Scan":
        # Project Overview Box
        st.markdown(
            """
            <div style='background-color: #f0f2f6; padding: 15px; border-radius: 10px; border-left: 5px solid #1E3A8A;'>
            <b>System Architecture:</b> This tool uses a <b>Hybrid Intelligence Engine</b>. It combines XGBoost ML with 
            <b>Semantic Regex Patterns</b> and a <b>Reputation Knowledge Base</b> to detect sophisticated threats like 'Gift Scams' and 'Urgency Traps'.
            </div>
            <br>
            """, unsafe_allow_html=True
        )

        col_input, col_btn = st.columns([4, 1])
        with col_input:
            url = st.text_input("Target URL:", placeholder="https://example.com", label_visibility="collapsed")
        with col_btn:
            scan = st.button("🚀 Analyze Threat", use_container_width=True)

        if scan:
            if not url:
                st.warning("⚠️ Input is empty.")
            elif not is_valid_url(url):
                st.error("❌ Invalid URL format. Include http:// or https://")
            else:
                with st.spinner("🔍 Running Semantic & Structural Analysis..."):
                    # 1. Feature Extraction
                    df = extract_features(url)
                    
                    # 2. Heuristic Audit
                    heu_prob, alerts = heuristic_audit(url)
                    
                    # 3. ML Prediction
                    ml_prob = model.predict_proba(df)[0][1] if model else 0.0

                    # 4. Reputation Check (Whitelist)
                    domain = urlparse(url).netloc.replace('www.', '')
                    is_safe = any(domain == s or domain.endswith('.'+s) for s in TRUSTED_DOMAINS)

                    # 5. Final Verdict Logic
                    if is_safe:
                        final_score = 0.00
                        label = "Legitimate"
                        verdict_reason = "Verified by Reputation System"
                        alerts = []
                    else:
                        final_score = max(ml_prob, heu_prob)
                        label = "Phishing" if final_score > 0.5 else "Legitimate"
                        verdict_reason = "Pattern Recognition (AI + Regex)"

                    # 6. Log to DB
                    log_scan(st.session_state.user, url, label, final_score)
                    st.toast("✅ Scan results saved to History!", icon="💾")

                    # 7. VISUAL REPORT
                    st.markdown("---")
                    
                    if label == "Phishing":
                        st.markdown(
                            f"""
                            <div style='background-color: #ffe6e6; padding: 20px; border-radius: 10px; border: 2px solid #ff4b4b; text-align: center;'>
                                <h2 style='color: #ff4b4b; margin:0;'>🚨 PHISHING DETECTED</h2>
                                <p style='margin:0;'><b>Risk Level: CRITICAL ({final_score:.2%})</b></p>
                            </div>
                            """, unsafe_allow_html=True
                        )
                    else:
                        st.markdown(
                            f"""
                            <div style='background-color: #e6fffa; padding: 20px; border-radius: 10px; border: 2px solid #00cc96; text-align: center;'>
                                <h2 style='color: #00cc96; margin:0;'>✅ LEGITIMATE WEBSITE</h2>
                                <p style='margin:0;'><b>Risk Level: SAFE ({final_score:.2%})</b></p>
                                <p style='margin:0; font-size: 0.9em; color: #555;'>({verdict_reason})</p>
                            </div>
                            """, unsafe_allow_html=True
                        )

                    st.markdown("<br>", unsafe_allow_html=True)
                    
                    # Metrics Row
                    m1, m2, m3 = st.columns(3)
                    m1.metric("Confidence Score", f"{final_score:.2%}", delta="High Risk" if final_score > 0.5 else "Safe", delta_color="inverse")
                    m2.metric("Threats Found", len(alerts), delta="Found" if alerts else "Clean", delta_color="inverse")
                    m3.metric("HTTPS Secured", "Yes" if df['is_https'][0] else "No", delta="Secure" if df['is_https'][0] else "Unsafe")
                    
                    if alerts: st.warning(f"**⚠️ Detected Threats:** {', '.join(alerts)}")
                    
                    # 8. DETAILED FEATURE TABLE (Updated Logic)
                    st.subheader("📊 Feature Analysis Report")
                    
                    # Logic: If Verdict is Phishing but Keywords are 0, we label it as "AI Pattern Detected"
                    pattern_status = "✅ Safe"
                    pattern_value = f"{df['keyword_count'][0]} matches"
                    
                    if df['keyword_count'][0] > 0:
                        pattern_status = "⚠️ Critical"
                    elif label == "Phishing": 
                        # This fixes the Amazon.xom issue!
                        pattern_status = "⚠️ AI Anomaly Detected"
                        pattern_value = "Typosquatting / ML Pattern"

                    summary_data = {
                        "Analysis Metric": [
                            "URL Length", 
                            "Subdomain Dots", 
                            "Obfuscation (@)", 
                            "IP Address Usage", 
                            "Suspicious Patterns"
                        ],
                        "Value": [
                            f"{df['url_length'][0]} chars", 
                            f"{df['dot_count'][0]} dots", 
                            "Detected" if df['at_symbol'][0] else "None", 
                            "Detected" if df['is_ip'][0] else "None", 
                            pattern_value
                        ],
                        "Status": [
                            "⚠️ Suspicious" if df['url_length'][0] > 75 else "✅ Normal", 
                            "⚠️ Suspicious" if df['dot_count'][0] > 3 else "✅ Normal", 
                            "⚠️ Critical" if df['at_symbol'][0] else "✅ Safe", 
                            "⚠️ Critical" if df['is_ip'][0] else "✅ Safe", 
                            pattern_status
                        ]
                    }
                    st.table(pd.DataFrame(summary_data))

    elif menu == "📜 Scan History":
        st.subheader("🗄️ Forensic Audit Log")
        st.write("This log maintains a persistent record of all URLs scanned by this user account.")
        
        try:
            history_df = get_user_history(st.session_state.user)
            
            if not history_df.empty:
                sc1, sc2 = st.columns(2)
                sc1.metric("Total URLs Scanned", len(history_df))
                sc2.metric("Threats Identified", len(history_df[history_df['Verdict']=='Phishing']))
                st.dataframe(history_df, use_container_width=True)
            else:
                st.info("No scan history found. Try scanning a URL first!")
        except Exception as e:
            st.error(f"Error loading database: {e}")

# ==========================================
# 4. MAIN APP EXECUTION
# ==========================================
if __name__ == "__main__":
    if st.session_state.auth_status:
        render_dashboard()
    else:
        render_login()






