import streamlit as st
import socket
import pandas as pd
import concurrent.futures
import requests
import time
import plotly.express as px
import json
from datetime import datetime

# ==========================================
# CONFIGURATION & CYBER CSS
# ==========================================
st.set_page_config(page_title="NetGuard Pro // Jann Elijah Limpiado", page_icon="🛡️", layout="wide")

st.markdown("""
    <style>
    .stApp { background-color: #050505; font-family: 'Courier New', monospace; }
    h1, h2, h3, h4 { color: #00ff41 !important; text-shadow: 0px 0px 8px rgba(0, 255, 65, 0.6); }
    section[data-testid="stSidebar"] { background-color: #0a0a0a; border-right: 1px solid #1f1f1f; }
    div[data-testid="stMetricValue"] { color: #00ff41; font-size: 24px; text-shadow: 0px 0px 5px #00ff41; }
    .stTextInput > div > div > input { background-color: #000; color: #00ff41; border: 1px solid #333; }
    div.stButton > button { width: 100%; background-color: #000; color: #00ff41; border: 2px solid #00ff41; font-weight: bold; }
    div.stButton > button:hover { background-color: #00ff41; color: #000; }
    .footer { position: fixed; left: 0; bottom: 0; width: 100%; background-color: #0a0a0a; color: #00ff41; text-align: center; padding: 10px; border-top: 1px solid #1f1f1f; font-size: 12px; z-index: 1000; }
    
    /* Table styling */
    div[data-testid="stTable"] { border: 1px solid #333; }
    </style>
    """, unsafe_allow_html=True)

# ==========================================
# CONSTANTS & DICTIONARIES
# ==========================================
# Fallback dictionary for common ports if socket fails to identify them
COMMON_PORTS = {
    8080: "HTTP-Proxy",
    3128: "Squid-Proxy",
    8443: "HTTPS-Alt",
    3389: "RDP",
    5900: "VNC",
    8888: "HTTP-Alt",
    6379: "Redis",
    27017: "MongoDB"
}

# ==========================================
# LOGIC
# ==========================================

def get_target_details(target):
    """Resolves IP with explicit error handling."""
    try:
        hostname = target.strip().replace("https://", "").replace("http://", "")
        if "/" in hostname:
            hostname = hostname.split("/")[0]
            
        try:
            ip = socket.gethostbyname(hostname)
        except socket.gaierror as e:
            st.error(f"❌ DNS Error: Could not resolve '{hostname}'. {e}")
            return None, None, None, None, None, None

        # GeoIP
        location, lat, lon, isp = "Unknown", 0, 0, "Unknown"
        try:
            geo_url = f"http://ip-api.com/json/{ip}"
            response = requests.get(geo_url, timeout=3)
            if response.status_code == 200:
                data = response.json()
                if data.get('status') == 'success':
                    location = f"{data.get('city')}, {data.get('country')}"
                    lat = data.get('lat')
                    lon = data.get('lon')
                    isp = data.get('isp')
        except:
            pass

        return hostname, ip, location, lat, lon, isp
    except Exception as e:
        st.error(f"❌ Critical Error: {e}")
        return None, None, None, None, None, None

def grab_banner(ip, port):
    try:
        s = socket.socket()
        s.settimeout(1.5)
        s.connect((ip, port))
        # Send different payloads depending on port
        if port in [80, 8080, 443, 8443]: 
            s.send(b'HEAD / HTTP/1.0\r\n\r\n')
        else: 
            s.send(b'Hello\r\n')
        
        banner = s.recv(1024).decode(errors='ignore').strip()
        s.close()
        return banner[:50] if banner else "Unknown Banner"
    except: 
        return "No Response"

def scan_port(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        if s.connect_ex((ip, port)) == 0:
            # Service Identification
            try: 
                service = socket.getservbyport(port)
            except: 
                service = COMMON_PORTS.get(port, "Unknown")
            
            banner = grab_banner(ip, port)
            s.close()
            return {"Port": port, "Status": "Open", "Service": service, "Banner": banner}
        s.close()
    except: pass
    return None

def run_scan(target_ip, ports_to_scan, progress_bar, status_text):
    results = []
    total = len(ports_to_scan)
    completed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        future_to_port = {executor.submit(scan_port, target_ip, port): port for port in ports_to_scan}
        for future in concurrent.futures.as_completed(future_to_port):
            completed += 1
            if completed % 10 == 0 or completed == total:
                progress_bar.progress(completed / total)
                status_text.text(f"Scanning port {future_to_port[future]}...")
            data = future.result()
            if data: results.append(data)
    return sorted(results, key=lambda x: x['Port'])

# ==========================================
# MAIN APP UI
# ==========================================

def main():
    # --- Session State Initialization ---
    if 'scan_data' not in st.session_state:
        st.session_state.scan_data = None
    if 'target_meta' not in st.session_state:
        st.session_state.target_meta = None

    with st.sidebar:
        st.title("⚙️ CONTROL PANEL")
        st.markdown("---")
        target_input = st.text_input("TARGET SYSTEM:", value="45.33.32.156")
        scan_mode = st.selectbox("SCAN PROFILE:", ["⚡ Quick Scan (Common Ports)", "🎯 Custom Range", "☣️ Full Vulnerability (1-1024)"])
        
        start_port, end_port = 20, 100
        if scan_mode == "🎯 Custom Range":
            col_s1, col_s2 = st.columns(2)
            start_port = col_s1.number_input("Start", 1, 65535, 20)
            end_port = col_s2.number_input("End", 1, 65535, 100)
            
        st.markdown("---")
        
        # When button is clicked, we run the scan and SAVE to session_state
        if st.button("🚀 EXECUTE SCAN"):
            if not target_input:
                st.error("❌ TARGET REQUIRED")
            else:
                hostname, ip, location, lat, lon, isp = get_target_details(target_input)
                if ip:
                    # Save Meta Data
                    st.session_state.target_meta = {
                        "hostname": hostname, "ip": ip, "location": location, 
                        "lat": lat, "lon": lon, "isp": isp
                    }
                    
                    # Define Ports
                    if "Quick" in scan_mode: ports = [20, 21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5900, 8080, 8443]
                    elif "Full" in scan_mode: ports = range(1, 1025)
                    else: ports = range(start_port, end_port + 1)
                    
                    # Run Scan
                    with st.spinner("Initializing Cyber-Recon Protocols..."):
                        prog_bar = st.progress(0)
                        status_txt = st.empty()
                        results = run_scan(ip, ports, prog_bar, status_txt)
                        st.session_state.scan_data = results # SAVE RESULTS
                        status_txt.text("Scan Complete.")
                else:
                    st.error(f"Host Unreachable: {target_input}")

        st.markdown("---")
        st.markdown("**Jann Elijah Limpiado**")
        st.caption("Cybersecurity Engineer")

    # --- Main Display Area ---
    st.title("🛡️ NETGUARD PRO")
    st.markdown("`SYSTEM STATUS: ONLINE` | `MODE: ACTIVE RECON`")
    
    # Check if we have data in Session State to display
    if st.session_state.target_meta and st.session_state.scan_data is not None:
        meta = st.session_state.target_meta
        data = st.session_state.scan_data
        
        # 1. Metrics
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("TARGET HOST", meta['hostname'])
        m2.metric("IP ADDRESS", meta['ip'])
        m3.metric("ISP / ORG", meta['isp'])
        m4.metric("LOCATION", meta['location'])
        
        if data:
            st.success(f"⚠️ SECURITY ALERT: Found {len(data)} open ports on {meta['ip']}")
            
            # 2. Data & Charts
            col_left, col_right = st.columns([2, 1])
            df = pd.DataFrame(data)
            
            with col_left:
                st.markdown("#### 📜 PORT REGISTRY")
                # Make the table sortable
                st.dataframe(df, use_container_width=True, hide_index=True)
            
            with col_right:
                st.markdown("#### 📊 SERVICE DISTRIBUTION")
                if "Service" in df.columns:
                    fig = px.pie(df, names='Service', hole=0.5, 
                                 color_discrete_sequence=px.colors.sequential.Greens_r)
                    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", 
                                      font_color="#00ff41", showlegend=False,
                                      margin=dict(t=0, b=0, l=0, r=0))
                    st.plotly_chart(fig, use_container_width=True)
            
            # 3. Export Options (Now with JSON!)
            st.markdown("#### 💾 EXPORT INTELLIGENCE")
            c1, c2 = st.columns(2)
            
            # CSV Export
            csv = df.to_csv(index=False).encode('utf-8')
            c1.download_button("⬇️ Download CSV", csv, "scan_report.csv", "text/csv")
            
            # JSON Export (New!)
            json_data = df.to_json(orient="records", indent=4)
            c2.download_button("⬇️ Download JSON", json_data, "scan_report.json", "application/json")

            # 4. Map
            if meta['lat'] != 0:
                st.markdown("#### 🌍 GEO-INTELLIGENCE")
                st.map(pd.DataFrame({'lat': [meta['lat']], 'lon': [meta['lon']]}), zoom=3)
        else:
            st.info("✅ NO THREATS DETECTED (No open ports found)")

    st.markdown("""<div class="footer">NetGuard Pro v3.0 | Engineered by <strong>Jann Elijah Limpiado</strong></div>""", unsafe_allow_html=True)

if __name__ == "__main__":
    main()