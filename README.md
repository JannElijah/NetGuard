# 🛡️ NetGuard Pro - Network Reconnaissance Dashboard

**NetGuard Pro** is a multi-threaded network scanner and reconnaissance tool built with Python and Streamlit. It simulates the "Information Gathering" phase of a penetration test by mapping attack surfaces, identifying service versions (Banner Grabbing), and providing Geo-Location intelligence.

## 🚀 Key Features
*   **Multi-Threaded Scanning:** Uses `concurrent.futures` to scan hundreds of ports in seconds.
*   **Deep Packet Inspection:** Performs Banner Grabbing to identify software versions (e.g., Apache, OpenSSH).
*   **Geo-Intelligence:** Integrates with APIs to map the physical location of target servers.
*   **Visual Analytics:** Interactive dashboards using Pandas and Plotly.
*   **Cyber UI:** Custom CSS implementation for a terminal/hacker aesthetic.

## 🛠️ Tech Stack
*   **Python 3.9+**
*   **Streamlit** (Frontend)
*   **Socket** (Networking primitives)
*   **Pandas & Plotly** (Data Visualization)
*   **Requests** (API Integration)

## ⚠️ Disclaimer
This tool is for **educational purposes only**. It is designed to scan networks you own or have explicit permission to test (e.g., scanme.nmap.org).