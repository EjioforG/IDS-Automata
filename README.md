# Project Rewire · ICMP monitoring with Suricata

A Python lab tool that starts network monitoring and reads alerts from Suricata’s EVE JSON output.

[Monitoring code](main.py) · [System dependencies](Requirements.txt) · [Terminal banner](IDS_banner.py) · [Case study](https://ejiofor-soc-portfolio.vercel.app/#case-4)

## Reading the evidence

An alert means traffic met a configured rule condition. Check the timestamp, endpoints, signature and expected activity before deciding whether the traffic warrants escalation.

## Lab notes

This is a Python-based Intrusion Detection System (IDS) that automates Suricata
to monitor ICMP (ping) traffic in real-time.
It detects suspicious or abnormal patterns by leveraging Suricata's alert engine
and displays results directly in your terminal.


## HOW IT WORKS
1. The banner displays a colored ASCII header (from IDS_banner.py).
2. Suricata is launched on your selected network interface.
3. Suricata writes alerts into: /var/log/suricata/eve.json
4. The Python script monitors eve.json in real-time and prints
   new ICMP-related alerts (like ping floods, etc).


## SYSTEM REQUIREMENTS
- Linux (recommended: Kali Linux or Ubuntu)
- Suricata (configured and running)
- Python 3.8+


## DEPENDENCIES
Make sure you have the following installed:
    • tshark
    • Root privileges (sudo)
    • Python libraries from requirements.txt

## RUNNING THE PROGRAM
Run this script as root:
    sudo python3 main.py

When prompted, select your network interface
(e.g., eth0, wlan0, enp0s3, etc.)


## FILE STRUCTURE
    ├── main.py                # Main IDS script
    ├── IDS_banner.py     # ASCII startup banner


## EXAMPLE OUTPUT
    [2025-10-16 14:20:18] [ALERT] ICMP Ping Detected | SRC: 192.168.1.5 → DST: 8.8.8.8
    [2025-10-16 14:20:22] [ALERT] Potential Ping Flood | SRC: 192.168.1.10 → DST: 192.168.1.1


## NOTES
• Always run with root privileges for full packet access.
• You can modify Suricata rules to customize which ICMP packets trigger alerts.
• Use Ctrl+C to stop monitoring.


## Running the Project
⚠️ Important: This program must be run as a privileged user (e.g., with `sudo`)
since it interacts with system logs and network interfaces.


## Updates
This project is still in active development.
Expect improvements, new features, and bug fixes soon.
Stay tuned for updates — more automation and visualization features are on the way!


## Disclaimer
This project is intended for educational and research purposes only.

---

[Security portfolio](https://ejiofor-soc-portfolio.vercel.app)
