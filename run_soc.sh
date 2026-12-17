#!/bin/bash
# start the SOC dashboard on port 8501 (open it from windows: http://10.0.1.10:8501)
cd ~/xphishguard
source venv/bin/activate
streamlit run soc_dashboard.py --server.address 0.0.0.0 --server.port 8501 \
    --server.headless true --browser.gatherUsageStats false
