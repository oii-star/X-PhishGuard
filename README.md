# X-PhishGuard

An explainable AI (XAI) security gateway against phishing, built as a graduation project at Middle East College, Oman (Computer Engineering, Cyber Security).

The gateway receives a page (URL + HTML), classifies it with a Random Forest model, explains the decision with SHAP (and LIME in the manual scan), and gives one of three actions: **Allow (Low)**, **Warn (Medium)** or **Block (High)**. Every decision is saved in SQLite and shown on a user portal and on a password-protected SOC dashboard.

## Lab
All tests were run in an isolated VMware host-only network (10.0.1.0/24) with no internet access:

| Machine | IP | Role |
|---|---|---|
| Ubuntu Server 24.04 | 10.0.1.10 | Gateway (Flask :5000, SOC dashboard :8501, SQLite) |
| Windows 10 | 10.0.1.20 | User portal and analyst browser |
| Kali Linux | 10.0.1.30 | Traffic source / attack panel |

## Files
`gateway/` (runs on the Ubuntu gateway)

| File | Purpose |
|---|---|
| `check_env.py` | Checks that all libraries are installed |
| `build_dataset.py` | Builds the balanced 2,000-page dataset from CompPhish |
| `extractor.py` | Extracts 12 URL features and 13 HTML features, plus the evidence list |
| `make_features.py` | Turns the dataset into a feature table |
| `train_model.py` | Trains and compares the models, saves the Random Forest models |
| `explainer.py` | SHAP and LIME explanations |
| `test_explainer.py` | Tests the explainer on the 400 test samples |
| `database.py` | SQLite tables: events, settings, audit_log |
| `gateway.py` | Flask gateway: `POST /intercept` and the user portal |
| `set_soc_password.py` | Saves the dashboard password as a salted PBKDF2 hash |
| `soc_dashboard.py` | Streamlit SOC dashboard |
| `run_soc.sh` | Starts the dashboard on port 8501 |
| `export_test_set.py` | Packs the 400 test samples for Kali |
| `requirements.txt` | Library versions |

`kali/attack_panel.py` (runs on Kali): menu for the benchmark, a random real sample, a live lab attack and manual input.

## How to run (gateway)
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python build_dataset.py && python make_features.py && python train_model.py
python set_soc_password.py
nohup python gateway.py > gateway.log 2>&1 &
nohup ./run_soc.sh > soc.log 2>&1 &
```
The dataset (CompPhish, Mendeley Data, DOI 10.17632/fmbs4kp9wz.4), the trained models and the database are not included in this repository.

## Results (400 test samples, Balanced policy)
Accuracy 94.2%, detection rate (TPR) 97.5%, false alarm rate (FPR) 9.0%, average 53.2 ms per page.

> For research and education in an isolated lab only.
