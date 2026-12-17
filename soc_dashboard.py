# soc_dashboard.py
# the SOC analyst dashboard (streamlit, port 8501), opened from windows
# 4 tabs: live alerts, manual scan (SHAP + LIME + evidence), statistics/report, policy + audit log
import json
import time
import pandas as pd
import streamlit as st
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import database
from extractor import defang
from set_soc_password import make_hash

st.set_page_config(page_title="X-PhishGuard SOC", layout="wide")
database.init_db()


# ---------------- login ----------------
def check_password(password):
    saved = database.get_setting("soc_password")
    if not saved:
        return False
    salt_hex, saved_hash = saved.split("$")
    return make_hash(password, bytes.fromhex(salt_hex)) == saved_hash


def login_page():
    st.title("X-PhishGuard - SOC Login")

    if not database.get_setting("soc_password"):
        st.error("no password yet. run  python set_soc_password.py  on the gateway first")
        return

    # after 5 wrong tries we lock the login for 60 seconds (slows down guessing)
    if st.session_state.get("locked_until", 0) > time.time():
        wait = int(st.session_state["locked_until"] - time.time())
        st.error("too many wrong passwords, try again in " + str(wait) + " seconds")
        return

    with st.form("login"):
        password = st.text_input("password", type="password")
        ok = st.form_submit_button("Login")

    if ok:
        if check_password(password):
            st.session_state["logged_in"] = True
            st.session_state["fails"] = 0
            database.add_audit("analyst", "login", "success")
            st.rerun()
        else:
            st.session_state["fails"] = st.session_state.get("fails", 0) + 1
            database.add_audit("analyst", "login failed", "wrong password")
            st.error("wrong password")
            if st.session_state["fails"] >= 5:
                st.session_state["locked_until"] = time.time() + 60
                st.session_state["fails"] = 0
                database.add_audit("analyst", "login locked", "5 wrong passwords, 60 seconds")


if not st.session_state.get("logged_in"):
    login_page()
    st.stop()   # nothing below runs until the password is right


# ---------------- helpers ----------------
def all_events():
    con = database.connect()
    df = pd.read_sql_query("SELECT * FROM events ORDER BY id DESC", con)
    con.close()
    return df


def bar_chart(names, impacts, title, xlabel):
    # red = pushes towards phishing, green = pushes towards legit (same as fig 5.57)
    names = names[::-1]
    impacts = impacts[::-1]
    colors = ["red" if v > 0 else "green" for v in impacts]
    fig, ax = plt.subplots(figsize=(6, 3))
    ax.barh(names, impacts, color=colors)
    ax.axvline(0, color="black", linewidth=0.8)
    ax.set_xlabel(xlabel)
    ax.set_title(title)
    return fig


# ---------------- page ----------------
st.sidebar.title("X-PhishGuard SOC")
st.sidebar.write("analyst: logged in")
st.sidebar.write("policy now: **" + database.get_policy() + "**")
if st.sidebar.button("Logout"):
    database.add_audit("analyst", "logout")
    st.session_state["logged_in"] = False
    st.rerun()

tab1, tab2, tab3, tab4 = st.tabs(["Live Alerts", "Manual Scan", "Statistics & Report", "Policy & Audit Log"])


# ---------- tab 1: live alerts (updates by itself every 3 seconds) ----------
with tab1:
    @st.fragment(run_every="3s")
    def live():
        df = all_events()
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("total events", len(df))
        c2.metric("blocked", int((df["action"] == "Block").sum()))
        c3.metric("warned", int((df["action"] == "Warn").sum()))
        c4.metric("allowed", int((df["action"] == "Allow").sum()))
        st.caption("last update: " + database.now() + " (every 3 seconds)")

        if len(df) == 0:
            st.info("no events yet")
            return

        st.subheader("Latest events")
        show = df.head(20).copy()
        show["url"] = show["url"].apply(defang)
        st.dataframe(show[["id", "time", "source_ip", "url", "mode", "probability",
                           "risk", "action", "policy", "time_ms"]],
                     hide_index=True, width="stretch")

        st.subheader("High risk alerts")
        high = df[df["risk"] == "High"].head(5)
        if len(high) == 0:
            st.write("no high risk alerts")
        for i, row in high.iterrows():
            title = "#" + str(row["id"]) + "  " + row["time"] + "  from " + row["source_ip"] + \
                    "  p=" + str(row["probability"])
            with st.expander(title):
                st.code(defang(row["url"]), language=None)
                st.write("**What we found (evidence):**")
                for e in json.loads(row["evidence"]):
                    st.write("- " + e)
                st.write("**Why the AI decided (SHAP):**")
                for r in json.loads(row["reasons"]):
                    sign = "raises risk" if r["impact"] > 0 else "lowers risk"
                    st.write("- " + r["text"] + " (" + sign + ", " + str(r["impact"]) + ")")

    live()


# ---------- tab 2: manual scan ----------
with tab2:
    st.subheader("Check a link by hand")
    st.write("paste a URL. HTML is optional: without it the URL-only model is used.")
    st.warning("the link is NOT opened. we only analyze the text you give us.")

    with st.form("scan"):
        url = st.text_input("URL")
        html = st.text_area("HTML of the page (optional)", height=150)
        upload = st.file_uploader("or upload the HTML file", type=["html", "htm", "txt"])
        go = st.form_submit_button("Scan")

    if go:
        if url.strip() == "":
            st.error("please write a URL")
        else:
            if upload is not None:
                html = upload.read().decode("utf-8", errors="ignore")

            from explainer import analyze, lime_reasons   # loads the models
            policy = database.get_policy()
            result = analyze(url, html, policy)
            lime = lime_reasons(url, html)
            database.add_audit("analyst", "manual scan",
                               defang(url[:100]) + " -> " + result["action"])

            c1, c2, c3, c4 = st.columns(4)
            c1.metric("decision", result["action"])
            c2.metric("risk", result["risk"])
            c3.metric("phishing probability", result["probability"])
            c4.metric("model", result["mode"])
            st.caption("policy: " + policy + "  |  SHAP time: " + str(result["time_ms"]) +
                       " ms  |  LIME time: " + str(lime["time_ms"]) + " ms")

            st.write("**What we found (evidence):**")
            if result["evidence"]:
                for e in result["evidence"]:
                    st.write("- " + e)
            else:
                st.write("nothing suspicious found by the rules")

            left, right = st.columns(2)
            with left:
                st.write("**SHAP (TreeExplainer)**")
                names = [r["feature"] for r in result["reasons"]]
                impacts = [r["impact"] for r in result["reasons"]]
                st.pyplot(bar_chart(names, impacts, "SHAP - top 5", "SHAP value"))
                for r in result["reasons"]:
                    st.write("- " + r["text"] + " (" + str(r["impact"]) + ")")
            with right:
                st.write("**LIME**")
                rules = [r["rule"] for r in lime["reasons"]]
                weights = [r["impact"] for r in lime["reasons"]]
                st.pyplot(bar_chart(rules, weights, "LIME - top 5", "LIME weight"))
                for r in lime["reasons"]:
                    st.write("- " + r["rule"] + " (" + str(r["impact"]) + ")")

            # how many of the top 5 features both methods agree on
            same = set(names) & set(lime["features"])
            st.info("SHAP and LIME agree on " + str(len(same)) + " of the top 5 features: " +
                    ", ".join(sorted(same)))


# ---------- tab 3: statistics and report ----------
with tab3:
    df = all_events()
    if len(df) == 0:
        st.info("no events yet")
    else:
        c1, c2, c3 = st.columns(3)
        c1.metric("total events", len(df))
        c2.metric("average analysis time", str(round(df["time_ms"].mean(), 1)) + " ms")
        c3.metric("block rate", str(round((df["action"] == "Block").mean() * 100, 1)) + " %")

        left, right = st.columns(2)
        with left:
            st.write("**events by decision**")
            st.bar_chart(df["action"].value_counts())
        with right:
            st.write("**events by model (url + html / url only)**")
            st.bar_chart(df["mode"].value_counts())

        st.write("**events per source IP**")
        st.dataframe(df.groupby("source_ip")["action"].value_counts().unstack(fill_value=0),
                     width="stretch")

        report = df.drop(columns=["reasons"]).copy()
        report["url"] = report["url"].apply(defang)
        st.download_button(
            "Download report (CSV)",
            report.to_csv(index=False),
            file_name="xphishguard_report_" + database.now()[:10] + ".csv",
            mime="text/csv",
            on_click=database.add_audit,
            args=("analyst", "report exported", str(len(report)) + " events"),
        )


# ---------- tab 4: policy and audit log ----------
with tab4:
    st.subheader("Blocking policy")
    table = pd.DataFrame(
        [[name, warn, block] for name, (warn, block) in database.POLICIES.items()],
        columns=["policy", "Warn from", "Block from"],
    )
    st.table(table)

    current = database.get_policy()
    names = list(database.POLICIES.keys())
    choice = st.radio("choose the policy", names, index=names.index(current), horizontal=True)
    if st.button("Save policy"):
        if choice == current:
            st.info("this is already the policy")
        else:
            database.set_policy(choice, "analyst")
            # keep the message so it still shows after the page reloads
            st.session_state["message"] = "policy changed: " + current + " -> " + choice + \
                                          " (saved in the audit log)"
            st.rerun()
    if "message" in st.session_state:
        st.success(st.session_state.pop("message"))

    st.subheader("Audit log")
    con = database.connect()
    audit = pd.read_sql_query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50", con)
    con.close()
    st.dataframe(audit, hide_index=True, width="stretch")
