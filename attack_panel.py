# attack_panel.py
# runs on KALI (the attacker in our lab)
# a small menu that sends pages to the gateway the same way an intercepted request would arrive:
#   POST http://10.0.1.10:5000/intercept  with JSON {url, html}
import csv
import os
import random
import sys
import termios
import time
from datetime import datetime

import requests

GATEWAY = "http://10.0.1.10:5000/intercept"
LAB_SERVER = "http://127.0.0.1:8000/"      # kali's own small web server (only kali can reach it)
TEST_CSV = "kali_pack/test_set.csv"
TEST_HTML = "kali_pack/test_html/"

# colours for the terminal
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
BOLD = "\033[1m"
END = "\033[0m"
COLOR = {"Block": RED, "Warn": YELLOW, "Allow": GREEN}

# our fake lab pages: (title on the menu, link the victim would click, file on kali's server, what we expect)
LAB_PAGES = [
    ("Fake bank login (NovaBank)", "http://secure-login.novabank-verify.example/account/update",
     "novabank_login.html", "Block"),
    ("Email account update (MailBox)", "http://mailbox-update.example/settings/verify",
     "mailbox_update.html", "Block or Warn"),
    ("Normal news home page", "https://www.bbc.com/",
     "news_home.html", "Allow"),
]


def defang(url):
    # never print a clickable phishing link
    return url.replace("http", "hxxp").replace(".", "[.]")


def send(url, html=""):
    # send one request to the gateway and return its json answer
    start = time.time()
    reply = requests.post(GATEWAY, json={"url": url, "html": html}, timeout=30)
    total_ms = round((time.time() - start) * 1000, 1)
    if reply.status_code != 200:
        print(RED + "gateway answered with error " + str(reply.status_code) + END)
        return None, total_ms
    return reply.json(), total_ms


def show(result, total_ms):
    # print the gateway decision in a readable way
    action = result["action"]
    print()
    print(BOLD + COLOR[action] + "  decision: " + action + "  (risk " + result["risk"] + ")" + END)
    print("  phishing probability:", result["probability"])
    print("  checked:", result["mode"], "| policy:", result["policy"])
    print("  gateway time:", result["time_ms"], "ms | full round trip:", total_ms, "ms")

    print("  what the gateway found:")
    if result["evidence"]:
        for item in result["evidence"][:4]:
            print("    -", item)
    else:
        print("    - nothing suspicious in the page itself")

    print("  why the AI decided (SHAP):")
    for r in result["reasons"][:3]:
        direction = "raises risk" if r["impact"] > 0 else "lowers risk"
        print("    -", r["text"], "(" + direction + ", " + str(r["impact"]) + ")")
    print()


def read_html(serial):
    # test pages are saved as .txt, we read them as text
    with open(TEST_HTML + serial + ".txt", "rb") as f:
        return f.read().decode("utf-8", errors="ignore")


def load_test_set():
    if not os.path.exists(TEST_CSV):
        print(RED + "test set not found. copy kali_pack.tar.gz from the gateway first." + END)
        return []
    with open(TEST_CSV) as f:
        return list(csv.DictReader(f))


# ---------------- option 1 ----------------
def benchmark():
    rows = load_test_set()
    if not rows:
        return
    answer = input("how many samples? (press Enter for all " + str(len(rows)) + "): ").strip()
    if answer.isdigit():
        random.seed(42)                       # same samples every time
        rows = random.sample(rows, min(int(answer), len(rows)))

    tp = tn = fp = fn = errors = 0
    policy = "?"
    times = []
    out_rows = []
    print("sending", len(rows), "pages to the gateway ...")
    start = time.time()

    for i, row in enumerate(rows, start=1):
        label = int(row["label"])            # 1 = phishing, 0 = legit
        try:
            result, total_ms = send(row["url"], read_html(row["serial_number"]))
        except requests.exceptions.RequestException:
            result = None
        if result is None:
            errors += 1
            continue

        policy = result["policy"]
        # warn and block both count as "flagged"
        flagged = result["action"] != "Allow"
        if label == 1 and flagged:
            tp += 1
        elif label == 1:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
        times.append(result["time_ms"])
        out_rows.append([row["serial_number"], label, result["action"],
                         result["probability"], result["time_ms"], total_ms])

        if i % 50 == 0:
            print("  done", i)

    done = tp + tn + fp + fn
    if done == 0:
        print(RED + "no answers from the gateway" + END)
        return
    accuracy = (tp + tn) / done
    tpr = tp / (tp + fn) if tp + fn else 0       # phishing pages that we caught
    fpr = fp / (fp + tn) if fp + tn else 0       # legit pages flagged by mistake

    print()
    print(BOLD + "===== benchmark result (policy: " + policy + ") =====" + END)
    print("pages sent:", len(rows), "| answered:", done, "| errors:", errors)
    print("TP:", tp, " TN:", tn, " FP:", fp, " FN:", fn)
    print("accuracy:", round(accuracy * 100, 1), "%")
    print("TPR (detection rate):", round(tpr * 100, 1), "%")
    print("FPR (false alarms):", round(fpr * 100, 1), "%")
    print("average gateway time:", round(sum(times) / len(times), 1), "ms")
    print("total time:", round(time.time() - start, 1), "sec")

    name = "benchmark_" + datetime.now().strftime("%Y%m%d_%H%M") + ".csv"
    with open(name, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["serial", "label", "action", "probability", "gateway_ms", "round_trip_ms"])
        writer.writerows(out_rows)
    print("saved", name)
    print()


# ---------------- option 2 ----------------
def random_sample():
    rows = load_test_set()
    if not rows:
        return
    kind = input("1 = phishing, 2 = legit, Enter = any: ").strip()
    if kind == "1":
        rows = [r for r in rows if r["label"] == "1"]
    elif kind == "2":
        rows = [r for r in rows if r["label"] == "0"]

    row = random.choice(rows)
    truth = "phishing" if row["label"] == "1" else "legit"
    print("sample", row["serial_number"], "| real label:", truth)
    print("url:", defang(row["url"]))

    result, total_ms = send(row["url"], read_html(row["serial_number"]))
    if result:
        show(result, total_ms)
        correct = (result["action"] != "Allow") == (truth == "phishing")
        print("  correct?", GREEN + "yes" + END if correct else RED + "no" + END)
        print()


# ---------------- option 3 ----------------
def lab_attack():
    for n, page in enumerate(LAB_PAGES, start=1):
        print("  " + str(n) + ")", page[0], "-> expected:", page[3])
    choice = input("choose a page: ").strip()
    if choice not in ["1", "2", "3"]:
        return
    title, url, file, expected = LAB_PAGES[int(choice) - 1]

    # the html comes from kali's own web server, like an attacker hosting the page
    try:
        html = requests.get(LAB_SERVER + file, timeout=5).text
    except requests.exceptions.RequestException:
        print(RED + "lab web server is not running (python3 -m http.server 8000 ...)" + END)
        return

    print("link sent to the victim:", defang(url))
    print("expected:", expected)
    result, total_ms = send(url, html)
    if result:
        show(result, total_ms)


# ---------------- option 4 ----------------
def manual():
    url = input("url: ").strip()
    if not url:
        return
    path = input("html file (press Enter for url only): ").strip()
    html = ""
    if path:
        if not os.path.exists(path):
            print(RED + "file not found" + END)
            return
        with open(path, "rb") as f:
            html = f.read().decode("utf-8", errors="ignore")
    result, total_ms = send(url, html)
    if result:
        show(result, total_ms)


def clear_keys():
    # throw away any keys pressed while we were waiting for the gateway
    # (without this, every extra Enter shows the menu again)
    try:
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except (termios.error, ValueError):
        pass


def menu():
    while True:
        clear_keys()
        print()
        print(BOLD + "==========================================" + END)
        print(BOLD + "   X-PhishGuard - Kali Attack Panel" + END)
        print("   gateway:", GATEWAY)
        print(BOLD + "==========================================" + END)
        print("  1) Benchmark on the test set (Accuracy, TPR, FPR, time)")
        print("  2) Random real sample from the test set")
        print("  3) Live lab attack (fake pages hosted on Kali)")
        print("  4) Manual input (url, or url + html file)")
        print("  0) Exit")
        choice = input("choose: ").strip()
        try:
            if choice == "1":
                benchmark()
            elif choice == "2":
                random_sample()
            elif choice == "3":
                lab_attack()
            elif choice == "4":
                manual()
            elif choice == "0":
                break
            else:
                print("please choose a number from 0 to 4")
                continue
            clear_keys()
            input("press Enter to go back to the menu ...")
        except requests.exceptions.ConnectionError:
            print(RED + "cannot reach the gateway at 10.0.1.10:5000, is gateway.py running?" + END)


if __name__ == "__main__":
    menu()
