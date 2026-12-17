# explainer.py
# takes a url + html, asks the model how risky it is,
# and uses SHAP to say WHY (which features pushed the decision)
# version 3: url-only model when there is no html, evidence list, and policy levels
import time
import joblib
import pandas as pd
import shap

from extractor import extract_all, extract_url_only, FEATURE_NAMES, URL_FEATURES
from database import POLICIES

# load both models and build the explainers only once (not on every request)
model = joblib.load("model.joblib")            # url + html (25 features)
url_model = joblib.load("url_model.joblib")    # url only (12 features)
explainer = shap.TreeExplainer(model)
url_explainer = shap.TreeExplainer(url_model)

# short human sentence for each feature, {v} is the real value
TEXT = {
    "url_length": "URL length is {v} characters",
    "host_length": "domain name length is {v} characters",
    "num_dots": "URL has {v} dots",
    "num_hyphens": "URL has {v} hyphens (-)",
    "num_digits": "URL has {v} digits",
    "num_special": "URL has {v} special characters (? = & %)",
    "has_at": "URL contains @ = {v}",
    "has_ip": "domain is an IP address = {v}",
    "is_https": "uses HTTPS = {v}",
    "num_subdomains": "domain has {v} subdomains",
    "path_length": "path after the domain is {v} characters",
    "suspicious_words": "URL has {v} suspicious words (login, verify, bank...)",
    "num_forms": "page has {v} forms",
    "num_inputs": "page has {v} input fields",
    "has_password": "page asks for a password = {v}",
    "num_hidden": "page has {v} hidden fields",
    "external_form": "form sends data to another site = {v}",
    "num_links": "page has {v} links",
    "external_links_ratio": "{v} of the links go to other sites",
    "num_iframes": "page has {v} iframes",
    "num_scripts": "page has {v} scripts",
    "meta_refresh": "page auto-redirects = {v}",
    "empty_title": "page title is empty = {v}",
    "html_kb": "page size is {v} KB",
    "urgent_words": "page has {v} urgent words (suspended, verify your...)",
}


def risk_level(prob, policy="Balanced"):
    warn_from, block_from = POLICIES[policy]
    if prob >= block_from:
        return "High", "Block"
    if prob >= warn_from:
        return "Medium", "Warn"
    return "Low", "Allow"


def phishing_shap(tree_explainer, x):
    values = tree_explainer.shap_values(x)
    # depending on the shap version we get a list [legit, phishing]
    # or one array (samples, features, classes). we only keep the phishing class
    if isinstance(values, list):
        return values[1][0]
    return values[0, :, 1]


def nice(value):
    value = round(float(value), 2)
    if value == int(value):
        value = int(value)   # show 3 instead of 3.0
    return value


def prepare(url, html):
    # decide which model to use and build the feature table (one row)
    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="ignore")
    html = str(html or "")

    if html.strip() == "":
        numbers, evidence = extract_url_only(url)
        x = pd.DataFrame([numbers], columns=URL_FEATURES)
        return "url only", x, evidence, url_model, url_explainer, URL_FEATURES

    numbers, evidence = extract_all(url, html)
    x = pd.DataFrame([numbers], columns=FEATURE_NAMES)
    return "url + html", x, evidence, model, explainer, FEATURE_NAMES


def analyze(url, html, policy="Balanced", top=5):
    start = time.time()

    mode, x, evidence, chosen_model, chosen_explainer, names = prepare(url, html)
    prob = float(chosen_model.predict_proba(x)[0][1])
    level, action = risk_level(prob, policy)

    contributions = phishing_shap(chosen_explainer, x)
    reasons = []
    for name, value, impact in zip(names, x.iloc[0], contributions):
        value = nice(value)
        reasons.append({
            "feature": name,
            "value": value,
            "impact": round(float(impact), 3),
            "text": TEXT[name].format(v=value),
        })
    # biggest effect first (positive = pushes to phishing, negative = pushes to legit)
    reasons.sort(key=lambda r: abs(r["impact"]), reverse=True)

    return {
        "mode": mode,
        "probability": round(prob, 3),
        "risk": level,
        "action": action,
        "policy": policy,
        "reasons": reasons[:top],
        "evidence": evidence,
        "time_ms": round((time.time() - start) * 1000, 1),
    }


# ---------- LIME (only used by the SOC manual scan, it is slower than SHAP) ----------
lime_explainers = {}


def get_lime(mode):
    # build the LIME explainer the first time we need it, then keep it
    if mode not in lime_explainers:
        from lime.lime_tabular import LimeTabularExplainer
        names = FEATURE_NAMES if mode == "url + html" else URL_FEATURES
        data = pd.read_csv("data/features.csv")
        train = data[data["split"] == "train"]
        lime_explainers[mode] = LimeTabularExplainer(
            train[names].values,
            feature_names=names,
            class_names=["Legit", "Phishing"],
            mode="classification",
            random_state=42,
        )
    return lime_explainers[mode]


def lime_reasons(url, html, top=5):
    start = time.time()
    mode, x, evidence, chosen_model, chosen_explainer, names = prepare(url, html)

    def predict(rows):
        # lime sends a numpy array, the model wants a table with column names
        return chosen_model.predict_proba(pd.DataFrame(rows, columns=names))

    result = get_lime(mode).explain_instance(x.values[0], predict,
                                             num_features=top, num_samples=1000)
    reasons = []
    for rule, weight in result.as_list(label=1):
        reasons.append({"rule": rule, "impact": round(float(weight), 3)})

    # the feature names lime picked (to compare with shap)
    features = [names[i] for i, w in result.as_map()[1]]

    return {
        "mode": mode,
        "reasons": reasons,
        "features": features,
        "time_ms": round((time.time() - start) * 1000, 1),
    }
