# extractor.py
# turns a url + its html page into a list of numbers (features) for the model,
# and also collects the "evidence" (what exactly looks suspicious) for the user
# we use the same file for training and later inside the gateway

import re
from urllib.parse import urlparse
from bs4 import BeautifulSoup

SUSPICIOUS_WORDS = ["login", "signin", "verify", "account", "update",
                    "secure", "bank", "confirm", "password", "wallet"]

# words that push the user to act fast (social engineering)
URGENT_WORDS = ["urgent", "immediately", "suspended", "locked", "unusual activity",
                "verify your", "confirm your", "update your", "expire", "limited time"]

URL_FEATURES = [
    "url_length", "host_length", "num_dots", "num_hyphens", "num_digits",
    "num_special", "has_at", "has_ip", "is_https", "num_subdomains",
    "path_length", "suspicious_words",
]

HTML_FEATURES = [
    "num_forms", "num_inputs", "has_password", "num_hidden",
    "external_form", "num_links", "external_links_ratio", "num_iframes",
    "num_scripts", "meta_refresh", "empty_title", "html_kb", "urgent_words",
]

FEATURE_NAMES = URL_FEATURES + HTML_FEATURES


def defang(text):
    # make a link unclickable: http -> hxxp and . -> [.]
    return text.replace("http", "hxxp").replace(".", "[.]")


def get_host(url):
    if not url.startswith("http"):
        url = "http://" + url
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        # some phishing urls are broken on purpose
        host = ""
    if host.startswith("www."):
        host = host[4:]
    return host


def url_features(url):
    if not url.startswith("http"):
        url = "http://" + url
    try:
        parsed = urlparse(url)
        path = parsed.path
        https = 1 if parsed.scheme == "https" else 0
    except ValueError:
        path = ""
        https = 0

    host = get_host(url)
    lower = url.lower()

    has_ip = 0
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        has_ip = 1

    # mail.google.com -> 3 parts -> 1 subdomain
    num_subdomains = max(len(host.split(".")) - 2, 0)

    found_words = []
    for w in SUSPICIOUS_WORDS:
        if w in lower:
            found_words.append(w)

    special = 0
    digits = 0
    for ch in url:
        if ch in "?=&%_~+!*":
            special += 1
        if ch.isdigit():
            digits += 1

    numbers = [
        len(url),
        len(host),
        url.count("."),
        url.count("-"),
        digits,
        special,
        1 if "@" in url else 0,
        has_ip,
        https,
        num_subdomains,
        len(path),
        len(found_words),
    ]

    # evidence = short sentences about what we actually found
    evidence = []
    if has_ip:
        evidence.append("the address uses an IP number instead of a domain name")
    if "@" in url:
        evidence.append("the URL contains @ (the browser ignores what comes before it)")
    if found_words:
        evidence.append("suspicious words in the URL: " + ", ".join(found_words))
    if url.count("-") >= 2:
        evidence.append("the URL has " + str(url.count("-")) + " hyphens")
    # an ip like 10.20.30.40 also has dots, but those are not subdomains
    if num_subdomains >= 2 and not has_ip:
        evidence.append("the domain has " + str(num_subdomains) + " subdomains")
    if not https:
        evidence.append("the site does not use HTTPS")

    return numbers, evidence


def html_features(html, url):
    soup = BeautifulSoup(html, "html.parser")
    host = get_host(url)
    evidence = []

    forms = soup.find_all("form")
    inputs = soup.find_all("input")

    has_password = 0
    hidden = 0
    for i in inputs:
        kind = str(i.get("type") or "").lower()
        if kind == "password":
            has_password = 1
        if kind == "hidden":
            hidden += 1

    # a form that sends the data to another website (or to an email)
    external_form = 0
    for f in forms:
        action = str(f.get("action") or "").lower()
        if action.startswith("http") and host not in action:
            external_form = 1
            evidence.append("a form sends your data to another site: " + defang(get_host(action)))
        if action.startswith("mailto:"):
            external_form = 1
            evidence.append("a form sends your data to an email address")

    links = soup.find_all("a", href=True)
    external = 0
    for a in links:
        href = str(a["href"]).lower()
        if href.startswith("http") and host not in href:
            external += 1
    if len(links) > 0:
        ratio = round(external / len(links), 2)
    else:
        ratio = 0

    meta_refresh = 0
    for m in soup.find_all("meta"):
        if str(m.get("http-equiv") or "").lower() == "refresh":
            meta_refresh = 1

    title = ""
    if soup.title and soup.title.string:
        title = soup.title.string.strip()

    # urgent words in the visible text of the page
    text = soup.get_text(" ").lower()
    found_urgent = []
    for w in URGENT_WORDS:
        if w in text:
            found_urgent.append(w)

    iframes = len(soup.find_all("iframe"))

    if has_password:
        evidence.append("the page asks for a password")
    if hidden > 0:
        evidence.append("the page has " + str(hidden) + " hidden input fields")
    if found_urgent:
        evidence.append("urgent wording on the page: " + ", ".join(found_urgent))
    if meta_refresh:
        evidence.append("the page redirects you automatically")
    if iframes > 0:
        evidence.append("the page loads content inside " + str(iframes) + " iframe(s)")
    if len(links) == 0:
        evidence.append("the page has no normal links (typical for a fake login page)")

    numbers = [
        len(forms),
        len(inputs),
        has_password,
        hidden,
        external_form,
        len(links),
        ratio,
        iframes,
        len(soup.find_all("script")),
        meta_refresh,
        1 if title == "" else 0,
        round(len(html) / 1024, 1),
        len(found_urgent),
    ]
    return numbers, evidence


def extract_all(url, html):
    # returns (numbers, evidence) for url + html together
    url = str(url).strip()
    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="ignore")
    u_numbers, u_evidence = url_features(url)
    h_numbers, h_evidence = html_features(html, url)
    return u_numbers + h_numbers, h_evidence + u_evidence


def extract(url, html):
    # only the numbers (this is what make_features.py uses for training)
    numbers, evidence = extract_all(url, html)
    return numbers


def extract_url_only(url):
    # for requests that come without html
    return url_features(str(url).strip())
