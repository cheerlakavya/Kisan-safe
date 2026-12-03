"""Link checker: rule-based phishing detection (no internet needed)."""
import re
import difflib
from urllib.parse import urlparse

TRUSTED = [
    "pmkisan.gov.in", "gov.in", "nic.in", "india.gov.in", "ap.gov.in",
    "meeseva.ap.gov.in", "sbi.co.in", "onlinesbi.sbi", "npci.org.in",
    "google.com", "youtube.com", "whatsapp.com", "phonepe.com", "paytm.com",
    "amazon.in", "flipkart.com", "irctc.co.in", "wikipedia.org",
]
BRANDS = ["pmkisan", "kisan", "sbi", "paytm", "phonepe", "google", "whatsapp",
          "amazon", "flipkart", "hdfc", "icici", "irctc", "facebook"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rb.gy",
              "is.gd", "shorturl.at", "ow.ly"]
BAD_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click",
            ".work", ".buzz", ".icu", ".rest", ".monster", ".loan")
KEYWORDS = ["login", "verify", "update", "kyc", "otp", "bank", "account",
            "secure", "subsidy", "lottery", "prize", "winner", "free", "claim",
            "gift", "refund", "reward", "urgent", "blocked", "suspend"]

MESSAGES = {
    "dangerous": "ఇది ప్రమాదకరమైన లింక్. దీన్ని ఓపెన్ చేయకండి. మీ ఓటీపీ, బ్యాంక్ వివరాలు, ఆధార్ నంబర్ ఎవరికీ ఇవ్వకండి.",
    "suspicious": "ఈ లింక్ అనుమానాస్పదంగా ఉంది. ఓపెన్ చేయకపోవడమే మంచిది. అధికారిక వెబ్‌సైట్‌కు నేరుగా వెళ్ళండి.",
    "safe": "ఈ లింక్ సురక్షితంగా కనిపిస్తోంది. అయినా ఓటీపీ, పాస్‌వర్డ్ ఎవరికీ చెప్పకండి.",
}


def _is_trusted(host):
    return any(host == d or host.endswith("." + d) for d in TRUSTED)


def analyze(raw_url):
    reasons, score = [], 0
    url = (raw_url or "").strip()
    explicit_http = url.lower().startswith("http://")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        host, port = "", None

    if not host or "." not in host:
        return _result(100, ["ఇది సరైన లింక్ కాదు"])

    path_q = (p.path + "?" + p.query).lower()
    trusted = _is_trusted(host)

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 40; reasons.append("వెబ్‌సైట్ పేరు బదులు నంబర్లు (IP) ఉన్నాయి")
    if "@" in url:
        score += 30; reasons.append("లింక్‌లో @ గుర్తు ఉంది, ఇది మోసానికి సూచన")
    if explicit_http:
        score += 15; reasons.append("లింక్ https తో మొదలవ్వలేదు, సురక్షితం కాదు")
    if len(url) > 75:
        score += 10; reasons.append("లింక్ చాలా పొడవుగా ఉంది")
    if host.count(".") >= 4:
        score += 15; reasons.append("చాలా ఉప-డొమైన్లు ఉన్నాయి")
    if host.count("-") >= 3:
        score += 10; reasons.append("వెబ్‌సైట్ పేరులో చాలా హైఫన్లు (-) ఉన్నాయి")
    if "xn--" in host:
        score += 30; reasons.append("నకిలీ అక్షరాలు (punycode) వాడారు")
    if host.endswith(BAD_TLDS):
        score += 25; reasons.append("ఈ రకమైన డొమైన్ (.xyz, .top వంటివి) మోసాలకు ఎక్కువగా వాడతారు")
    if host in SHORTENERS:
        score += 30; reasons.append("షార్ట్ లింక్, అసలు వెబ్‌సైట్ ఏదో తెలియదు")
    if port not in (None, 80, 443):
        score += 10; reasons.append("అసాధారణ పోర్ట్ నంబర్ వాడారు")
    if path_q.split("?")[0].endswith(".apk"):
        score += 35; reasons.append("APK ఫైల్ డౌన్‌లోడ్ లింక్, మొబైల్‌లో వైరస్ ఉండొచ్చు")

    hits = [k for k in KEYWORDS if k in host + path_q]
    if hits:
        score += min(8 * len(hits), 24)
        reasons.append("అనుమానాస్పద పదాలు ఉన్నాయి: " + ", ".join(hits[:4]))

    if not trusted:
        parts = [x for x in re.split(r"[.\-]", host) if len(x) > 3]
        for b in BRANDS:
            if b in host:
                score += 35
                reasons.append(f"'{b}' పేరును అనుకరిస్తున్న నకిలీ వెబ్‌సైట్ కావచ్చు")
                break
        else:
            for part in parts:
                if any(0.8 <= difflib.SequenceMatcher(None, part, b).ratio() < 1 for b in BRANDS):
                    score += 40
                    reasons.append("ప్రసిద్ధ వెబ్‌సైట్ పేరును తప్పు స్పెల్లింగ్‌తో వాడారు")
                    break

    if trusted:
        score = min(score, 10)
        reasons.insert(0, "ఇది విశ్వసనీయ వెబ్‌సైట్ల జాబితాలో ఉంది")
    return _result(score, reasons)


def _result(score, reasons):
    score = min(score, 100)
    level = "dangerous" if score >= 50 else "suspicious" if score >= 25 else "safe"
    if not reasons:
        reasons = ["ప్రమాద సూచనలు ఏవీ కనిపించలేదు"]
    return {"level": level, "score": score, "message": MESSAGES[level], "reasons": reasons}
