
from flask import Flask, render_template, request, jsonify
from urllib.parse import urlparse
import ipaddress
import re

app = Flask(__name__)

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure",
    "account", "banking", "password",
    "signin", "wallet", "confirm", "free",
    "gift", "claim", "bonus"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "shorturl.at"
]


def analyze_url(url):

    result = {
        "score": 0,
        "level": "",
        "findings": []
    }

    url = url.strip()

    if not url:
        return {
            "error": "Please enter a URL."
        }

    if len(url) > 2048:
        return {
            "error": "URL is too long."
        }

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        return {
            "error": "URL contains invalid control characters."
        }

    if re.search(r"\s", url):
        return {
            "error": "URL must not contain spaces."
        }

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    try:
        parsed = urlparse(url)

        hostname = parsed.hostname

        if not hostname or not parsed.netloc:
            return {"error": "Invalid URL. Please check the address."}

        if parsed.username or parsed.password:
            result["score"] += 25
            result["findings"].append(
                "URL contains user information before the hostname."
            )

        try:
            hostname = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return {"error": "Invalid domain name."}

        if len(hostname) > 253:
            return {"error": "Domain name is too long."}

        # Check whether the hostname is an IP address
        try:
            ipaddress.ip_address(hostname)
            result["score"] += 25
            result["findings"].append(
                "Website uses an IP address instead of a domain name."
            )
        except ValueError:
            pass

        # Check suspicious keywords
        found_words = [
            word for word in SUSPICIOUS_WORDS
            if word in url.lower()
        ]

        if found_words:
            result["score"] += min(30, len(found_words) * 10)
            result["findings"].append(
                "Suspicious keywords found: " + ", ".join(found_words)
            )

        # Check URL length
        if len(url) > 100:
            result["score"] += 10
            result["findings"].append(
                "Unusually long URL."
            )

        # Check excessive subdomains
        if len(hostname.split(".")) > 4:
            result["score"] += 15
            result["findings"].append(
                "Unusually large number of subdomains."
            )

        # Check hyphens
        if hostname.count("-") >= 3:
            result["score"] += 10
            result["findings"].append(
                "Domain contains multiple hyphens."
            )

        # Check punycode
        if "xn--" in hostname:
            result["score"] += 20
            result["findings"].append(
                "Domain uses punycode, which can disguise characters."
            )

        # Check URL shorteners
        if hostname in SHORTENERS:
            result["score"] += 20
            result["findings"].append(
                "URL uses a shortened link."
            )

        # Check unusual ports
        try:
            port = parsed.port
            if port is not None and port not in [80, 443]:
                result["score"] += 10
                result["findings"].append(
                    "Website uses a non-standard port."
                )
        except ValueError:
            return {"error": "Invalid port number."}

        # HTTPS is not proof of safety
        if parsed.scheme.lower() == "http":
            result["score"] += 10
            result["findings"].append(
                "Website does not use HTTPS."
            )

        result["score"] = min(result["score"], 100)

        if result["score"] >= 60:
            result["level"] = "High Risk"
        elif result["score"] >= 30:
            result["level"] = "Suspicious"
        else:
            result["level"] = "Low Risk"

        if not result["findings"]:
            result["findings"].append(
                "No suspicious patterns were detected by the current rules."
            )

        return result

    except Exception:
        return {"error": "Unable to analyze this URL."}


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():

    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    if not isinstance(url, str):
        return jsonify({"error": "Invalid URL input."}), 400

    result = analyze_url(url)

    if "error" in result:
        return jsonify(result), 400

    return jsonify(result)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
