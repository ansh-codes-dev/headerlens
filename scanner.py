import json
import socket
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

def fetch_headers(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "HeaderLens/0.1"}
    )

    try:
        with urllib.request.urlopen(req, timeout=8) as res:
            return {
                "url": res.geturl(),
                "status": res.status,
                "headers": dict(res.headers.items())
            }
    except urllib.error.HTTPError as e:
        return {
            "url": e.geturl(),
            "status": e.code,
            "headers": dict(e.headers.items())
        }
    except Exception as e:
        return {"error": str(e)}


SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


def grade_headers(headers):
    lower_headers = {}
    for k, v in headers.items():
        lower_headers[k.lower()] = v

    found = {}
    missing = []

    for name in SECURITY_HEADERS:
        if name in lower_headers:
            found[name] = lower_headers[name]
        else:
            missing.append(name)

    score = len(found)
    total = len(SECURITY_HEADERS)

    if score == total:
        grade = "A"
    elif score >= 4:
        grade = "B"
    elif score >= 2:
        grade = "C"
    else:
        grade = "F"

    return {
        "grade": grade,
        "score": f"{score}/{total}",
        "found": found,
        "missing": missing,
    }


def inspect_tls(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    host = urllib.parse.urlparse(url).hostname
    if not host:
        return {"error": "Invalid hostname"}

    context = ssl.create_default_context()

    try:
        with socket.create_connection((host, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()

        issuer = {}
        for item in cert.get("issuer", ()):
            k, v = item[0]
            issuer[k] = v

        exp_text = cert.get("notAfter", "")
        exp_ts = ssl.cert_time_to_seconds(exp_text)
        days_left = int((exp_ts - time.time()) // 86400)

        return {
            "host": host,
            "issuer": issuer.get("organizationName") or issuer.get("commonName", "Unknown"),
            "expires": exp_text,
            "days_left": days_left,
        }
    except Exception as e:
        return {"error": str(e)}


if __name__ == "__main__":
    result = fetch_headers("github.com")
    report = grade_headers(result.get("headers", {}))
    tls_info = inspect_tls("github.com")
    print("URL:", result.get("url"))
    print("Grade:", report["grade"], f"({report['score']})")
    print("Missing:", report["missing"])
    print("TLS:", tls_info)
