import json
import socket
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

DB_PATH = "scans.db"

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


def _normalize_url(url):
    if not url.startswith(("http://", "https://")):
        return "https://" + url
    return url


def fetch_headers(url):
    url = _normalize_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "HeaderLens/0.1"})

    try:
        with urllib.request.urlopen(req, timeout=8) as res:
            return {
                "url": res.geturl(),
                "status": res.status,
                "headers": dict(res.headers.items()),
            }
    except urllib.error.HTTPError as err:
        return {
            "url": err.geturl(),
            "status": err.code,
            "headers": dict(err.headers.items()),
        }
    except Exception as err:
        return {"error": str(err)}


def grade_headers(headers):
    lowered = {k.lower(): v for k, v in headers.items()}
    found = {}
    missing = []

    for h in SECURITY_HEADERS:
        if h in lowered:
            found[h] = lowered[h]
        else:
            missing.append(h)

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
    host = urllib.parse.urlparse(_normalize_url(url)).hostname
    if not host:
        return {"error": "Bad hostname"}

    ctx = ssl.create_default_context()

    try:
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()

        issuer = dict(item[0] for item in cert.get("issuer", ()))
        exp_str = cert.get("notAfter", "")
        days_left = int((ssl.cert_time_to_seconds(exp_str) - time.time()) // 86400)

        return {
            "host": host,
            "issuer": issuer.get("organizationName") or issuer.get("commonName", "Unknown"),
            "expires": exp_str,
            "days_left": days_left,
        }
    except Exception as err:
        return {"error": str(err)}


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                grade TEXT,
                score TEXT,
                issuer TEXT,
                days_left INTEGER,
                missing TEXT,
                scanned_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


def save_scan(url, report, tls_info):
    missing_json = json.dumps(report.get("missing", []))
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO scans (url, grade, score, issuer, days_left, missing)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                url,
                report.get("grade"),
                report.get("score"),
                tls_info.get("issuer"),
                tls_info.get("days_left"),
                missing_json,
            ),
        )


def get_recent_scans(limit=10):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()

    out = []
    for row in rows:
        item = dict(row)
        item["missing"] = json.loads(item["missing"] or "[]")
        out.append(item)
    return out


init_db()

if __name__ == "__main__":
    res = fetch_headers("github.com")
    rep = grade_headers(res.get("headers", {}))
    tls = inspect_tls("github.com")
    target = res.get("url") or "github.com"
    save_scan(target, rep, tls)
    print(target, rep["grade"], rep["score"], tls)
