import urllib.request
import urllib.error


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


if __name__ == "__main__":
    result = fetch_headers("github.com")
    report = grade_headers(result.get("headers", {}))
    print("URL:", result.get("url"))
    print("Grade:", report["grade"], f"({report['score']})")
    print("Missing:", report["missing"])
