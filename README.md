# HeaderLens

Local web dashboard for checking a site's HTTP security headers and TLS certificate expiry. Built with just Python's standard library, SQLite, and vanilla HTML/CSS/JS—no Flask or `pip` dependencies to install.

Since browsers block frontend JS from reading cross-origin response headers due to CORS, the local Python server fetches the target URL directly and sends the parsed results back to the UI.

## What it does

- **Header inspection:** Fetches live headers (automatically prepending `https://` if you just type a domain) and checks for 6 common security headers.
- **TLS expiry check:** Opens a socket on port `443` to pull the certificate issuer, expiration date, and remaining days.
- **Local history:** Logs scans to a local `scans.db` SQLite file and keeps the 10 most recent results on the page.

## Grading & checked headers

The scanner looks for `content-security-policy`, `strict-transport-security`, `x-frame-options`, `x-content-type-options`, `referrer-policy`, and `permissions-policy`. 

Scores are based purely on how many are present:
- **A:** all 6
- **B:** 4 or 5
- **C:** 2 or 3
- **F:** 0 or 1

## Running it locally

You only need Python 3 installed.

```bash
git clone https://github.com/ansh-codes-dev/headerlens.git
cd headerlens
python3 server.py
```

Head to `http://127.0.0.1:8000` in your browser, enter a domain (e.g., `github.com`), and hit **Scan**. 

If you just want to test the backend logic from the terminal without starting the web server, run `python3 scanner.py`—it will run a quick scan against `github.com` and write it to the database.

## Project layout & routes

- `scanner.py` — handles the `urllib` requests, header grading, port 443 SSL socket check, and SQLite queries.
- `server.py` — lightweight `http.server` setup serving static files (`/` and `/static/style.css`) alongside two JSON endpoints: `/api/scan?url=<domain>` and `/api/history`.
- `index.html` & `static/style.css` — the frontend interface and fetch calls.

## Caveats

- **Local only:** Uses Python's basic single-threaded `HTTPServer` bound to `127.0.0.1:8000`, so don't expose this publicly.
- **Presence over policy:** Right now it only checks if a security header is set, not whether its directives are configured safely.
- **Standard HTTPS port:** TLS checks are hardcoded to port `443`.
- **Database path:** `scans.db` gets created in whatever directory you run the script from, so make sure you `cd` into the repo first. If you delete the `.db` file to wipe your history, restart `server.py` so it re-initializes the table.
