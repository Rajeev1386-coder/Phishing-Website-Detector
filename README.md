# Phishing Website Detector

A browser-based phishing URL detection tool that analyzes websites using 15+ heuristic features — **no paid APIs, no backend, no installation required.**

---

## What It Does

Paste any URL and the detector instantly analyzes it for phishing signals, gives it a **risk score (0–100%)**, and classifies it as:

- **Safe** — score below 20%
- **Suspicious** — score between 20–50%
- **Phishing Detected** — score above 50%

---

## How It Works

The detector uses **rule-based heuristic analysis** — the same technique used by real antiphishing engines like Google Safe Browsing. Each URL is broken down and checked across 15+ features:

| Feature | What It Checks |
|---|---|
| HTTPS check | Is the connection encrypted? |
| IP address URL | Is the domain a raw IP (e.g. `192.168.1.1/login`)? |
| Suspicious TLD | Is the TLD a known free/abused domain (`.tk`, `.ml`, `.xyz`, etc.)? |
| Brand spoofing in subdomain | Does a brand name appear in the subdomain (e.g. `paypal.evil.com`)? |
| Phishing keywords | Does the URL contain words like `login`, `verify`, `secure`, `update`? |
| Excessive hyphens | Are there 4+ hyphens in the domain? |
| Excessive dots | Are there 5+ dots indicating deep subdomain nesting? |
| URL length | Is the URL unusually long (100+ characters)? |
| @ symbol trick | Does the URL contain `@` to redirect to a different host? |
| URL shortener | Is it a masked link via `bit.ly`, `tinyurl`, etc.? |
| Hex encoding | Are characters obfuscated using `%xx` encoding? |
| Long subdomain | Is the subdomain suspiciously long (20+ characters)? |
| Numeric domain | Does the domain contain a long number sequence? |
| Known safe domain | Is the domain in a trusted whitelist? |
| Phishing keyword in path | Does the URL path contain sensitive terms? |

Each feature adds or subtracts from a **risk score**, which is clamped between 0% and 100%.

---

## Technologies Used

| Technology | Purpose |
|---|---|
| **HTML5** | Structure and layout |
| **CSS3** | Styling, color themes, animations |
| **Vanilla JavaScript (ES6+)** | All detection logic runs in the browser |
| **URL Web API** | Built-in `new URL()` for parsing URLs |
| **No external libraries** | Zero dependencies, zero paid APIs |

---

## Dataset / Knowledge Base

Since this is a frontend-only tool, the "dataset" is embedded as JavaScript arrays based on real phishing research:

- **Safe domain whitelist** — 30 well-known trusted domains (Google, GitHub, Microsoft, etc.)
- **Phishing keyword list** — 18 commonly abused terms in phishing URLs
- **Suspicious TLD list** — 15 known free/abused top-level domains
- **Brand name list** — 20 major brands commonly impersonated in phishing attacks

These lists are derived from publicly available phishing research including:

- [UCI ML Phishing Websites Dataset](https://archive.ics.uci.edu/ml/datasets/phishing+websites)
- [PhishTank Open Phishing Data](https://www.phishtank.com/)
- [APWG eCrime Reports](https://apwg.org/resources/apwg-reports/)

---

## File Structure

```
phishing-detector/
│
├── index.html        ← Full app (HTML + CSS + JS in one file)
└── README.md         ← This file
```

---

## How to Run

1. Download `index.html`
2. Open it in any modern browser (Chrome, Firefox, Edge, Safari)
3. Paste a URL and click **Analyze URL**

No server, no install, no API key needed.

---

## Example URLs to Test

| URL | Expected Result |
|---|---|
| `https://www.google.com` | Safe |
| `http://paypa1-secure-login.tk/verify` | Phishing |
| `https://secure-bankofamerica-login.phish.me/account/update` | Phishing |
| `https://github.com/login` | Safe |
| `http://192.168.1.1/admin` | Suspicious |

---

## Limitations

- This tool uses **heuristics only** — it does not make live HTTP requests or query real-time blocklists
- It cannot detect phishing sites that use legitimate domains or HTTPS certificates
- For production use, combine with live APIs like [Google Safe Browsing API](https://developers.google.com/safe-browsing) (free tier available)

---

## Future Improvements

- [ ] Integrate UCI Phishing Dataset with a trained ML model (Random Forest)
- [ ] Add Python/Flask backend for server-side analysis
- [ ] Connect to Google Safe Browsing API (free)
- [ ] Export scan history as CSV
- [ ] Add bulk URL scanning from a text file

---

## Author

Built as a major project for cybersecurity education.  
Detector logic is based on published phishing URL feature research.

---

## License

MIT License — free to use, modify, and distribute.
