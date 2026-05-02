"""
feature_extractor.py
--------------------
Converts a raw URL into a numeric feature vector.
The Random Forest model is trained and runs on these features.

Professor explanation:
  - This is the "feature engineering" step in our ML pipeline.
  - We extract 16 numeric features from the URL structure itself.
  - No live HTTP requests are made — all features come from the URL string.
  - Feature values are either binary (0/1) or counts.
"""

import re
from urllib.parse import urlparse


# ── Knowledge-base lists (derived from UCI Phishing Dataset research) ──────────
SUSPICIOUS_TLDS = {
    '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.click',
    '.link', '.online', '.site', '.pw', '.cc', '.ws', '.su', '.icu', '.live'
}

BRAND_NAMES = {
    'paypal', 'amazon', 'apple', 'google', 'microsoft', 'facebook',
    'instagram', 'netflix', 'ebay', 'chase', 'wellsfargo', 'citibank',
    'hsbc', 'visa', 'mastercard', 'dropbox', 'whatsapp', 'telegram',
    'discord', 'dhl', 'fedex', 'ups', 'usps', 'irs', 'medicare'
}

PHISH_KEYWORDS = {
    'login', 'signin', 'secure', 'verify', 'update', 'confirm', 'account',
    'banking', 'wallet', 'password', 'credential', 'suspend', 'unlock',
    'validate', 'authorize', 'authenticate', 'recover', 'restore',
    'alert', 'urgent', 'unusual', 'activity'
}

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
    'is.gd', 'buff.ly', 'rb.gy', 'cutt.ly', 'tiny.cc'
}

SAFE_DOMAINS = {
    'google.com', 'youtube.com', 'facebook.com', 'amazon.com', 'microsoft.com',
    'apple.com', 'twitter.com', 'instagram.com', 'linkedin.com', 'github.com',
    'wikipedia.org', 'stackoverflow.com', 'reddit.com', 'netflix.com', 'paypal.com',
    'bankofamerica.com', 'chase.com', 'wellsfargo.com', 'outlook.com', 'adobe.com',
    'dropbox.com', 'zoom.us', 'slack.com', 'shopify.com', 'cloudflare.com'
}


# ── Feature names (used for report + model column labels) ──────────────────────
FEATURE_NAMES = [
    'has_ip_address',        # 1 if URL uses raw IP instead of domain
    'url_length',            # total character length of URL
    'has_at_symbol',         # 1 if @ appears in URL (redirects host)
    'has_double_slash',      # 1 if // appears in path (redirect trick)
    'has_dash_in_domain',    # number of hyphens in domain name
    'subdomain_depth',       # number of subdomain levels
    'is_https',              # 1 if HTTPS, 0 if HTTP
    'domain_registered_age', # placeholder — always 0 (no WHOIS query)
    'suspicious_tld',        # 1 if TLD is in known-bad list
    'has_phish_keyword',     # 1 if URL contains phishing keyword
    'brand_in_subdomain',    # 1 if brand name appears in subdomain
    'has_url_shortener',     # 1 if domain is a URL shortener
    'has_hex_encoding',      # 1 if %xx encoding present
    'path_depth',            # number of / in path
    'has_port',              # 1 if non-standard port in URL
    'is_safe_domain',        # 1 if domain is in trusted whitelist
]


def extract(url: str) -> dict:
    """
    Extract features from a URL string.
    Returns a dict {feature_name: value} for all 16 features.
    Also returns metadata for the API response (hostname, tld, etc.)
    """
    # Ensure URL has a scheme for parsing
    if not url.startswith('http'):
        url = 'http://' + url

    try:
        parsed = urlparse(url)
    except Exception:
        return None

    hostname  = parsed.hostname or ''
    path      = parsed.path.lower()
    full      = url.lower()
    parts     = hostname.split('.')
    tld       = '.' + parts[-1] if parts else ''
    subdomain = '.'.join(parts[:-2])
    domain    = parts[-2] if len(parts) >= 2 else ''

    # ── Compute each feature ───────────────────────────────────────────────────
    has_ip          = 1 if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', hostname) else 0
    url_length      = len(url)
    has_at          = 1 if '@' in url else 0
    has_dbl_slash   = 1 if '//' in path[1:] else 0
    dash_count      = hostname.count('-')
    sub_depth       = len(parts) - 2 if len(parts) > 2 else 0
    is_https        = 1 if parsed.scheme == 'https' else 0
    susp_tld        = 1 if tld in SUSPICIOUS_TLDS else 0
    phish_kw        = 1 if any(k in full for k in PHISH_KEYWORDS) else 0
    brand_sub       = 1 if any(b in subdomain for b in BRAND_NAMES) and \
                           not any(b == domain for b in BRAND_NAMES) else 0
    shortener       = 1 if any(hostname == s or hostname.endswith('.'+s)
                               for s in URL_SHORTENERS) else 0
    hex_enc         = 1 if re.search(r'%[0-9a-fA-F]{2}', url) else 0
    path_depth      = path.count('/')
    has_port        = 1 if (parsed.port and parsed.port not in (80, 443)) else 0
    safe_domain     = 1 if any(hostname == d or hostname.endswith('.'+d)
                               for d in SAFE_DOMAINS) else 0

    features = {
        'has_ip_address':        has_ip,
        'url_length':            url_length,
        'has_at_symbol':         has_at,
        'has_double_slash':      has_dbl_slash,
        'has_dash_in_domain':    dash_count,
        'subdomain_depth':       sub_depth,
        'is_https':              is_https,
        'domain_registered_age': 0,       # WHOIS not used — always 0
        'suspicious_tld':        susp_tld,
        'has_phish_keyword':     phish_kw,
        'brand_in_subdomain':    brand_sub,
        'has_url_shortener':     shortener,
        'has_hex_encoding':      hex_enc,
        'path_depth':            path_depth,
        'has_port':              has_port,
        'is_safe_domain':        safe_domain,
    }

    metadata = {
        'hostname':  hostname,
        'tld':       tld,
        'subdomain': subdomain,
        'domain':    domain,
        'scheme':    parsed.scheme,
    }

    return {'features': features, 'metadata': metadata}
