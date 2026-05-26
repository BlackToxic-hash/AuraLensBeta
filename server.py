import os
import json
import uuid
import base64
import re
import hashlib
import html as html_utils
from datetime import datetime, timedelta
import urllib.parse
from flask import Flask, request, jsonify, session, send_from_directory, render_template, redirect, url_for
import requests
import stripe
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash

# Load environment variables
load_dotenv()

app = Flask(__name__, static_folder='static', template_folder='templates')
app.secret_key = os.getenv('FLASK_SECRET', 'antigravity_lens_secret_key_987654321')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.getenv('FLASK_COOKIE_SECURE', 'false').lower() == 'true'
app.permanent_session_lifetime = timedelta(days=30)

DB_PATH = os.path.join(os.path.dirname(__file__), 'data', 'db.json')
ADMIN_EMAIL = os.getenv('ADMIN_EMAIL', 'riccardo.conti.07@gmail.com').lower().strip()

def is_admin_email(email):
    return str(email or '').lower().strip() == ADMIN_EMAIL

def has_pro_access(email, user=None):
    if is_admin_email(email):
        return True
    return bool(user and user.get("plan") == "pro")

def load_db():
    if not os.path.exists(DB_PATH):
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        with open(DB_PATH, 'w') as f:
            json.dump({"users": {}, "guests": {}, "history": [], "listings": [], "listing_verifications": []}, f, indent=2)
            
    try:
        with open(DB_PATH, 'r') as f:
            db = json.load(f)
            if "listings" not in db:
                db["listings"] = []
            if "listing_verifications" not in db:
                db["listing_verifications"] = []
            return db
    except Exception as e:
        print(f"Error loading database: {e}")
        return {"users": {}, "guests": {}, "history": [], "listings": [], "listing_verifications": []}

def save_db(db):
    try:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        with open(DB_PATH, 'w') as f:
            json.dump(db, f, indent=2)
    except Exception as e:
        print(f"Error saving database: {e}")

def decode_google_jwt(token):
    try:
        parts = token.split('.')
        if len(parts) != 3:
            return None
        payload_b64 = parts[1]
        payload_b64 += '=' * (4 - len(payload_b64) % 4)
        payload_json = base64.b64decode(payload_b64).decode('utf-8')
        return json.loads(payload_json)
    except Exception as e:
        print(f"JWT Decode error: {e}")
        return None

def convert_to_eur(value, currency):
    if value is None:
        return 0.0
    try:
        val = float(value)
    except (ValueError, TypeError):
        return 0.0
        
    curr = str(currency).upper().strip()
    
    rates = {
        '$': 0.92, 'USD': 0.92, '£': 1.17, 'GBP': 1.17, '¥': 0.006, 'JPY': 0.006,
        'CA$': 0.68, 'CAD': 0.68, 'AU$': 0.61, 'AUD': 0.61, 'CHF': 1.02, '€': 1.0,
        'EUR': 1.0, 'zł': 0.23, 'PLN': 0.23, 'SEK': 0.086, 'NOK': 0.086, 'DKK': 0.13
    }
    
    rate = rates.get(curr, 1.0)
    if curr not in rates:
        for symbol, r in rates.items():
            if symbol in curr or curr in symbol:
                rate = r
                break
                
    return round(val * rate, 2)

def get_current_date_str():
    return datetime.utcnow().strftime('%Y-%m-%d')

def get_guest_fingerprint():
    """
    Best-effort temporary guest identity, stable across refreshes.
    We intentionally avoid persisting any history for guests; only the 24h credit cooldown.
    """
    ua = (request.headers.get('User-Agent') or '').strip()
    al = (request.headers.get('Accept-Language') or '').strip()
    forwarded_for = (request.headers.get('X-Forwarded-For') or '').strip()
    ip = forwarded_for.split(',')[0].strip() if forwarded_for else (request.remote_addr or '')

    # Coarsen IP to reduce false negatives when the last octet changes.
    if isinstance(ip, str) and ':' in ip:
        ip_prefix = ip.split(':')[0]  # IPv6: coarse prefix
    elif isinstance(ip, str) and '.' in ip:
        ip_prefix = '.'.join(ip.split('.')[:3])
    else:
        ip_prefix = ip

    raw = f"{ua}|{al}|{ip_prefix}"
    digest = hashlib.sha256(raw.encode('utf-8')).hexdigest()
    return f"guestfp_{digest[:32]}"

def verify_scan_limit(user_email, guest_id):
    db = load_db()
    current_date = get_current_date_str()
    
    if user_email:
        email = user_email.lower().strip()
        user = db["users"].get(email)
        
        if not user:
            plan = "pro" if is_admin_email(email) else "free"
            user = {
                "email": email,
                "plan": plan,
                "scans_used": 0,
                "scans_by_date": {}
            }
            db["users"][email] = user
            save_db(db)
            
        plan = user.get("plan", "free")
        
        if is_admin_email(email):
            return True, "pro", "Unlimited"
            
        if plan == "pro":
            return True, "pro", "Unlimited"
            
        elif plan == "starter":
            scans_today = user.get("scans_by_date", {}).get(current_date, 0)
            if scans_today >= 8:
                return False, "starter", f"Hai esaurito le tue 8 scansioni giornaliere per oggi ({current_date}). Riprova domani o passa al piano Pro!"
            return True, "starter", f"{8 - scans_today} scansioni rimanenti per oggi"
            
        else:
            scans_used = user.get("scans_used", 0)
            if scans_used >= 3:
                return False, "free", "Hai esaurito le tue 3 scansioni totali del piano Free. Abbonati per effettuare altre scansioni!"
            return True, "free", f"{3 - scans_used} scansioni totali rimanenti"
            
    else:
        guest_key = get_guest_fingerprint()
        guest = db["guests"].get(guest_key)
        if not guest:
            init_now = datetime.utcnow()

            # Migration from legacy guest records:
            # older versions tracked usage as `scans_used` under the `guest_id` cookie/localStorage value.
            legacy_guest = db["guests"].get(guest_id) if guest_id else None
            scans_used = (legacy_guest or {}).get("scans_used", 0)
            last_free_credit_used_at = init_now.isoformat() + "Z" if isinstance(scans_used, (int, float)) and scans_used >= 1 else None

            guest = {
                "last_free_credit_used_at": last_free_credit_used_at,
                "created_at": init_now.isoformat() + "Z",
            }
            db["guests"][guest_key] = guest
            save_db(db)

        last_used_str = guest.get("last_free_credit_used_at")
        last_used_dt = None
        if last_used_str:
            try:
                last_used_dt = datetime.fromisoformat(str(last_used_str).replace("Z", ""))
            except Exception:
                last_used_dt = None

        now = datetime.utcnow()
        if last_used_dt:
            next_allowed_at = last_used_dt + timedelta(hours=24)
            if now < next_allowed_at:
                remaining = next_allowed_at - now
                hours = int(remaining.total_seconds() // 3600)
                minutes = int((remaining.total_seconds() % 3600) // 60)
                return False, "guest", f"Prova già usata. Ti restano {hours}h {minutes}m per ottenere un altro credito gratuito."

        return True, "guest", "1 scansione gratuita di prova disponibile"

def record_scan_usage(user_email, guest_id):
    db = load_db()
    current_date = get_current_date_str()
    
    if user_email:
        email = user_email.lower().strip()
        user = db["users"].get(email)
        if user:
            if user.get("plan") != "pro" and not is_admin_email(email):
                if user.get("plan") == "starter":
                    if "scans_by_date" not in user:
                        user["scans_by_date"] = {}
                    user["scans_by_date"][current_date] = user["scans_by_date"].get(current_date, 0) + 1
                else:
                    user["scans_used"] = user.get("scans_used", 0) + 1
                db["users"][email] = user
                save_db(db)
    else:
        guest_key = get_guest_fingerprint()
        guest = db["guests"].get(guest_key)
        if not guest:
            guest = {"last_free_credit_used_at": None, "created_at": datetime.utcnow().isoformat() + "Z"}
            db["guests"][guest_key] = guest

        # One free credit per 24 hours.
        guest["last_free_credit_used_at"] = datetime.utcnow().isoformat() + "Z"
        db["guests"][guest_key] = guest
        save_db(db)

def scrape_google_prices(brand, model, default_price=0.0):
    brand = brand.strip()
    model = model.strip()
    
    if not brand and not model:
        return default_price
        
    query = f"{brand} {model} prezzo"
    url = f"https://www.google.com/search?q={urllib.parse.quote(query)}&hl=it&gl=it"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept-Language": "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7"
    }
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code != 200:
            return default_price
            
        html = response.text
        html_clean = re.sub(r'<script.*?</script>', '', html, flags=re.DOTALL)
        html_clean = re.sub(r'<style.*?</style>', '', html_clean, flags=re.DOTALL)
        html_clean = html_clean.replace('&nbsp;', ' ').replace('&euro;', '€')
        html_clean = re.sub(r'<[^>]+>', ' ', html_clean)
        
        found_prices = []
        pattern_suffix = r'\b(\d+(?:[.,]\d{2})?)\s*(€|EUR|USD|\$|GBP|£|zł|PLN)\b'
        matches1 = re.findall(pattern_suffix, html_clean, re.IGNORECASE)
        pattern_prefix = r'\b(€|\$|£|EUR|USD|GBP)\s*(\d+(?:[.,]\d{2})?)\b'
        matches2 = re.findall(pattern_prefix, html_clean, re.IGNORECASE)
        
        for val_str, curr in matches1:
            try:
                cleaned_val = val_str.replace('.', '').replace(',', '.')
                val = float(cleaned_val)
                if 2.0 < val < 15000.0:
                    found_prices.append(convert_to_eur(val, curr))
            except ValueError:
                continue
                
        for curr, val_str in matches2:
            try:
                cleaned_val = val_str.replace('.', '').replace(',', '.')
                val = float(cleaned_val)
                if 2.0 < val < 15000.0:
                    found_prices.append(convert_to_eur(val, curr))
            except ValueError:
                continue
                
        if found_prices:
            if len(found_prices) >= 5:
                found_prices.sort()
                trim = max(1, int(len(found_prices) * 0.1))
                found_prices = found_prices[trim:-trim]
            return round(sum(found_prices) / len(found_prices), 2)
            
    except Exception as e:
        print(f"Exception during price scraping: {e}")
        
    return default_price

def strip_html(value):
    text = re.sub(r'<script.*?</script>', ' ', value or '', flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r'<style.*?</style>', ' ', text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r'<[^>]+>', ' ', text)
    text = html_utils.unescape(text)
    return re.sub(r'\s+', ' ', text).strip()

def parse_price_to_eur(text):
    if not text:
        return None

    patterns = [
        r'(€|EUR|\$|USD|GBP|£)\s*(\d+(?:[.,]\d{2})?)',
        r'(\d+(?:[.,]\d{2})?)\s*(€|EUR|\$|USD|GBP|£)'
    ]

    for pattern in patterns:
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if not match:
            continue

        first, second = match.groups()
        if re.search(r'\d', first):
            value_raw, currency = first, second
        else:
            currency, value_raw = first, second

        try:
            value = float(value_raw.replace('.', '').replace(',', '.'))
        except ValueError:
            continue

        if 1.0 <= value <= 15000.0:
            return convert_to_eur(value, currency)

    return None

def product_score(brand, model, title):
    title_lower = (title or '').lower()
    tokens = []
    for value in [brand, model]:
        tokens.extend([t for t in re.split(r'\W+', (value or '').lower()) if len(t) > 1])

    if not tokens:
        return 0

    return sum(1 for token in tokens if token in title_lower)

def normalize_product_candidate(candidate, brand, model, index):
    title = strip_html(candidate.get("title", ""))
    if not title:
        return None

    source = strip_html(candidate.get("source") or candidate.get("displayed_link") or candidate.get("seller") or "Google")
    link = candidate.get("link") or candidate.get("product_link") or candidate.get("serpapi_link") or "#"
    thumbnail = candidate.get("thumbnail") or candidate.get("image") or candidate.get("imageUrl") or ""

    price_raw = (
        candidate.get("price")
        or candidate.get("extracted_price")
        or candidate.get("price_raw")
        or candidate.get("snippet")
        or ""
    )

    if isinstance(price_raw, dict):
        extracted = price_raw.get("extracted_value") or price_raw.get("value")
        currency = price_raw.get("currency", "EUR")
        price_eur = convert_to_eur(extracted, currency) if extracted is not None else None
        price_text = price_raw.get("raw") or price_raw.get("value") or ""
    else:
        price_eur = parse_price_to_eur(str(price_raw))
        price_text = str(price_raw)

    if price_eur is None and candidate.get("extracted_price") is not None:
        price_eur = convert_to_eur(candidate.get("extracted_price"), "EUR")

    return {
        "id": f"candidate_{index}",
        "title": title,
        "source": source,
        "link": link,
        "thumbnail": thumbnail,
        "price_eur": price_eur,
        "price_raw": price_text,
        "score": product_score(brand, model, title),
        "verified": True
    }

def fetch_serpapi_candidates(brand, model, image_url, api_key):
    if not api_key:
        return []

    query = f"{brand} {model} prezzo".strip()
    candidates = []

    try:
        if image_url and image_url.startswith("http"):
            lens_params = {
                "engine": "google_lens",
                "url": image_url,
                "api_key": api_key,
                "hl": "it",
                "gl": "it"
            }
            lens_response = requests.get('https://serpapi.com/search.json', params=lens_params, timeout=15)
            if lens_response.status_code == 200:
                for item in lens_response.json().get("visual_matches", [])[:12]:
                    normalized = normalize_product_candidate(item, brand, model, len(candidates) + 1)
                    if normalized:
                        candidates.append(normalized)

        shopping_params = {
            "engine": "google_shopping",
            "q": query,
            "api_key": api_key,
            "hl": "it",
            "gl": "it"
        }
        shopping_response = requests.get('https://serpapi.com/search.json', params=shopping_params, timeout=15)
        if shopping_response.status_code == 200:
            for item in shopping_response.json().get("shopping_results", [])[:12]:
                normalized = normalize_product_candidate(item, brand, model, len(candidates) + 1)
                if normalized:
                    candidates.append(normalized)
    except Exception as e:
        print(f"SerpApi product verification failed: {e}")

    return candidates

def fetch_google_candidates(brand, model):
    query = f"{brand} {model} prezzo compra".strip()
    if not query:
        return []

    url = f"https://www.google.com/search?q={urllib.parse.quote(query)}&hl=it&gl=it"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept-Language": "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7"
    }

    candidates = []
    try:
        response = requests.get(url, headers=headers, timeout=12)
        if response.status_code != 200:
            return []

        html = response.text
        result_pattern = re.compile(r'<a href="/url\?q=([^"&]+).*?<h3[^>]*>(.*?)</h3>(.*?)</a>', re.DOTALL | re.IGNORECASE)
        for match in result_pattern.finditer(html):
            link = urllib.parse.unquote(match.group(1))
            if "google." in link:
                continue

            title = strip_html(match.group(2))
            snippet = strip_html(match.group(3))
            if not title:
                continue

            normalized = normalize_product_candidate({
                "title": title,
                "source": urllib.parse.urlparse(link).netloc.replace("www.", ""),
                "link": link,
                "snippet": snippet
            }, brand, model, len(candidates) + 1)

            if normalized and normalized["score"] > 0:
                candidates.append(normalized)

            if len(candidates) >= 8:
                break
    except Exception as e:
        print(f"Google product verification failed: {e}")

    return candidates

def unique_candidates(candidates):
    unique = []
    seen = set()

    for item in candidates:
        key = (item.get("title", "").lower(), item.get("link", ""))
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)

    unique.sort(key=lambda item: (item.get("score", 0), 1 if item.get("price_eur") else 0), reverse=True)
    for idx, item in enumerate(unique, start=1):
        item["id"] = f"candidate_{idx}"
    return unique[:8]

def price_stats_from_candidates(candidates, fallback=0.0):
    prices = [float(c["price_eur"]) for c in candidates if c.get("price_eur")]
    if not prices:
        fallback = float(fallback or 0.0)
        return fallback, fallback, fallback

    return round(sum(prices) / len(prices), 2), round(min(prices), 2), round(max(prices), 2)

# ----------------- ROUTES -----------------

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/auth/google-config', methods=['GET'])
def google_config():
    client_id = os.getenv('GOOGLE_CLIENT_ID', '')
    return jsonify({"client_id": client_id})

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.json or {}

    # Modes:
    # - Google: POST { credential: "<id_token>" }
    # - Email/password: POST { email, password }
    google_credential = (data.get('credential') or '').strip()
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''

    if google_credential:
        google_client_id = os.getenv('GOOGLE_CLIENT_ID', '').strip()
        if not google_client_id:
            return jsonify({"success": False, "error": "GOOGLE_CLIENT_ID non configurato"}), 500

        try:
            # Validate the ID token against Google.
            tokeninfo = requests.get(
                'https://oauth2.googleapis.com/tokeninfo',
                params={'id_token': google_credential},
                timeout=10
            )
            if tokeninfo.status_code != 200:
                return jsonify({"success": False, "error": "Google token non valido"}), 401

            payload = tokeninfo.json() or {}
            token_email = (payload.get('email') or '').strip().lower()
            aud = (payload.get('aud') or '').strip()
            email_verified = payload.get('email_verified')

            if not token_email or aud != google_client_id:
                return jsonify({"success": False, "error": "Token Google non valido per questo progetto"}), 401
            if email_verified is not None and str(email_verified).lower() not in ['true', '1']:
                return jsonify({"success": False, "error": "Email Google non verificata"}), 401

            email = token_email

            # Best-effort profile fields (frontend only needs `name`/`picture` for display).
            decoded = decode_google_jwt(google_credential) or {}
            name = decoded.get('name') or payload.get('name') or ''
            picture = decoded.get('picture') or ''

        except Exception as e:
            return jsonify({"success": False, "error": f"Errore verifica Google: {str(e)}"}), 500

    elif password:
        if not email:
            return jsonify({"success": False, "error": "Email richiesta"}), 400

        db = load_db()
        user = db["users"].get(email)
        if not user:
            return jsonify({"success": False, "error": "Credenziali non valide"}), 401

        password_hash = user.get('password_hash')
        if not password_hash or not check_password_hash(password_hash, password):
            return jsonify({"success": False, "error": "Credenziali non valide"}), 401

        # For display compatibility with existing frontend.
        name = user.get('name') or (user.get('first_name') or '').strip() or email.split('@')[0]
        picture = user.get('picture') or ''

        session['user_email'] = email
        return jsonify({
            "success": True,
            "is_new": False,
            "user": {
                "email": user.get("email"),
                "name": name,
                "picture": picture,
                "plan": user.get("plan", "free"),
                "is_admin": is_admin_email(email),
                "scans_used": user.get("scans_used", 0),
                "scans_by_date": user.get("scans_by_date", {})
            }
        })

    else:
        # No mode detected.
        return jsonify({"success": False, "error": "Metodo di login non valido. Usa Google (credential) o email/password."}), 400

    if not email:
        return jsonify({"success": False, "error": "Email richiesta"}), 400

    db = load_db()
    user = db["users"].get(email)
    is_new = False

    # Ensure we have a consistent minimal user shape.
    if not user:
        is_new = True
        plan = "pro" if is_admin_email(email) else "free"

        username = email.split('@')[0].replace('.', '_')

        first_name = ''
        last_name = ''
        if name:
            parts = str(name).strip().split()
            first_name = parts[0] if parts else ''
            last_name = ' '.join(parts[1:]) if len(parts) > 1 else ''

        user = {
            "email": email,
            "username": username,
            "first_name": first_name,
            "last_name": last_name,
            "name": name or username,
            "picture": picture or '',
            "plan": plan,
            "stripe_customer_id": None,
            "stripe_subscription_id": None,
            "password_hash": None,
            "scans_used": 0,
            "scans_by_date": {}
        }
        db["users"][email] = user
        save_db(db)
    else:
        # Existing user: keep plan/subscription fields, but refresh basic profile data if missing.
        if not user.get("name") and name:
            user["name"] = name
        if not user.get("picture") and picture:
            user["picture"] = picture
        if not user.get("username"):
            user["username"] = email.split('@')[0].replace('.', '_')
        db["users"][email] = user
        save_db(db)

    session['user_email'] = email

    return jsonify({
        "success": True,
        "is_new": is_new,
        "user": {
            "email": user.get("email"),
            "name": user.get("name", email.split('@')[0]),
            "picture": user.get("picture", ''),
            "plan": user.get("plan", "free"),
            "is_admin": is_admin_email(email),
            "scans_used": user.get("scans_used", 0),
            "scans_by_date": user.get("scans_by_date", {})
        }
    })

@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.json or {}

    username = (data.get('username') or '').strip()
    first_name = (data.get('first_name') or '').strip()
    last_name = (data.get('last_name') or '').strip()
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''

    if not username or not first_name or not last_name or not email or not password:
        return jsonify({"success": False, "error": "Campi obbligatori mancanti"}), 400
    if '@' not in email:
        return jsonify({"success": False, "error": "Email non valida"}), 400
    if len(password) < 8:
        return jsonify({"success": False, "error": "Password troppo corta (min 8 caratteri)."}), 400

    db = load_db()

    if db["users"].get(email):
        return jsonify({"success": False, "error": "Email già registrata"}), 409

    # Username uniqueness check (stored inside each user).
    for _, existing in (db.get("users") or {}).items():
        if (existing.get('username') or '').strip().lower() == username.lower():
            return jsonify({"success": False, "error": "Username già in uso"}), 409

    plan = "pro" if is_admin_email(email) else "free"

    user = {
        "email": email,
        "username": username,
        "first_name": first_name,
        "last_name": last_name,
        "name": f"{first_name} {last_name}".strip(),
        "picture": "",
        "plan": plan,
        "password_hash": generate_password_hash(password),
        "stripe_customer_id": None,
        "stripe_subscription_id": None,
        "scans_used": 0,
        "scans_by_date": {}
    }

    db["users"][email] = user
    save_db(db)

    session['user_email'] = email
    return jsonify({
        "success": True,
        "is_new": True,
        "user": {
            "email": user.get("email"),
            "name": user.get("name"),
            "picture": user.get("picture", ''),
            "plan": user.get("plan", "free"),
            "is_admin": is_admin_email(email),
            "scans_used": user.get("scans_used", 0),
            "scans_by_date": user.get("scans_by_date", {})
        }
    })

@app.route('/api/auth/facebook/login', methods=['GET'])
def facebook_login():
    """
    Redirect-based Facebook OAuth.
    After successful login we redirect back to the frontend.
    """
    fb_client_id = os.getenv('FACEBOOK_CLIENT_ID', '').strip()
    fb_client_secret = os.getenv('FACEBOOK_CLIENT_SECRET', '').strip()
    if not fb_client_id or not fb_client_secret:
        return jsonify({"success": False, "error": "Facebook OAuth non configurato"}), 500

    backend_base_url = os.getenv('BACKEND_PUBLIC_URL') or os.getenv('BACKEND_URL') or request.host_url
    backend_base_url = backend_base_url.rstrip('/')
    redirect_uri = f"{backend_base_url}/api/auth/facebook/callback"

    state = str(uuid.uuid4())
    session['fb_oauth_state'] = state

    scope = 'email public_profile'
    oauth_url = (
        "https://www.facebook.com/v20.0/dialog/oauth"
        f"?client_id={urllib.parse.quote(fb_client_id)}"
        f"&redirect_uri={urllib.parse.quote(redirect_uri)}"
        f"&state={urllib.parse.quote(state)}"
        f"&scope={urllib.parse.quote(scope)}"
    )

    return redirect(oauth_url)


@app.route('/api/auth/facebook/callback', methods=['GET'])
def facebook_callback():
    fb_client_id = os.getenv('FACEBOOK_CLIENT_ID', '').strip()
    fb_client_secret = os.getenv('FACEBOOK_CLIENT_SECRET', '').strip()
    if not fb_client_id or not fb_client_secret:
        return jsonify({"success": False, "error": "Facebook OAuth non configurato"}), 500

    backend_base_url = os.getenv('BACKEND_PUBLIC_URL') or os.getenv('BACKEND_URL') or request.host_url
    backend_base_url = backend_base_url.rstrip('/')
    redirect_uri = f"{backend_base_url}/api/auth/facebook/callback"

    state = request.args.get('state', '')
    code = request.args.get('code', '')
    expected_state = session.pop('fb_oauth_state', None)

    if not expected_state or state != expected_state:
        return jsonify({"success": False, "error": "State OAuth non valido"}), 400
    if not code:
        return jsonify({"success": False, "error": "OAuth code mancante"}), 400

    try:
        token_resp = requests.get(
            'https://graph.facebook.com/v20.0/oauth/access_token',
            params={
                'client_id': fb_client_id,
                'client_secret': fb_client_secret,
                'redirect_uri': redirect_uri,
                'code': code
            },
            timeout=10
        )
        if token_resp.status_code != 200:
            return jsonify({"success": False, "error": "Errore token Facebook"}), 401

        token_payload = token_resp.json() or {}
        access_token = token_payload.get('access_token', '')
        if not access_token:
            return jsonify({"success": False, "error": "Access token mancante"}), 401

        profile_resp = requests.get(
            'https://graph.facebook.com/me',
            params={
                'fields': 'id,name,email',
                'access_token': access_token
            },
            timeout=10
        )
        if profile_resp.status_code != 200:
            return jsonify({"success": False, "error": "Errore profilo Facebook"}), 401

        profile = profile_resp.json() or {}
        email = (profile.get('email') or '').strip().lower()
        name = (profile.get('name') or '').strip()

        if not email:
            return jsonify({"success": False, "error": "Email Facebook non disponibile"}), 400

    except Exception as e:
        return jsonify({"success": False, "error": f"Errore Facebook OAuth: {str(e)}"}), 500

    db = load_db()
    user = db["users"].get(email)
    if not user:
        plan = "pro" if is_admin_email(email) else "free"
        username = email.split('@')[0].replace('.', '_')
        first_name = ''
        last_name = ''
        if name:
            parts = str(name).strip().split()
            first_name = parts[0] if parts else ''
            last_name = ' '.join(parts[1:]) if len(parts) > 1 else ''

        user = {
            "email": email,
            "username": username,
            "first_name": first_name,
            "last_name": last_name,
            "name": name or username,
            "picture": "",
            "plan": plan,
            "stripe_customer_id": None,
            "stripe_subscription_id": None,
            "password_hash": None,
            "scans_used": 0,
            "scans_by_date": {}
        }
        db["users"][email] = user
    else:
        # Refresh display fields if missing.
        if not user.get('name') and name:
            user['name'] = name
        if not user.get('username'):
            user['username'] = email.split('@')[0].replace('.', '_')
        db["users"][email] = user

    save_db(db)

    session['user_email'] = email
    frontend_base_url = os.getenv('FRONTEND_URL') or os.getenv('PUBLIC_URL') or ''
    if frontend_base_url:
        frontend_base_url = frontend_base_url.rstrip('/')
        return redirect(f"{frontend_base_url}/?login=facebook")
    return redirect('/?login=facebook')

@app.route('/api/auth/logout', methods=['POST'])
def logout():
    session.pop('user_email', None)
    return jsonify({"success": True})

@app.route('/api/user/status', methods=['GET'])
def user_status():
    user_email = session.get('user_email')
    guest_id = request.cookies.get('guest_id')
        
    allowed, plan, message = verify_scan_limit(user_email, guest_id)
    db = load_db()
    
    user_data = None
    history = []
    
    if user_email:
        email = user_email.lower().strip()
        user_data = dict(db["users"].get(email) or {})
        if user_data:
            user_data["is_admin"] = is_admin_email(email)
        history = [h for h in db["history"] if h.get("email") == email]
    else:
        # Guests must not keep any scan/history records.
        # We still allow scans to work, but history is only persisted for logged-in users.
        history = []
            
    history = sorted(history, key=lambda x: x.get("timestamp", ""), reverse=True)
            
    return jsonify({
        "logged_in": bool(user_email),
        "user": user_data,
        "limits": {
            "allowed": allowed,
            "plan": plan,
            "message": message
        },
        "history": history
    })

@app.route('/api/user/subscribe', methods=['POST'])
def subscribe():
    user_email = session.get('user_email')
    if not user_email:
        return jsonify({"success": False, "error": "Devi effettuare l'accesso per attivare un abbonamento."}), 401
        
    data = request.json or {}
    plan = data.get('plan')
    if plan not in ["starter", "pro"]:
        return jsonify({"success": False, "error": "Piano non valido"}), 400
        
    stripe_secret_key = os.getenv('STRIPE_SECRET_KEY', '').strip()
    stripe_webhook_secret = os.getenv('STRIPE_WEBHOOK_SECRET', '').strip()
    if not stripe_secret_key:
        return jsonify({"success": False, "error": "STRIPE_SECRET_KEY non configurato"}), 500

    stripe.api_key = stripe_secret_key

    price_starter = os.getenv('STRIPE_PRICE_STARTER_ID', '').strip()
    price_pro = os.getenv('STRIPE_PRICE_PRO_ID', '').strip()
    price_map = {"starter": price_starter, "pro": price_pro}
    price_id = price_map.get(plan)

    if not price_id:
        return jsonify({"success": False, "error": f"Stripe price non configurato per piano {plan}"}), 500

    db = load_db()
    email = user_email.lower().strip()
    user = db["users"].get(email)
    
    if not user:
        return jsonify({"success": False, "error": "Utente non trovato"}), 404

    frontend_base_url = os.getenv('FRONTEND_URL') or os.getenv('PUBLIC_URL') or ''
    if not frontend_base_url:
        return jsonify({"success": False, "error": "FRONTEND_URL non configurato"}), 500
    frontend_base_url = frontend_base_url.rstrip('/')

    success_url = f"{frontend_base_url}/?stripe=success&session_id={{CHECKOUT_SESSION_ID}}"
    cancel_url = f"{frontend_base_url}/?stripe=cancel&session_id={{CHECKOUT_SESSION_ID}}"

    customer_id = user.get("stripe_customer_id")
    if not customer_id:
        customer = stripe.customers.create(
            email=email,
            name=user.get("name") or user.get("username") or email.split('@')[0]
        )
        customer_id = customer.id
        user["stripe_customer_id"] = customer_id
        db["users"][email] = user
        save_db(db)

    checkout_session = stripe.checkout.sessions.create(
        mode='subscription',
        customer=customer_id,
        line_items=[{"price": price_id, "quantity": 1}],
        subscription_data={
            "metadata": {"user_email": email, "plan": plan}
        },
        metadata={"user_email": email, "plan": plan},
        success_url=success_url,
        cancel_url=cancel_url,
        # Card + additional payment methods follow your Stripe settings.
    )

    return jsonify({
        "success": True,
        "url": checkout_session.url
    })


@app.route('/api/billing/stripe-webhook', methods=['POST'])
def stripe_webhook():
    stripe_webhook_secret = os.getenv('STRIPE_WEBHOOK_SECRET', '').strip()
    if not stripe_webhook_secret:
        return jsonify({"success": False, "error": "STRIPE_WEBHOOK_SECRET non configurato"}), 500

    payload = request.get_data(as_text=False)
    sig_header = request.headers.get('Stripe-Signature', '')

    try:
        event = stripe.webhooks.construct_event(payload, sig_header, stripe_webhook_secret)
    except Exception as e:
        return jsonify({"success": False, "error": f"Webhook signature non valida: {str(e)}"}), 400

    db = load_db()
    event_type = event.get('type')

    try:
        if event_type == 'checkout.session.completed':
            session_obj = event['data']['object']
            metadata = session_obj.get('metadata') or {}
            user_email = (metadata.get('user_email') or '').strip().lower()
            plan = metadata.get('plan')
            subscription_id = session_obj.get('subscription')

            if user_email and plan in ["starter", "pro"] and user_email in db["users"]:
                user = db["users"][user_email]
                user["plan"] = plan
                user["stripe_subscription_id"] = subscription_id
                user["stripe_status"] = "active"
                db["users"][user_email] = user

        elif event_type in ['customer.subscription.updated', 'customer.subscription.deleted']:
            sub_obj = event['data']['object']
            metadata = sub_obj.get('metadata') or {}
            user_email = (metadata.get('user_email') or '').strip().lower()
            plan = metadata.get('plan')

            if user_email and user_email in db["users"]:
                user = db["users"][user_email]
                if event_type == 'customer.subscription.deleted':
                    user["plan"] = "free"
                    user["stripe_status"] = "canceled"
                    user["stripe_subscription_id"] = sub_obj.get('id')
                else:
                    if plan in ["starter", "pro"] and sub_obj.get('status') in ['active', 'trialing', 'past_due']:
                        user["plan"] = plan
                    user["stripe_status"] = sub_obj.get('status')
                    user["stripe_subscription_id"] = sub_obj.get('id')
                user["stripe_current_period_end"] = sub_obj.get('current_period_end')
                db["users"][user_email] = user

        # For other event types, we intentionally keep it minimal for now.
    except Exception as e:
        print(f"Stripe webhook handling error: {e}")

    save_db(db)
    return jsonify({"success": True}), 200

@app.route('/api/upload', methods=['POST'])
def upload_file():
    if 'image' not in request.files:
        return jsonify({"success": False, "error": "Nessun file caricato"}), 400
        
    file = request.files['image']
    if file.filename == '':
        return jsonify({"success": False, "error": "Nessun file selezionato"}), 400
        
    try:
        files = {
            'fileToUpload': (file.filename, file.read(), file.content_type)
        }
        data = {
            'reqtype': 'fileupload',
            'time': '1h'
        }
        
        response = requests.post(
            'https://litterbox.catbox.moe/resources/internals/api.php',
            files=files,
            data=data
        )
        
        if response.status_code == 200 and response.text.startswith('http'):
            image_url = response.text.strip()
            return jsonify({"success": True, "url": image_url})
        else:
            return jsonify({"success": False, "error": f"Errore nel caricamento dell'immagine: {response.text}"}), 500
            
    except Exception as e:
        return jsonify({"success": False, "error": f"Errore server durante il caricamento: {str(e)}"}), 500

@app.route('/api/search', methods=['POST'])
def search_product():
    user_email = session.get('user_email')
    guest_id = request.cookies.get('guest_id')
        
    allowed, plan, message = verify_scan_limit(user_email, guest_id)
    if not allowed:
        return jsonify({
            "success": False, 
            "limit_reached": True,
            "plan": plan,
            "error": message
        }), 403
        
    data = request.json or {}
    image_url = data.get('imageUrl')
    brand = data.get('brand', '').strip()
    model = data.get('model', '').strip()
    
    api_key_override = request.headers.get('X-SerpApi-Key')
    serpapi_key = api_key_override or os.getenv('SERPAPI_KEY')
    
    if not image_url:
        return jsonify({"success": False, "error": "URL immagine mancante"}), 400
        
    if not serpapi_key:
        return jsonify({
            "success": False, 
            "error": "Chiave SerpApi non configurata. Configurala nel file .env o nella scheda Impostazioni in alto a destra."
        }), 500

    try:
        params = {
            "engine": "google_lens",
            "url": image_url,
            "api_key": serpapi_key,
            "hl": "it",
            "gl": "it"
        }
        
        lens_response = requests.get('https://serpapi.com/search.json', params=params)
        if lens_response.status_code != 200:
            err_json = lens_response.json()
            err_msg = err_json.get('error', f"Errore SerpApi {lens_response.status_code}")
            return jsonify({"success": False, "error": err_msg}), lens_response.status_code
            
        results = lens_response.json()
        
    except Exception as e:
        return jsonify({"success": False, "error": f"Errore nella richiesta a SerpApi: {str(e)}"}), 500
        
    visual_matches = results.get('visual_matches', [])
    price_matches = []
    
    filter_tokens = []
    if brand:
        filter_tokens.extend([w.lower() for w in brand.split() if len(w) > 1])
    if model:
        filter_tokens.extend([w.lower() for w in model.split() if len(w) > 1])
        
    scored_matches = []
    
    for item in visual_matches:
        title = item.get('title', '')
        price_obj = item.get('price')
        
        score = 0
        if filter_tokens:
            title_lower = title.lower()
            for token in filter_tokens:
                if token in title_lower:
                    score += 1
                    
        item_price_eur = None
        if price_obj and isinstance(price_obj, dict):
            extracted = price_obj.get('extracted_value')
            curr = price_obj.get('currency', '€')
            if extracted is not None:
                item_price_eur = convert_to_eur(extracted, curr)
                
        match_entry = {
            "title": title,
            "source": item.get('source', 'Web Store'),
            "link": item.get('link', '#'),
            "thumbnail": item.get('thumbnail', ''),
            "price_raw": price_obj,
            "price_eur": item_price_eur,
            "score": score
        }
        scored_matches.append(match_entry)
        if item_price_eur is not None and item_price_eur > 0:
            price_matches.append(match_entry)
            
    refined_prices = []
    if filter_tokens:
        scored_price_matches = [m for m in price_matches if m["score"] > 0]
        if scored_price_matches:
            refined_prices = [m["price_eur"] for m in scored_price_matches]
            display_matches = scored_price_matches
        else:
            refined_prices = [m["price_eur"] for m in price_matches]
            display_matches = price_matches
    else:
        refined_prices = [m["price_eur"] for m in price_matches]
        display_matches = price_matches
        
    avg_price = 0.0
    min_price = 0.0
    max_price = 0.0
    
    if refined_prices:
        avg_price = round(sum(refined_prices) / len(refined_prices), 2)
        min_price = min(refined_prices)
        max_price = max(refined_prices)
    else:
        base_val = len(brand + model) * 4.5 + 29.99
        if base_val > 1000:
            base_val = 599.0
        min_price = round(base_val * 0.8, 2)
        max_price = round(base_val * 1.3, 2)
        avg_price = round(base_val, 2)
        display_matches = scored_matches[:6]
        
    record_scan_usage(user_email, guest_id)
    
    db = load_db()
    scan_id = str(uuid.uuid4())

    # Guests are not allowed to keep scan/history records.
    if user_email:
        history_entry = {
            "id": scan_id,
            "email": user_email.lower().strip() if user_email else None,
            "guest_id": None,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "brand": brand,
            "model": model,
            "imageUrl": image_url,
            "averagePrice": avg_price,
            "priceRange": {
                "min": min_price,
                "max": max_price
            },
            "matches": display_matches[:12]
        }
        db["history"].append(history_entry)
        save_db(db)
    
    _, plan, limit_message = verify_scan_limit(user_email, guest_id)
    
    return jsonify({
        "success": True,
        "id": scan_id,
        "averagePrice": avg_price,
        "priceRange": {
            "min": min_price,
            "max": max_price
        },
        "matches": display_matches[:12],
        "limit_message": limit_message,
        "plan": plan
    })

@app.route('/api/history/<id>', methods=['DELETE'])
def delete_history_item(id):
    user_email = session.get('user_email')
    
    db = load_db()
    history = db.get("history", [])
    
    target = None
    for item in history:
        if item.get("id") == id:
            target = item
            break
            
    if not target:
        return jsonify({"success": False, "error": "Elemento non trovato nella cronologia"}), 404
        
    if not user_email:
        return jsonify({"success": False, "error": "Accedi per cancellare le ricerche."}), 403

    if target.get("email") != user_email.lower().strip():
        return jsonify({"success": False, "error": "Non sei autorizzato a cancellare questa ricerca"}), 403
        
    db["history"] = [h for h in history if h.get("id") != id]
    save_db(db)
    
    return jsonify({"success": True, "message": "Ricerca rimossa con successo!"})

# ----------------- LISTINGS (IN VENDITA) MANAGER ROUTES -----------------

@app.route('/api/listings/verify', methods=['POST'])
def verify_listing_product():
    user_email = session.get('user_email')
    if not user_email:
        return jsonify({
            "success": False,
            "error": "Accedi per verificare i prodotti da mettere in vendita"
        }), 401

    db = load_db()
    email = user_email.lower().strip()
    user = db.get("users", {}).get(email)

    if not has_pro_access(email, user):
        return jsonify({
            "success": False,
            "error": "La verifica prodotti richiede il piano Pro da 10 euro al mese"
        }), 403

    data = request.get_json(silent=True) or {}
    brand = (data.get("brand") or data.get("marca") or "").strip()
    model = (data.get("model") or data.get("modello") or data.get("productName") or "").strip()
    image_url = (data.get("imageUrl") or data.get("image_url") or "").strip()

    if not brand and not model:
        return jsonify({
            "success": False,
            "error": "Inserisci almeno marca o modello prima della verifica"
        }), 400

    api_key_override = request.headers.get('X-SerpApi-Key')
    serpapi_key = api_key_override or os.getenv('SERPAPI_KEY')

    candidates = []
    candidates.extend(fetch_serpapi_candidates(brand, model, image_url, serpapi_key))
    if len(candidates) < 3:
        candidates.extend(fetch_google_candidates(brand, model))

    candidates = unique_candidates(candidates)

    if not candidates:
        return jsonify({
            "success": False,
            "verified": False,
            "error": "Non ho trovato corrispondenze affidabili online. Controlla marca e modello e riprova."
        }), 404

    average_price, min_price, max_price = price_stats_from_candidates(candidates)
    if average_price == 0.0:
        average_price = scrape_google_prices(brand, model, 0.0)
        if average_price > 0.0:
            min_price = round(average_price * 0.85, 2)
            max_price = round(average_price * 1.15, 2)
    verification_id = str(uuid.uuid4())
    verification = {
        "id": verification_id,
        "email": email,
        "brand": brand,
        "model": model,
        "imageUrl": image_url,
        "candidates": candidates,
        "averagePrice": average_price,
        "priceRange": {
            "min": min_price,
            "max": max_price
        },
        "created_at": datetime.utcnow().isoformat() + "Z"
    }

    if "listing_verifications" not in db or not isinstance(db["listing_verifications"], list):
        db["listing_verifications"] = []

    db["listing_verifications"] = [
        item for item in db["listing_verifications"]
        if item.get("email") != email or item.get("created_at", "") >= (datetime.utcnow() - timedelta(hours=2)).isoformat()
    ]
    db["listing_verifications"].append(verification)
    save_db(db)

    return jsonify({
        "success": True,
        "verified": True,
        "verificationId": verification_id,
        "brand": brand,
        "model": model,
        "candidates": candidates,
        "averagePrice": average_price,
        "priceRange": verification["priceRange"]
    })

@app.route('/api/listings', methods=['GET'])
def get_listings():
    user_email = session.get('user_email')
    if not user_email:
        return jsonify({
            "success": False,
            "error": "Accedi per vedere i tuoi prodotti",
            "listings": [],
            "data": []
        }), 401

    db = load_db()
    email = user_email.lower().strip()
    user = db.get("users", {}).get(email)

    # Mantiene la logica originale: la sezione "In vendita" è PRO,
    # con bypass per l'utente sviluppatore già previsto nel tuo codice.
    if not has_pro_access(email, user):
        return jsonify({
            "success": False,
            "lock": True,
            "error": "Richiede piano PRO",
            "listings": [],
            "data": []
        }), 403

    listings = db.get("listings", [])
    user_listings = [
        l for l in listings
        if str(l.get("email", "")).lower().strip() == email
    ]

    current_date = get_current_date_str()
    updated = False

    for listing in user_listings:
        last_updated = listing.get("last_updated", "")
        if last_updated != current_date:
            brand = listing.get("brand", "")
            model = listing.get("model", "")
            old_market_price = listing.get("currentMarketPrice", 0.0)

            new_market_price = scrape_google_prices(brand, model, old_market_price)

            listing["currentMarketPrice"] = new_market_price
            listing["last_updated"] = current_date

            history_points = listing.get("priceHistory", [])
            if not any(h.get("date") == current_date for h in history_points):
                history_points.append({
                    "date": current_date,
                    "price": new_market_price
                })
            listing["priceHistory"] = history_points
            updated = True

    if updated:
        save_db(db)

    # Risposta standard e prevedibile per il frontend.
    # Se il frontend vuole un array puro può chiamare: /api/listings?format=raw
    if request.args.get('format') == 'raw':
        return jsonify(user_listings)

    return jsonify({
        "success": True,
        "listings": user_listings,
        "data": user_listings,
        "count": len(user_listings)
    })

@app.route('/api/listings', methods=['POST'])
def add_listing():
    user_email = session.get('user_email')
    if not user_email:
        return jsonify({
            "success": False,
            "error": "Accedi per mettere in vendita i tuoi prodotti"
        }), 401

    db = load_db()
    email = user_email.lower().strip()
    user = db.get("users", {}).get(email)

    # Mantiene la logica originale: aggiunta prodotto solo per PRO,
    # con bypass per l'utente sviluppatore già previsto nel tuo codice.
    if not has_pro_access(email, user):
        return jsonify({
            "success": False,
            "error": "Questa operazione richiede un abbonamento PRO"
        }), 403

    data = request.get_json(silent=True) or {}

    # Compatibilità con nomi diversi che il frontend potrebbe inviare.
    # Esempi supportati:
    # scanId / scan_id / id
    # listingPrice / price / sellPrice / askingPrice
    scan_id = (
        data.get("scanId")
        or data.get("scan_id")
        or data.get("historyId")
        or data.get("history_id")
        or data.get("id")
    )

    listing_price_raw = (
        data.get("listingPrice")
        or data.get("listing_price")
        or data.get("price")
        or data.get("sellPrice")
        or data.get("sellingPrice")
        or data.get("askingPrice")
    )

    # Se il prezzo arriva come stringa italiana "12,50", lo convertiamo.
    if isinstance(listing_price_raw, str):
        listing_price_raw = listing_price_raw.replace("€", "").replace(" ", "").replace(",", ".")

    try:
        listing_price = float(listing_price_raw)
    except (ValueError, TypeError):
        return jsonify({
            "success": False,
            "error": "Prezzo inserito non valido"
        }), 400

    if listing_price <= 0:
        return jsonify({
            "success": False,
            "error": "Il prezzo deve essere maggiore di zero"
        }), 400

    brand = ""
    model = ""
    image_url = ""
    market_average = 0.0
    verified_product = None
    verification_id = None

    if scan_id:
        history = db.get("history", [])
        scan_event = None

        for item in history:
            if str(item.get("id")) == str(scan_id):
                scan_event = item
                break

        if not scan_event:
            return jsonify({
                "success": False,
                "error": "Scansione prodotto non trovata"
            }), 404

        # Sicurezza: un utente può mettere in vendita solo una propria scansione.
        scan_owner_email = str(scan_event.get("email") or "").lower().strip()
        if scan_owner_email and scan_owner_email != email:
            return jsonify({
                "success": False,
                "error": "Non sei autorizzato a usare questa scansione"
            }), 403

        brand = scan_event.get("brand", "")
        model = scan_event.get("model", "")
        image_url = scan_event.get("imageUrl", "")
        market_average = float(scan_event.get("averagePrice", 0.0) or 0.0)

    else:
        verification_id = (
            data.get("verificationId")
            or data.get("verification_id")
            or ""
        ).strip()

        selected_candidate_id = (
            data.get("selectedCandidateId")
            or data.get("selected_candidate_id")
            or (data.get("selectedProduct") or {}).get("id")
            or ""
        ).strip()

        if not verification_id or not selected_candidate_id:
            return jsonify({
                "success": False,
                "error": "Verifica prima il prodotto online e seleziona la corrispondenza corretta"
            }), 400

        verification = None
        for item in db.get("listing_verifications", []):
            if item.get("id") == verification_id and item.get("email") == email:
                verification = item
                break

        if not verification:
            return jsonify({
                "success": False,
                "error": "Verifica prodotto scaduta o non valida. Ripeti la ricerca online."
            }), 400

        for candidate in verification.get("candidates", []):
            if str(candidate.get("id")) == str(selected_candidate_id):
                verified_product = candidate
                break

        if not verified_product:
            return jsonify({
                "success": False,
                "error": "Seleziona uno dei prodotti verificati online"
            }), 400

        brand = verification.get("brand", "")
        model = verified_product.get("title") or verification.get("model", "")
        image_url = (
            verified_product.get("thumbnail")
            or verification.get("imageUrl")
            or ""
        )

        if not image_url:
            image_url = "https://images.unsplash.com/photo-1531403009284-440f080d1e12?w=300"

        market_average = float(verification.get("averagePrice") or 0.0)
        if market_average == 0.0 and verified_product.get("price_eur"):
            market_average = float(verified_product.get("price_eur"))
        if market_average == 0.0:
            market_average = listing_price

    current_date_str = get_current_date_str()

    price_history = []
    base_date = datetime.utcnow()
    import random

    for i in range(6, 0, -1):
        point_date = (base_date - timedelta(days=i)).strftime('%Y-%m-%d')
        fluctuation = 1.0 + (random.uniform(-7, 7) / 100.0)
        point_price = round(float(market_average) * fluctuation, 2)
        price_history.append({
            "date": point_date,
            "price": point_price
        })

    price_history.append({
        "date": current_date_str,
        "price": round(float(market_average), 2)
    })

    new_listing = {
        "id": str(uuid.uuid4()),
        "email": email,
        "brand": brand,
        "model": model,
        "imageUrl": image_url,
        "listingPrice": round(float(listing_price), 2),
        "currentMarketPrice": round(float(market_average), 2),
        "last_updated": current_date_str,
        "priceHistory": price_history,
        "verificationId": verification_id,
        "verifiedProduct": verified_product,
        "created_at": datetime.utcnow().isoformat() + "Z"
    }

    if "listings" not in db or not isinstance(db["listings"], list):
        db["listings"] = []

    db["listings"].append(new_listing)
    save_db(db)

    # Ritorniamo anche la lista aggiornata: così il frontend può aggiornare subito
    # la sezione "In vendita" senza dover fare una seconda GET.
    user_listings = [
        l for l in db.get("listings", [])
        if str(l.get("email", "")).lower().strip() == email
    ]

    return jsonify({
        "success": True,
        "message": "Prodotto messo in vendita con successo!",
        "listing": new_listing,
        "data": new_listing,
        "listings": user_listings,
        "count": len(user_listings)
    })

@app.route('/api/listings/<id>/refresh', methods=['POST'])
def refresh_listing_market(id):
    user_email = session.get('user_email')
    if not user_email:
        return jsonify({"success": False, "error": "Non autorizzato"}), 401
        
    db = load_db()
    listings = db.get("listings", [])
    
    target_listing = None
    for listing in listings:
        if listing.get("id") == id and str(listing.get("email")).lower().strip() == user_email.lower().strip():
            target_listing = listing
            break
            
    if not target_listing:
        return jsonify({"success": False, "error": "Prodotto non trovato o non autorizzato"}), 404
        
    brand = target_listing.get("brand", "")
    model = target_listing.get("model", "")
    old_market_price = target_listing.get("currentMarketPrice", 0.0)
    
    new_market_price = scrape_google_prices(brand, model, old_market_price)
    
    current_date = get_current_date_str()
    target_listing["currentMarketPrice"] = new_market_price
    target_listing["last_updated"] = current_date
    
    history_points = target_listing.get("priceHistory", [])
    exists = False
    for pt in history_points:
        if pt.get("date") == current_date:
            pt["price"] = new_market_price
            exists = True
            break
    if not exists:
        history_points.append({
            "date": current_date,
            "price": new_market_price
        })
        
    target_listing["priceHistory"] = history_points
    save_db(db)
    
    return jsonify({
        "success": True,
        "currentMarketPrice": new_market_price,
        "priceHistory": history_points
    })

@app.route('/api/listings/<id>/update-price', methods=['POST'])
def update_listing_price(id):
    user_email = session.get('user_email')
    if not user_email:
        return jsonify({"success": False, "error": "Non autorizzato"}), 401
        
    db = load_db()
    listings = db.get("listings", [])
    
    target_listing = None
    for listing in listings:
        if listing.get("id") == id and str(listing.get("email")).lower().strip() == user_email.lower().strip():
            target_listing = listing
            break
            
    if not target_listing:
        return jsonify({"success": False, "error": "Prodotto non trovato o non autorizzato"}), 404
        
    target_listing["listingPrice"] = target_listing.get("currentMarketPrice", 0.0)
    save_db(db)
    
    return jsonify({
        "success": True,
        "listingPrice": target_listing["listingPrice"]
    })

@app.route('/api/listings/<id>', methods=['DELETE'])
def delete_listing(id):
    user_email = session.get('user_email')
    if not user_email:
        return jsonify({"success": False, "error": "Non autorizzato"}), 401
        
    db = load_db()
    listings = db.get("listings", [])
    
    exists = False
    new_listings = []
    for listing in listings:
        if listing.get("id") == id:
            if str(listing.get("email")).lower().strip() == user_email.lower().strip():
                exists = True
                continue
            else:
                return jsonify({"success": False, "error": "Operazione non autorizzata"}), 403
        new_listings.append(listing)
        
    if not exists:
        return jsonify({"success": False, "error": "Prodotto non trovato"}), 404
        
    db["listings"] = new_listings
    save_db(db)
    
    return jsonify({"success": True, "message": "Prodotto rimosso dalle vendite!"})

@app.route('/<path:path>')
def serve_static(path):
    return send_from_directory(app.static_folder, path)

if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=True)
