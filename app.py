import os, re, json, sqlite3, secrets, hashlib, hmac, mimetypes, smtplib, ssl
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from flask import Flask, request, jsonify, session, send_from_directory, abort, render_template, redirect
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from xml.sax.saxutils import escape as xml_escape
from email.message import EmailMessage
import requests

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")
DATA = Path(os.getenv("DATA_DIR", BASE / "data"))
UPLOAD_DIR = DATA / "private_uploads"
DATA.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__, template_folder="templates", static_folder="static")
APP_ENV = os.getenv("APP_ENV", os.getenv("FLASK_ENV", "development")).lower()
if APP_ENV == "production":
    required_lengths = {"SECRET_KEY": 32, "OWNER_SETUP_CODE": 12,
                        "ROLE_CODE_ADMIN": 32, "ROLE_CODE_SUPPORT": 32}
    missing = [name for name, minimum in required_lengths.items()
               if len(os.getenv(name, "").strip()) < minimum
               or os.getenv(name, "").strip().startswith("CHANGE_ME")]
    if missing:
        raise RuntimeError("Production configuration is incomplete. Set unique random values (32+ chars) for: " + ", ".join(missing))
    if os.getenv("REQUIRE_EMAIL_VERIFICATION", "1") == "1" and not os.getenv("SMTP_HOST", "").strip():
        raise RuntimeError("REQUIRE_EMAIL_VERIFICATION=1 requires SMTP_HOST and working SMTP credentials.")
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.getenv("COOKIE_SECURE", "1" if APP_ENV == "production" else "0") == "1"),
    MAX_CONTENT_LENGTH=int(os.getenv("MAX_UPLOAD_MB", "500")) * 1024 * 1024,
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
)
DB = Path(os.getenv("DATABASE_PATH", DATA / "gamezone.sqlite3"))
ROLES = {"owner", "admin", "support", "user"}
UPLOAD_EXTS = {".zip", ".rar", ".7z"}
DEFAULT_SETTINGS = {
    "siteName": "GameZone", "primary": "#9b5cff", "secondary": "#21d4fd",
    "accent": "#ff4fc8", "bannerText": "بازی‌ها، مودها و جامعه گیمرها در یک جا",
    "show_games": True, "show_channels": True, "show_about": True,
    "currency": "IRR", "outsideIranPayments": False, "badWords": ""
}
LANGUAGES = ["fa","en","ar","tr","ru","de","fr","es","it","pt","zh","ja","ko","hi","ur","pt-BR","nl","pl","uk","el","sv","no","da","fi","cs","ro","hu","id","vi","th"]

@contextmanager
def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

def now():
    return datetime.now(timezone.utc).isoformat()

def rate_limit(action, limit, window_seconds):
    """Small DB-backed limiter for sensitive auth endpoints (per remote IP)."""
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            ip=request.remote_addr or "unknown"
            cutoff=__import__("time").time()-window_seconds
            current=__import__("time").time()
            with db() as c:
                c.execute("DELETE FROM auth_rate_limits WHERE created_at < ?", (cutoff,))
                count=c.execute(
                    "SELECT COUNT(*) FROM auth_rate_limits WHERE action=? AND ip=? AND created_at>=?",
                    (action,ip,cutoff)
                ).fetchone()[0]
                if count >= limit:
                    response=jsonify(error="rate_limited", message="تعداد درخواست‌ها بیش از حد مجاز است؛ کمی بعد دوباره تلاش کن.")
                    response.status_code=429
                    response.headers["Retry-After"]=str(window_seconds)
                    return response
                c.execute("INSERT INTO auth_rate_limits(action,ip,created_at) VALUES(?,?,?)",(action,ip,current))
            return fn(*args, **kwargs)
        return wrapped
    return decorate

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
          status TEXT NOT NULL DEFAULT 'active', email_verified INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL, last_login TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_users_username_nocase ON users(username COLLATE NOCASE);
        CREATE TABLE IF NOT EXISTS games(
          id INTEGER PRIMARY KEY, title TEXT NOT NULL, category TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '', version TEXT DEFAULT '1.0',
          price_irr INTEGER NOT NULL DEFAULT 0, file_name TEXT, original_name TEXT,
          file_size INTEGER DEFAULT 0, status TEXT NOT NULL DEFAULT 'published',
          uploaded_by INTEGER, created_at TEXT NOT NULL,
          FOREIGN KEY(uploaded_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS comments(
          id INTEGER PRIMARY KEY, game_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
          body TEXT NOT NULL, rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
          status TEXT NOT NULL DEFAULT 'visible', created_at TEXT NOT NULL,
          FOREIGN KEY(game_id) REFERENCES games(id), FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS comment_likes(
          comment_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
          PRIMARY KEY(comment_id,user_id),
          FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS channels(
          id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
          language TEXT NOT NULL DEFAULT 'en', country TEXT DEFAULT '', is_public INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS messages(
          id INTEGER PRIMARY KEY, channel_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
          body TEXT NOT NULL, created_at TEXT NOT NULL,
          FOREIGN KEY(channel_id) REFERENCES channels(id), FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_log(
          id INTEGER PRIMARY KEY, actor_id INTEGER, action TEXT NOT NULL,
          target_type TEXT, target_id TEXT, detail TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS user_history(
          id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
          action TEXT NOT NULL, game_id INTEGER, title TEXT NOT NULL DEFAULT '',
          detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(game_id) REFERENCES games(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_user_history_user_created
          ON user_history(user_id, created_at DESC, id DESC);
        CREATE TABLE IF NOT EXISTS purchases(
          id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, game_id INTEGER NOT NULL,
          amount_irr INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
          provider_ref TEXT, created_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id), FOREIGN KEY(game_id) REFERENCES games(id)
        );
        CREATE TABLE IF NOT EXISTS upload_reviews(
          id INTEGER PRIMARY KEY, game_id INTEGER NOT NULL, submitted_by INTEGER NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending', reviewed_by INTEGER, reviewed_at TEXT,
          FOREIGN KEY(game_id) REFERENCES games(id), FOREIGN KEY(submitted_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS api_keys(
          id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL,
          key_hash TEXT NOT NULL UNIQUE, prefix TEXT NOT NULL, created_at TEXT NOT NULL,
          last_used_at TEXT, revoked_at TEXT,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS email_verification_tokens(
          id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE,
          expires_at TEXT NOT NULL, used_at TEXT,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS password_reset_tokens(
          id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE,
          expires_at TEXT NOT NULL, used_at TEXT,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS auth_rate_limits(
          id INTEGER PRIMARY KEY, action TEXT NOT NULL, ip TEXT NOT NULL,
          created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_auth_rate_action_ip_time
          ON auth_rate_limits(action, ip, created_at);
        CREATE TABLE IF NOT EXISTS comment_reports(
          id INTEGER PRIMARY KEY, comment_id INTEGER NOT NULL, reporter_id INTEGER NOT NULL,
          reason TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
          created_at TEXT NOT NULL, reviewed_by INTEGER, reviewed_at TEXT,
          UNIQUE(comment_id, reporter_id),
          FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE,
          FOREIGN KEY(reporter_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)
        # Migrate accounts from the retired staff role to regular users.
        c.execute("UPDATE users SET role='user' WHERE role='maven'")
        if c.execute("SELECT COUNT(*) FROM channels").fetchone()[0] == 0:
            defaults = [
              ("iran","ایران","fa","IR"),("us","United States","en","US"),
              ("uk","United Kingdom","en","GB"),("germany","Deutschland","de","DE"),
              ("france","France","fr","FR"),("turkey","Türkiye","tr","TR"),
              ("russia","Россия","ru","RU"),("japan","日本","ja","JP"),
              ("arabic","الدول العربية","ar","AR"),("brazil","Brasil","pt-BR","BR")
            ]
            c.executemany("INSERT INTO channels(slug,name,language,country) VALUES(?,?,?,?)", defaults)
        for k,v in DEFAULT_SETTINGS.items():
            c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)",(k,json.dumps(v,ensure_ascii=False)))

init_db()

def public_base_url():
    return os.getenv("PUBLIC_BASE_URL", request.url_root.rstrip("/"))

def send_email(to_email, subject, body):
    """Send mail through configured SMTP. Returns False when SMTP is not configured."""
    host=os.getenv("SMTP_HOST", "").strip()
    if not host:
        return False
    msg=EmailMessage()
    msg["Subject"]=subject
    msg["From"]=os.getenv("SMTP_FROM", os.getenv("SMTP_USER", ""))
    msg["To"]=to_email
    msg.set_content(body)
    port=int(os.getenv("SMTP_PORT", "587"))
    user=os.getenv("SMTP_USER", "")
    password=os.getenv("SMTP_PASSWORD", "")
    if os.getenv("SMTP_USE_SSL", "0") == "1":
        with smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=20) as server:
            if user: server.login(user, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=20) as server:
            server.ehlo()
            if os.getenv("SMTP_STARTTLS", "1") == "1":
                server.starttls(context=ssl.create_default_context()); server.ehlo()
            if user: server.login(user, password)
            server.send_message(msg)
    return True

def issue_email_verification(user_id, email):
    token=secrets.token_urlsafe(36)
    token_hash=hashlib.sha256(token.encode()).hexdigest()
    expires=(datetime.now(timezone.utc)+timedelta(hours=24)).isoformat()
    with db() as c:
        c.execute("INSERT INTO email_verification_tokens(user_id,token_hash,expires_at) VALUES(?,?,?)",(user_id,token_hash,expires))
    link=f"{public_base_url()}/api/verify-email?token={token}"
    return send_email(email, "Verify your GameZone email", f"Open this link to verify your email (valid for 24 hours):\n{link}\nIf you did not create this account, ignore this message.")

def issue_password_reset(user_id, email):
    token=secrets.token_urlsafe(36)
    token_hash=hashlib.sha256(token.encode()).hexdigest()
    expires=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
    with db() as c:
        c.execute("UPDATE password_reset_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL",(now(),user_id))
        c.execute("INSERT INTO password_reset_tokens(user_id,token_hash,expires_at) VALUES(?,?,?)",(user_id,token_hash,expires))
    link=f"{public_base_url()}/?reset_token={token}"
    return send_email(email, "Reset your GameZone password",
                      f"Use this link to reset your GameZone password (valid for one hour):\\n{link}\\nIf you did not request this, ignore this email.")

def zarinpal_base():
    return "https://sandbox.zarinpal.com/pg/v4/payment" if os.getenv("ZARINPAL_SANDBOX", "0") == "1" else "https://payment.zarinpal.com/pg/v4/payment"

def audit(actor, action, target_type=None, target_id=None, detail=None):
    with db() as c:
        c.execute("INSERT INTO audit_log(actor_id,action,target_type,target_id,detail,created_at) VALUES(?,?,?,?,?,?)",
                  (actor,action,target_type,str(target_id) if target_id is not None else None,detail,now()))

def record_user_history(user_id, action, game_id=None, title="", detail=""):
    if not user_id:
        return
    with db() as c:
        c.execute(
            "INSERT INTO user_history(user_id,action,game_id,title,detail,created_at) VALUES(?,?,?,?,?,?)",
            (user_id, action, game_id, clean_text(title, 160), clean_text(detail, 500), now())
        )
        c.execute(
            "DELETE FROM user_history WHERE user_id=? AND id NOT IN "
            "(SELECT id FROM user_history WHERE user_id=? ORDER BY id DESC LIMIT 500)",
            (user_id, user_id)
        )

@app.get("/api/csrf")
def csrf_token():
    token=session.get("_csrf")
    if not token:
        token=secrets.token_urlsafe(32); session["_csrf"]=token
    return jsonify(token=token)

@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    return response

@app.before_request
def csrf_protect():
    if request.headers.get("X-API-Key"):
        # API keys are deliberately read-only. Never let a machine key inherit the
        # owner's interactive admin privileges, even if its owner created it.
        allowed = (
            request.method == "GET" and (
                request.path in ("/api/health", "/api/games", "/api/channels", "/api/integrations/status")
                or re.fullmatch(r"/api/games/[0-9]+", request.path)
                or re.fullmatch(r"/api/channels/[a-zA-Z0-9_-]+/messages", request.path)
            )
        )
        if not allowed:
            return jsonify(error="api_key_scope_forbidden", message="کلیدهای API فقط دسترسی خواندن به endpointهای عمومی دارند."),403
        return None
    if request.path.startswith("/api/") and request.method in ("POST","PUT","PATCH","DELETE"):
        expected=session.get("_csrf")
        supplied=request.headers.get("X-CSRFToken","")
        if not expected or not supplied or not hmac.compare_digest(expected,supplied):
            return jsonify(error="csrf_failed"),403

def current_user():
    uid = session.get("uid")
    api_key=request.headers.get("X-API-Key", "").strip()
    with db() as c:
        if not uid and api_key:
            key_hash=hashlib.sha256(api_key.encode()).hexdigest()
            keyrow=c.execute("SELECT user_id,id FROM api_keys WHERE key_hash=? AND revoked_at IS NULL",(key_hash,)).fetchone()
            if keyrow:
                uid=keyrow["user_id"]
                c.execute("UPDATE api_keys SET last_used_at=? WHERE id=?",(now(),keyrow["id"]))
        if not uid: return None
        u = c.execute("SELECT id,username,email,role,status,email_verified,created_at,last_login FROM users WHERE id=?",(uid,)).fetchone()
    if not u or u["status"] != "active":
        if session.get("uid"): session.clear()
        return None
    return dict(u)

def login_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not current_user(): return jsonify(error="authentication_required"),401
        return fn(*a, **kw)
    return wrapped

def roles(*allowed):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapped(*a, **kw):
            u=current_user()
            if u["role"] not in allowed: return jsonify(error="forbidden"),403
            return fn(*a, **kw)
        return wrapped
    return deco

def staff(u):
    return u and u["role"] in ("owner","admin","support")

def clean_text(value, limit=5000):
    return str(value or "").strip()[:limit]

def settings_dict():
    with db() as c:
        rows=c.execute("SELECT key,value FROM settings").fetchall()
    result=DEFAULT_SETTINGS.copy()
    for r in rows:
        try: result[r["key"]]=json.loads(r["value"])
        except Exception: pass
    return result

def filtered_message(text):
    words=[x.strip().casefold() for x in str(settings_dict().get("badWords","")).replace("\n",",").split(",") if x.strip()]
    normalized=text.casefold()
    return any(w in normalized for w in words)

@app.get("/")
def index():
    canonical_url = public_base_url().rstrip("/") + "/"
    return render_template("index.html", canonical_url=canonical_url, google_verification=os.getenv("GOOGLE_SITE_VERIFICATION", "").strip())

@app.get("/robots.txt")
def robots_txt():
    base = xml_escape(public_base_url().rstrip("/"))
    body = f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n"
    return app.response_class(body, mimetype="text/plain")

@app.get("/sitemap.xml")
def sitemap_xml():
    base = xml_escape(public_base_url().rstrip("/"))
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f'  <url><loc>{base}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n'
        '</urlset>\n'
    )
    return app.response_class(body, mimetype="application/xml")

@app.get("/api/openapi.json")
def openapi_document():
    """Machine-readable API contract for client generation and integration."""
    return jsonify({
      "openapi":"3.0.3",
      "info":{"title":"GameZone API","version":"1.1.0","description":"GameZone server API. Browser writes require CSRF; machine API keys are read-only."},
      "servers":[{"url":"/"}],
      "components":{"securitySchemes":{
        "sessionCookie":{"type":"apiKey","in":"cookie","name":"session"},
        "apiKey":{"type":"apiKey","in":"header","name":"X-API-Key"},
        "csrf":{"type":"apiKey","in":"header","name":"X-CSRFToken"}
      }},
      "paths":{
        "/api/health":{"get":{"summary":"Health check","responses":{"200":{"description":"Service status"}}}},
        "/api/games":{"get":{"summary":"List published games","responses":{"200":{"description":"Game list"}}}},
        "/api/games/{id}":{"get":{"summary":"Get game details and comments","parameters":[{"name":"id","in":"path","required":True,"schema":{"type":"integer"}}],"responses":{"200":{"description":"Game details"},"404":{"description":"Not found"}}}},
        "/api/history":{"get":{"summary":"Read the signed-in user's private activity history","responses":{"200":{"description":"Activity history"},"401":{"description":"Authentication required"}}},"delete":{"summary":"Clear the signed-in user's activity history","responses":{"200":{"description":"History cleared"},"401":{"description":"Authentication required"}}}},
        "/api/channels":{"get":{"summary":"List public channels","responses":{"200":{"description":"Channel list"}}}},
        "/api/channels/{slug}/messages":{"get":{"summary":"Read channel messages","parameters":[{"name":"slug","in":"path","required":True,"schema":{"type":"string"}}],"responses":{"200":{"description":"Messages"}}}},
        "/api/register":{"post":{"summary":"Register a user","responses":{"201":{"description":"Created"},"400":{"description":"Invalid input"},"429":{"description":"Rate limited"}}}},
        "/api/login":{"post":{"summary":"Sign in","responses":{"200":{"description":"Signed in"},"401":{"description":"Invalid credentials"},"429":{"description":"Rate limited"}}}},
        "/api/password-reset/request":{"post":{"summary":"Request password reset email","responses":{"202":{"description":"Request accepted"}}}},
        "/api/password-reset/confirm":{"post":{"summary":"Confirm password reset","responses":{"200":{"description":"Password changed"},"400":{"description":"Invalid token or password"}}}},
        "/api/purchases":{"post":{"summary":"Create payment request (requires configured provider)","responses":{"201":{"description":"Payment URL"},"503":{"description":"Provider not configured"}}}},
        "/api/integrations/me":{"get":{"summary":"Identify the API-key owner","security":[{"apiKey":[]}],"responses":{"200":{"description":"Authenticated integration identity"},"401":{"description":"Invalid API key"}}}},
        "/api/openapi.json":{"get":{"summary":"OpenAPI document","responses":{"200":{"description":"OpenAPI JSON"}}}}
      }
    })

@app.get("/api/health")
def health():
    return jsonify(status="ok", service="GameZone API", languages=LANGUAGES)

@app.get("/api/session")
def api_session():
    return jsonify(user=current_user())

@app.post("/api/register")
@rate_limit("register", 5, 3600)
def register():
    d=request.get_json(silent=True) or {}
    username=clean_text(d.get("username"),40)
    email=clean_text(d.get("email"),254).lower()
    password=str(d.get("password") or "")
    if len(username)<3 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",email) or len(password)<12:
        return jsonify(error="invalid_registration", message="نام کاربری، ایمیل معتبر و رمز حداقل ۱۲ کاراکتری لازم است."),400
    try:
        with db() as c:
            if c.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE",(username,)).fetchone():
                return jsonify(error="email_or_username_exists"),409
            cur=c.execute("INSERT INTO users(username,email,password_hash,role,status,created_at) VALUES(?,?,?,'user','active',?)",
                          (username,email,generate_password_hash(password),now()))
            uid=cur.lastrowid
    except sqlite3.IntegrityError:
        return jsonify(error="email_or_username_exists"),409
    audit(uid,"register","user",uid)
    email_sent=False
    verification_required=os.getenv("REQUIRE_EMAIL_VERIFICATION", "0") == "1"
    if os.getenv("SMTP_HOST"):
        try: email_sent=issue_email_verification(uid,email)
        except Exception: app.logger.exception("Verification email delivery failed")
    if verification_required:
        session.clear()
        return jsonify(user=None, email_verification_sent=email_sent,
                       email_verification_required=True),201
    session.clear(); session["uid"]=uid; session.permanent=True
    return jsonify(user=current_user(), email_verification_sent=email_sent,
                   email_verification_required=False),201

@app.post("/api/setup-owner")
@rate_limit("owner_setup", 5, 3600)
def setup_owner():
    """Create the first owner account using a server-only, one-time bootstrap code."""
    d=request.get_json(silent=True) or {}
    code=str(d.get("code") or "")
    expected=os.getenv("OWNER_SETUP_CODE", "")
    username="MR.VETERN"
    email=clean_text(d.get("email"),254).lower()
    password=str(d.get("password") or "")
    if not expected or not hmac.compare_digest(code, expected):
        return jsonify(error="invalid_owner_setup_code"),403
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",email) or len(password)<14:
        return jsonify(error="invalid_owner_setup_details", message="ایمیل معتبر و رمز عبور حداقل ۱۴ کاراکتری لازم است."),400
    try:
        with db() as c:
            # Serialize concurrent setup attempts so only one first owner can be created.
            c.execute("BEGIN IMMEDIATE")
            if c.execute("SELECT 1 FROM users WHERE role='owner' LIMIT 1").fetchone():
                return jsonify(error="owner_already_exists"),409
            cur=c.execute("INSERT INTO users(username,email,password_hash,role,status,created_at) VALUES(?,?,?,'owner','active',?)",
                          (username,email,generate_password_hash(password),now()))
            uid=cur.lastrowid
    except sqlite3.IntegrityError:
        return jsonify(error="email_or_username_exists"),409
    session.clear(); session["uid"]=uid; session.permanent=True
    audit(uid,"create_first_owner","user",uid,"owner_setup_code")
    return jsonify(user=current_user(), owner_claimed=True),201

@app.get("/api/verify-email")
def verify_email():
    token=request.args.get("token", "")
    token_hash=hashlib.sha256(token.encode()).hexdigest() if token else ""
    with db() as c:
        row=c.execute("SELECT id,user_id,expires_at,used_at FROM email_verification_tokens WHERE token_hash=?",(token_hash,)).fetchone()
        if not row or row["used_at"] or row["expires_at"] < now():
            return jsonify(error="invalid_or_expired_verification_token"),400
        c.execute("UPDATE users SET email_verified=1 WHERE id=?",(row["user_id"],))
        c.execute("UPDATE email_verification_tokens SET used_at=? WHERE id=?",(now(),row["id"]))
    return jsonify(ok=True, email_verified=True, message="Email verified. You can return to GameZone and sign in.")

@app.post("/api/password-reset/request")
@rate_limit("password_reset", 5, 3600)
def request_password_reset():
    d=request.get_json(silent=True) or {}
    email=clean_text(d.get("email"),254).lower()
    # Same response whether the account exists or not, to prevent account enumeration.
    with db() as c:
        user=c.execute("SELECT id,email,status FROM users WHERE email=?",(email,)).fetchone()
    sent=False
    if user and user["status"]=="active" and os.getenv("SMTP_HOST"):
        try:
            sent=issue_password_reset(user["id"],user["email"])
        except Exception:
            app.logger.exception("Password reset email delivery failed")
    return jsonify(ok=True, message="اگر حساب فعالی با این ایمیل وجود داشته باشد، لینک بازیابی ارسال می‌شود.",
                   email_delivery_configured=bool(os.getenv("SMTP_HOST"))),202

@app.post("/api/password-reset/confirm")
@rate_limit("password_reset_confirm", 10, 900)
def confirm_password_reset():
    d=request.get_json(silent=True) or {}
    token=str(d.get("token") or "")
    password=str(d.get("password") or "")
    if len(password)<14:
        return jsonify(error="weak_password",message="رمز جدید باید حداقل ۱۴ کاراکتر باشد."),400
    token_hash=hashlib.sha256(token.encode()).hexdigest() if token else ""
    with db() as c:
        row=c.execute("SELECT id,user_id,expires_at,used_at FROM password_reset_tokens WHERE token_hash=?",(token_hash,)).fetchone()
        if not row or row["used_at"] or row["expires_at"] < now():
            return jsonify(error="invalid_or_expired_reset_token"),400
        c.execute("UPDATE users SET password_hash=? WHERE id=?",
                  (generate_password_hash(password),row["user_id"]))
        c.execute("UPDATE password_reset_tokens SET used_at=? WHERE id=?",(now(),row["id"]))
        c.execute("UPDATE password_reset_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL",
                  (now(),row["user_id"]))
    audit(row["user_id"],"password_reset","user",row["user_id"])
    return jsonify(ok=True,message="رمز عبور با موفقیت تغییر کرد. دوباره وارد شو.")

@app.post("/api/login")
@rate_limit("login", 10, 900)
def login():
    d=request.get_json(silent=True) or {}
    email=clean_text(d.get("email"),254).lower()
    password=str(d.get("password") or "")
    with db() as c:
        u=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
        if not u or u["status"]!="active" or not check_password_hash(u["password_hash"],password):
            return jsonify(error="email_or_password_not_found"),401
        if os.getenv("REQUIRE_EMAIL_VERIFICATION", "0") == "1" and not u["email_verified"]:
            return jsonify(error="email_not_verified"),403
        c.execute("UPDATE users SET last_login=? WHERE id=?",(now(),u["id"]))
    session.clear(); session["uid"]=u["id"]; session.permanent=True
    audit(u["id"],"login","user",u["id"])
    return jsonify(user=current_user())

@app.post("/api/logout")
@login_required
def logout():
    uid=session.get("uid"); session.clear(); audit(uid,"logout","user",uid)
    return jsonify(ok=True)

@app.post("/api/claim-role")
@rate_limit("claim_role", 8, 900)
@login_required
def claim_role():
    # Role invitation secrets are read only from server environment, never shipped to the browser.
    d=request.get_json(silent=True) or {}
    code=str(d.get("code") or "")
    owner_code=os.getenv("OWNER_SETUP_CODE", "")
    if owner_code and hmac.compare_digest(code, owner_code):
        u=current_user()
        if u["role"] == "owner":
            return jsonify(error="already_owner"),400
        with db() as c:
            # The setup code can establish exactly one owner; it cannot replace an existing owner.
            if c.execute("SELECT 1 FROM users WHERE role='owner' LIMIT 1").fetchone():
                return jsonify(error="owner_already_exists"),409
            c.execute("UPDATE users SET role='owner' WHERE id=?",(u["id"],))
        audit(u["id"],"claim_owner","user",u["id"],"first_owner_setup")
        return jsonify(user=current_user(), owner_claimed=True)
    mapping={"admin":os.getenv("ROLE_CODE_ADMIN"),"support":os.getenv("ROLE_CODE_SUPPORT")}
    target=next((role for role,secret in mapping.items() if secret and hmac.compare_digest(code,secret)),None)
    if not target: return jsonify(error="invalid_invitation_code"),403
    u=current_user()
    if u["role"]=="owner": return jsonify(error="owner_role_immutable"),400
    with db() as c:
        c.execute("UPDATE users SET role=? WHERE id=?",(target,u["id"]))
    audit(u["id"],"claim_role","user",u["id"],target)
    return jsonify(user=current_user())

@app.get("/api/admin/api-keys")
@roles("owner")
def list_api_keys():
    with db() as c:
        rows=c.execute("SELECT id,name,prefix,created_at,last_used_at,revoked_at FROM api_keys ORDER BY id DESC").fetchall()
    return jsonify(api_keys=[dict(r) for r in rows])

@app.post("/api/admin/api-keys")
@roles("owner")
def create_api_key():
    d=request.get_json(silent=True) or {}
    name=clean_text(d.get("name"),60)
    if len(name)<3: return jsonify(error="invalid_name"),400
    raw="gz_live_"+secrets.token_urlsafe(36)
    digest=hashlib.sha256(raw.encode()).hexdigest()
    prefix=raw[:14]
    u=current_user()
    with db() as c:
        cur=c.execute("INSERT INTO api_keys(user_id,name,key_hash,prefix,created_at) VALUES(?,?,?,?,?)",
                      (u["id"],name,digest,prefix,now()))
    audit(u["id"],"create_api_key","api_key",cur.lastrowid,name)
    # The plaintext key is returned exactly once and is never stored.
    return jsonify(id=cur.lastrowid,name=name,api_key=raw,warning="Copy this key now. It cannot be shown again."),201

@app.delete("/api/admin/api-keys/<int:key_id>")
@roles("owner")
def revoke_api_key(key_id):
    u=current_user()
    with db() as c:
        cur=c.execute("UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL",(now(),key_id))
        if cur.rowcount==0: return jsonify(error="not_found_or_already_revoked"),404
    audit(u["id"],"revoke_api_key","api_key",key_id)
    return jsonify(ok=True,revoked=True)

@app.get("/api/games")
def list_games():
    with db() as c:
        rows=c.execute("""SELECT g.id,g.title,g.category,g.description AS desc,g.version,g.price_irr,
        g.file_size,g.created_at, COALESCE(AVG(CASE WHEN cm.status='visible' THEN cm.rating END),0) rating
        FROM games g LEFT JOIN comments cm ON cm.game_id=g.id
        WHERE g.status='published' GROUP BY g.id ORDER BY g.created_at DESC""").fetchall()
    return jsonify(games=[dict(r) for r in rows])

@app.post("/api/games")
@roles("owner","admin","support")
def create_game():
    u=current_user()
    title=clean_text(request.form.get("title"),120)
    category=clean_text(request.form.get("category"),30)
    description=clean_text(request.form.get("description"),5000)
    try: price=max(0,int(request.form.get("price_irr","0")))
    except ValueError: return jsonify(error="invalid_price"),400
    f=request.files.get("file")
    if not title or category not in ("single","multi","mods","installer") or not f:
        return jsonify(error="missing_fields"),400
    original=secure_filename(f.filename or "")
    if not original: return jsonify(error="invalid_filename"),400
    ext=Path(original).suffix.lower()
    if ext not in UPLOAD_EXTS: return jsonify(error="unsupported_file_type", allowed=sorted(UPLOAD_EXTS)),400
    stored=secrets.token_hex(24)+ext
    f.save(UPLOAD_DIR/stored)
    size=(UPLOAD_DIR/stored).stat().st_size
    status="pending" if u["role"]=="support" else "published"
    with db() as c:
        cur=c.execute("""INSERT INTO games(title,category,description,price_irr,file_name,original_name,file_size,status,uploaded_by,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?)""",(title,category,description,price,stored,original,size,status,u["id"],now()))
        gid=cur.lastrowid
        if status=="pending":
            c.execute("INSERT INTO upload_reviews(game_id,submitted_by,status) VALUES(?,?,'pending')",(gid,u["id"]))
    audit(u["id"],"upload_game","game",gid,status)
    return jsonify(id=gid,status=status),201

@app.get("/api/games/<int:gid>")
def game_detail(gid):
    with db() as c:
        g=c.execute("""SELECT g.id,g.title,g.category,g.description AS desc,g.version,g.price_irr,g.file_size,g.created_at,
          COALESCE((SELECT AVG(rating) FROM comments WHERE game_id=g.id AND status='visible'),0) AS rating
          FROM games g WHERE g.id=? AND g.status='published'""",(gid,)).fetchone()
        if not g: return jsonify(error="not_found"),404
        viewer=current_user()
        if viewer:
            c.execute(
                "INSERT INTO user_history(user_id,action,game_id,title,detail,created_at) VALUES(?,?,?,?,?,?)",
                (viewer["id"], "view", gid, g["title"], "", now())
            )
            c.execute(
                "DELETE FROM user_history WHERE user_id=? AND id NOT IN "
                "(SELECT id FROM user_history WHERE user_id=? ORDER BY id DESC LIMIT 500)",
                (viewer["id"], viewer["id"])
            )
        comments=c.execute("""SELECT cm.id,cm.body,cm.rating,cm.created_at,u.username,u.role,
        (SELECT COUNT(*) FROM comment_likes cl WHERE cl.comment_id=cm.id) likes
        FROM comments cm JOIN users u ON u.id=cm.user_id WHERE cm.game_id=? AND cm.status='visible'
        ORDER BY cm.created_at DESC""",(gid,)).fetchall()
    return jsonify(game=dict(g),comments=[dict(x) for x in comments])

@app.post("/api/games/<int:gid>/comments")
@login_required
def add_comment(gid):
    d=request.get_json(silent=True) or {}; body=clean_text(d.get("body"),2000)
    try: rating=int(d.get("rating",5))
    except Exception: rating=0
    if not body or rating not in range(1,6): return jsonify(error="invalid_comment"),400
    with db() as c:
        if not c.execute("SELECT 1 FROM games WHERE id=? AND status='published'",(gid,)).fetchone(): return jsonify(error="not_found"),404
        cur=c.execute("INSERT INTO comments(game_id,user_id,body,rating,created_at) VALUES(?,?,?,?,?)",(gid,session["uid"],body,rating,now()))
        game_title=c.execute("SELECT title FROM games WHERE id=?",(gid,)).fetchone()["title"]
    record_user_history(session["uid"],"comment",gid,game_title,body[:180])
    return jsonify(id=cur.lastrowid),201

@app.post("/api/comments/<int:cid>/like")
@login_required
def like_comment(cid):
    with db() as c:
        if not c.execute("SELECT 1 FROM comments WHERE id=? AND status='visible'",(cid,)).fetchone():
            return jsonify(error="not_found"),404
        try: c.execute("INSERT INTO comment_likes(comment_id,user_id) VALUES(?,?)",(cid,session["uid"]))
        except sqlite3.IntegrityError: c.execute("DELETE FROM comment_likes WHERE comment_id=? AND user_id=?",(cid,session["uid"]))
        count=c.execute("SELECT COUNT(*) FROM comment_likes WHERE comment_id=?",(cid,)).fetchone()[0]
    return jsonify(likes=count)

@app.post("/api/comments/<int:cid>/report")
@login_required
def report_comment(cid):
    d=request.get_json(silent=True) or {}
    reason=clean_text(d.get("reason"),500)
    with db() as c:
        if not c.execute("SELECT 1 FROM comments WHERE id=?",(cid,)).fetchone():
            return jsonify(error="not_found"),404
        try:
            c.execute("INSERT INTO comment_reports(comment_id,reporter_id,reason,created_at) VALUES(?,?,?,?)",
                      (cid,session["uid"],reason,now()))
        except sqlite3.IntegrityError:
            return jsonify(error="already_reported"),409
    audit(session["uid"],"report_comment","comment",cid,reason)
    return jsonify(ok=True),201

@app.get("/api/admin/reports")
@roles("owner","admin")
def admin_reports():
    with db() as c:
        rows=c.execute("""SELECT r.id,r.comment_id,r.reason,r.status,r.created_at,
          cm.body,cm.rating,u.username AS reporter,author.username AS comment_author
          FROM comment_reports r JOIN comments cm ON cm.id=r.comment_id
          JOIN users u ON u.id=r.reporter_id JOIN users author ON author.id=cm.user_id
          ORDER BY CASE r.status WHEN 'open' THEN 0 ELSE 1 END,r.created_at DESC""").fetchall()
    return jsonify(reports=[dict(r) for r in rows])

@app.patch("/api/admin/reports/<int:rid>")
@roles("owner","admin")
def update_report(rid):
    d=request.get_json(silent=True) or {}
    status=d.get("status")
    if status not in ("reviewed","dismissed","open"):
        return jsonify(error="invalid_status"),400
    with db() as c:
        cur=c.execute("UPDATE comment_reports SET status=?,reviewed_by=?,reviewed_at=? WHERE id=?",
                      (status,session["uid"],now(),rid))
        if not cur.rowcount: return jsonify(error="not_found"),404
    audit(session["uid"],"update_report","comment_report",rid,status)
    return jsonify(ok=True)

@app.get("/api/history")
@login_required
def get_user_history():
    u=current_user()
    with db() as c:
        rows=c.execute(
            "SELECT h.id,h.action,h.game_id,h.title,h.detail,h.created_at,g.status AS game_status "
            "FROM user_history h LEFT JOIN games g ON g.id=h.game_id "
            "WHERE h.user_id=? ORDER BY h.id DESC LIMIT 200",
            (u["id"],)
        ).fetchall()
    return jsonify(history=[dict(r) for r in rows])


@app.delete("/api/history")
@login_required
def clear_user_history():
    u=current_user()
    with db() as c:
        c.execute("DELETE FROM user_history WHERE user_id=?", (u["id"],))
    return jsonify(ok=True, cleared=True)


@app.get("/api/channels")
def list_channels():
    with db() as c: rows=c.execute("SELECT id,slug,name,language,country,is_public FROM channels ORDER BY name").fetchall()
    return jsonify(channels=[dict(r) for r in rows])

@app.get("/api/channels/<slug>/messages")
def channel_messages(slug):
    with db() as c:
        ch=c.execute("SELECT * FROM channels WHERE slug=?",(slug,)).fetchone()
        if not ch: return jsonify(error="not_found"),404
        rows=c.execute("""SELECT m.id,m.body,m.created_at,u.username,u.role FROM messages m
        JOIN users u ON u.id=m.user_id WHERE m.channel_id=? ORDER BY m.id DESC LIMIT 100""",(ch["id"],)).fetchall()
    return jsonify(messages=[dict(r) for r in reversed(rows)])

@app.post("/api/channels/<slug>/messages")
@login_required
def send_message(slug):
    u=current_user()
    if u["role"] not in ("owner","admin","support","user"): return jsonify(error="forbidden"),403
    d=request.get_json(silent=True) or {}; body=clean_text(d.get("body"),1000)
    if not body: return jsonify(error="empty_message"),400
    if filtered_message(body): return jsonify(error="message_blocked"),422
    with db() as c:
        ch=c.execute("SELECT id FROM channels WHERE slug=?",(slug,)).fetchone()
        if not ch: return jsonify(error="not_found"),404
        cur=c.execute("INSERT INTO messages(channel_id,user_id,body,created_at) VALUES(?,?,?,?)",(ch["id"],u["id"],body,now()))
    return jsonify(id=cur.lastrowid,role=u["role"]),201

@app.get("/api/settings")
def get_settings():
    return jsonify(settings=settings_dict(),languages=LANGUAGES)

@app.put("/api/settings")
@roles("owner")
def put_settings():
    d=request.get_json(silent=True) or {}
    allowed=set(DEFAULT_SETTINGS)
    clean={}
    for k,v in d.items():
        if k not in allowed: continue
        if k in ("primary", "secondary", "accent"):
            if not isinstance(v,str) or not re.fullmatch(r"#[0-9a-fA-F]{6}",v): return jsonify(error="invalid_color", field=k),400
            clean[k]=v
        elif k == "siteName":
            value=clean_text(v,60)
            if not value: return jsonify(error="invalid_site_name"),400
            clean[k]=value
        elif k == "bannerText": clean[k]=clean_text(v,240)
        elif k == "badWords": clean[k]=clean_text(v,3000)
        elif k in ("show_games", "show_channels", "show_about", "outsideIranPayments"):
            if not isinstance(v,bool): return jsonify(error="invalid_boolean", field=k),400
            clean[k]=v
        elif k == "currency":
            if v not in ("IRR", "USD", "EUR"): return jsonify(error="invalid_currency"),400
            clean[k]=v
    with db() as c:
        for k,v in clean.items():
            c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(k,json.dumps(v,ensure_ascii=False)))
    audit(session["uid"],"update_settings","settings",None)
    return jsonify(settings=settings_dict())


def _editor_style(value):
    """Whitelist visual style properties accepted from the owner editor."""
    value = value if isinstance(value, dict) else {}
    clean = {}
    for key in ("color", "backgroundColor"):
        v = value.get(key)
        if isinstance(v, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", v):
            clean[key] = v.lower()
    radius = value.get("borderRadius")
    if isinstance(radius, (int, float)) and 0 <= radius <= 48:
        clean["borderRadius"] = int(radius)
    size = value.get("fontSize")
    if isinstance(size, (int, float)) and 12 <= size <= 72:
        clean["fontSize"] = int(size)
    return clean


def _editor_state():
    with db() as c:
        row = c.execute("SELECT value FROM settings WHERE key='visualEditor'").fetchone()
    if not row:
        return {"overrides": {}, "blocks": []}
    try:
        data = json.loads(row["value"])
        if not isinstance(data, dict): raise ValueError("invalid")
        return {"overrides": data.get("overrides", {}) if isinstance(data.get("overrides", {}), dict) else {},
                "blocks": data.get("blocks", []) if isinstance(data.get("blocks", []), list) else []}
    except (ValueError, TypeError):
        return {"overrides": {}, "blocks": []}


@app.get("/api/site-editor")
def get_site_editor():
    # Public read access is needed to display the owner's published changes.
    return jsonify(editor=_editor_state())


@app.put("/api/site-editor")
@roles("owner")
def save_site_editor():
    d = request.get_json(silent=True) or {}
    overrides = d.get("overrides", {})
    blocks = d.get("blocks", [])
    if not isinstance(overrides, dict) or len(overrides) > 250 or not isinstance(blocks, list) or len(blocks) > 100:
        return jsonify(error="invalid_editor_data"), 400
    clean_overrides = {}
    for key, item in overrides.items():
        if not isinstance(key, str) or not re.fullmatch(r"el-[0-9]{1,4}", key) or not isinstance(item, dict):
            return jsonify(error="invalid_editor_override"), 400
        entry = {"style": _editor_style(item.get("style", {}))}
        if "text" in item:
            if not isinstance(item["text"], str) or len(item["text"]) > 4000:
                return jsonify(error="invalid_editor_text"), 400
            entry["text"] = item["text"]
        clean_overrides[key] = entry
    clean_blocks = []
    allowed_sections = {"home", "games", "channels", "about", "footer"}
    for item in blocks:
        if not isinstance(item, dict) or item.get("type") not in ("text", "image", "video") or item.get("section") not in allowed_sections:
            return jsonify(error="invalid_editor_block"), 400
        content = item.get("content", "")
        if not isinstance(content, str) or not content.strip() or len(content) > 2000:
            return jsonify(error="invalid_editor_content"), 400
        if item["type"] in ("image", "video"):
            if not (content.startswith("/static/site-media/") or content.startswith("https://")):
                return jsonify(error="invalid_media_url"), 400
        clean_blocks.append({
            "id": str(item.get("id", ""))[:64],
            "type": item["type"], "section": item["section"],
            "content": content, "style": _editor_style(item.get("style", {}))
        })
    payload = json.dumps({"overrides": clean_overrides, "blocks": clean_blocks}, ensure_ascii=False)
    if len(payload.encode("utf-8")) > 500_000:
        return jsonify(error="editor_data_too_large"), 413
    with db() as c:
        c.execute("INSERT INTO settings(key,value) VALUES('visualEditor',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (payload,))
    audit(session["uid"], "publish_visual_editor", "site", None, f"{len(clean_overrides)} overrides; {len(clean_blocks)} blocks")
    return jsonify(ok=True, published=True, editor={"overrides": clean_overrides, "blocks": clean_blocks})


@app.post("/api/site-editor/upload")
@roles("owner")
def upload_site_editor_media():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify(error="file_required"), 400
    ext = Path(f.filename).suffix.lower()
    kind = request.form.get("kind", "")
    allowed = {".png", ".jpg", ".jpeg", ".webp", ".gif"} if kind == "image" else {".mp4", ".webm"} if kind == "video" else set()
    if ext not in allowed:
        return jsonify(error="unsupported_media_type"), 415
    data = f.read(50 * 1024 * 1024 + 1)
    if not data or len(data) > 50 * 1024 * 1024:
        return jsonify(error="media_too_large"), 413
    media_dir = BASE / "static" / "site-media"
    media_dir.mkdir(parents=True, exist_ok=True)
    filename = secrets.token_hex(16) + ext
    (media_dir / filename).write_bytes(data)
    audit(session["uid"], "upload_site_media", "site_media", filename, kind)
    return jsonify(url="/static/site-media/" + filename, size=len(data)), 201


@app.get("/api/admin/users")
@roles("owner","admin")
def admin_users():
    with db() as c: rows=c.execute("SELECT id,username,email,role,status,email_verified,created_at,last_login FROM users ORDER BY id DESC").fetchall()
    return jsonify(users=[dict(r) for r in rows])

@app.patch("/api/admin/users/<int:uid>")
@roles("owner","admin")
def update_user(uid):
    actor=current_user(); d=request.get_json(silent=True) or {}
    with db() as c:
        target=c.execute("SELECT id,role FROM users WHERE id=?",(uid,)).fetchone()
        if not target: return jsonify(error="not_found"),404
        if target["role"]=="owner": return jsonify(error="owner_protected"),403
        if actor["role"]=="admin" and target["role"]=="admin": return jsonify(error="forbidden"),403
        sets=[]; vals=[]
        if "status" in d and d["status"] in ("active","banned","disabled"): sets.append("status=?"); vals.append(d["status"])
        if actor["role"]=="owner" and d.get("role") in ("admin","support","user"): sets.append("role=?"); vals.append(d["role"])
        if not sets: return jsonify(error="no_valid_changes"),400
        vals.append(uid); c.execute("UPDATE users SET "+",".join(sets)+" WHERE id=?",vals)
    audit(actor["id"],"update_user","user",uid,json.dumps(d))
    return jsonify(ok=True)

@app.get("/api/admin/audit")
@roles("owner","admin")
def admin_audit():
    """Return a bounded audit trail for the management panel."""
    with db() as c:
        rows=c.execute("""SELECT a.id,a.actor_id,u.username AS actor,a.action,a.target_type,
          a.target_id,a.detail,a.created_at
          FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id
          ORDER BY a.id DESC LIMIT 200""").fetchall()
    return jsonify(events=[dict(r) for r in rows])


@app.get("/api/admin/uploads")
@roles("owner","admin")
def pending_uploads():
    with db() as c:
        rows=c.execute("""SELECT g.id,g.title,g.original_name,g.file_size,g.price_irr,g.created_at,u.username
        FROM games g JOIN users u ON u.id=g.uploaded_by WHERE g.status='pending' ORDER BY g.created_at""").fetchall()
    return jsonify(uploads=[dict(r) for r in rows])

@app.post("/api/admin/uploads/<int:gid>/<action>")
@roles("owner","admin")
def review_upload(gid,action):
    if action not in ("approve","reject","delete"): return jsonify(error="invalid_action"),400
    with db() as c:
        g=c.execute("SELECT * FROM games WHERE id=?",(gid,)).fetchone()
        if not g: return jsonify(error="not_found"),404
        if action=="approve":
            c.execute("UPDATE games SET status='published' WHERE id=?",(gid,))
            c.execute("UPDATE upload_reviews SET status='approved',reviewed_by=?,reviewed_at=? WHERE game_id=?",(session["uid"],now(),gid))
        else:
            c.execute("UPDATE games SET status='rejected' WHERE id=?",(gid,))
            c.execute("UPDATE upload_reviews SET status='rejected',reviewed_by=?,reviewed_at=? WHERE game_id=?",(session["uid"],now(),gid))
            if action=="delete" and g["file_name"]:
                try: (UPLOAD_DIR/g["file_name"]).unlink(missing_ok=True)
                except OSError: pass
    audit(session["uid"],"review_upload","game",gid,action)
    return jsonify(ok=True)

@app.get("/api/download/<int:gid>")
@login_required
def download_game(gid):
    u=current_user()
    with db() as c:
        g=c.execute("SELECT * FROM games WHERE id=? AND status='published'",(gid,)).fetchone()
        if not g: return jsonify(error="not_found"),404
        if g["price_irr"]>0:
            paid=c.execute("SELECT 1 FROM purchases WHERE user_id=? AND game_id=? AND status='paid'",(u["id"],gid)).fetchone()
            if not paid: return jsonify(error="purchase_required"),402
        if not g["file_name"]: return jsonify(error="file_unavailable"),404
        file_name=g["file_name"]; original=g["original_name"] or file_name
    audit(u["id"],"download","game",gid)
    record_user_history(u["id"],"download",gid,g["title"],original)
    return send_from_directory(UPLOAD_DIR,file_name,as_attachment=True,download_name=original)

@app.post("/api/purchases")
@login_required
def create_purchase():
    """Create a real Zarinpal payment request; requires server-side merchant credentials."""
    d=request.get_json(silent=True) or {}
    try: gid=int(d.get("game_id"))
    except Exception: return jsonify(error="invalid_game"),400
    merchant=os.getenv("ZARINPAL_MERCHANT_ID", "").strip()
    if not merchant:
        return jsonify(error="payment_provider_not_configured",
                       message="برای فعال شدن پرداخت، ZARINPAL_MERCHANT_ID معتبر را در تنظیمات محرمانه سرور قرار بده."),503
    u=current_user()
    with db() as c:
        g=c.execute("SELECT id,title,price_irr FROM games WHERE id=? AND status='published'",(gid,)).fetchone()
        if not g: return jsonify(error="not_found"),404
        if g["price_irr"]<=0: return jsonify(error="free_item_use_download"),400
        cur=c.execute("INSERT INTO purchases(user_id,game_id,amount_irr,status,created_at) VALUES(?,?,?,'pending',?)",
                      (u["id"],gid,g["price_irr"],now()))
        purchase_id=cur.lastrowid
    payload={"merchant_id":merchant,"amount":int(g["price_irr"]),
             "callback_url":f"{public_base_url()}/api/payments/zarinpal/callback?purchase_id={purchase_id}",
             "description":f"GameZone purchase #{purchase_id}: {g['title']}",
             "metadata":{"email":u["email"],"mobile":""}}
    try:
        resp=requests.post(zarinpal_base()+"/request.json",json=payload,timeout=20)
        data=resp.json().get("data",{})
        if resp.ok and data.get("code") in (100, "100") and data.get("authority"):
            authority=data["authority"]
            with db() as c: c.execute("UPDATE purchases SET provider_ref=? WHERE id=?",(authority,purchase_id))
            pay_base="https://sandbox.zarinpal.com/pg/StartPay/" if os.getenv("ZARINPAL_SANDBOX", "0")=="1" else "https://www.zarinpal.com/pg/StartPay/"
            audit(u["id"],"payment_started","purchase",purchase_id,"zarinpal")
            return jsonify(ok=True,purchase_id=purchase_id,authority=authority,payment_url=pay_base+authority),201
        app.logger.error("Zarinpal request rejected: %s",resp.text[:1000])
    except requests.RequestException:
        app.logger.exception("Zarinpal request failed")
    with db() as c: c.execute("UPDATE purchases SET status='failed' WHERE id=?",(purchase_id,))
    return jsonify(error="payment_request_failed",message="درخواست پرداخت از درگاه پذیرفته نشد؛ بعداً دوباره تلاش کن."),502

@app.get("/api/payments/zarinpal/callback")
def zarinpal_callback():
    """Verify gateway callback server-to-server; browser return alone never marks a purchase paid."""
    purchase_id=request.args.get("purchase_id", type=int)
    authority=request.args.get("Authority", "")
    status=request.args.get("Status", "")
    merchant=os.getenv("ZARINPAL_MERCHANT_ID", "").strip()
    if not purchase_id or not authority or status != "OK" or not merchant:
        return jsonify(error="payment_not_completed"),400
    with db() as c:
        purchase=c.execute("SELECT id,user_id,game_id,amount_irr,status,provider_ref FROM purchases WHERE id=?",(purchase_id,)).fetchone()
        if not purchase or purchase["status"] != "pending" or not hmac.compare_digest(purchase["provider_ref"] or "",authority):
            return jsonify(error="invalid_payment_reference"),400
    try:
        resp=requests.post(zarinpal_base()+"/verify.json",json={"merchant_id":merchant,"amount":int(purchase["amount_irr"]),"authority":authority},timeout=20)
        data=resp.json().get("data",{})
        if resp.ok and data.get("code") in (100,101,"100","101"):
            with db() as c:
                c.execute("UPDATE purchases SET status='paid' WHERE id=? AND status='pending'",(purchase_id,))
            audit(purchase["user_id"],"payment_verified","purchase",purchase_id,"zarinpal")
            with db() as c:
                purchased_game=c.execute("SELECT title FROM games WHERE id=?",(purchase["game_id"],)).fetchone()
            record_user_history(purchase["user_id"],"purchase",purchase["game_id"],
                                purchased_game["title"] if purchased_game else "",f"purchase #{purchase_id}")
            return jsonify(ok=True,paid=True,purchase_id=purchase_id,ref_id=data.get("ref_id"))
        app.logger.warning("Zarinpal verification unsuccessful: %s",resp.text[:1000])
    except requests.RequestException:
        app.logger.exception("Zarinpal verification failed")
    with db() as c: c.execute("UPDATE purchases SET status='failed' WHERE id=? AND status='pending'",(purchase_id,))
    return jsonify(error="payment_verification_failed"),402

@app.get("/api/integrations/me")
@login_required
def integrations_me():
    u=current_user()
    return jsonify(user={"id":u["id"],"username":u["username"],"role":u["role"]})

@app.get("/api/integrations/status")
def integrations_status():
    """Public capability status; never reveals credentials or secret values."""
    return jsonify(api={"version":"1.0","base_path":"/api","auth":"session-cookie+CSRF"},
                   email={"provider":"smtp" if os.getenv("SMTP_HOST") else None,"configured":bool(os.getenv("SMTP_HOST")),
                          "verification_required":os.getenv("REQUIRE_EMAIL_VERIFICATION","0")=="1"},
                   payment={"provider":"zarinpal" if os.getenv("ZARINPAL_MERCHANT_ID") else None,
                            "configured":bool(os.getenv("ZARINPAL_MERCHANT_ID")),
                            "sandbox":os.getenv("ZARINPAL_SANDBOX","0")=="1"})

@app.errorhandler(413)
def too_large(_): return jsonify(error="file_too_large"),413

@app.errorhandler(500)
def server_error(_): return jsonify(error="server_error"),500

@app.cli.command("create-owner")
def create_owner():
    """Create the first Owner account interactively; no default password exists."""
    import getpass
    username=input("Owner username [MR.VETERN]: ").strip() or "MR.VETERN"
    email=input("Owner email: ").strip().lower()
    password=getpass.getpass("New owner password (min 14 chars): ")
    if len(password)<14 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",email):
        raise SystemExit("A valid email and a password of at least 14 characters are required.")
    with db() as c:
        if c.execute("SELECT 1 FROM users WHERE role='owner'").fetchone():
            raise SystemExit("An Owner account already exists. Use the existing owner recovery procedure.")
        try:
            c.execute("INSERT INTO users(username,email,password_hash,role,status,email_verified,created_at) VALUES(?,?,?,'owner','active',1,?)",
                      (username,email,generate_password_hash(password),now()))
        except sqlite3.IntegrityError:
            raise SystemExit("That email is already registered.")
    print("Owner account created. Keep the password private.")

if __name__ == "__main__":
    app.run(host=os.getenv("HOST","127.0.0.1"),port=int(os.getenv("PORT","5000")),debug=False)
