import os, re, json, sqlite3, secrets, hashlib, hmac, mimetypes
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from flask import Flask, request, jsonify, session, send_from_directory, abort, render_template, redirect
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from xml.sax.saxutils import escape as xml_escape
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
UPLOAD_EXTS = {".zip", ".rar", ".7z", ".exe"}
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
          language TEXT NOT NULL DEFAULT 'en', country TEXT DEFAULT '', is_public INTEGER DEFAULT 1,
          image_file TEXT, created_by INTEGER,
          FOREIGN KEY(created_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS channel_members(
          channel_id INTEGER NOT NULL, user_id INTEGER NOT NULL, added_by INTEGER,
          created_at TEXT NOT NULL, PRIMARY KEY(channel_id,user_id),
          FOREIGN KEY(channel_id) REFERENCES channels(id) ON DELETE CASCADE,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(added_by) REFERENCES users(id)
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
        CREATE TABLE IF NOT EXISTS friend_requests(
          id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL, receiver_id INTEGER NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL, responded_at TEXT,
          UNIQUE(sender_id,receiver_id),
          CHECK(sender_id<>receiver_id),
          FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(receiver_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS friendships(
          user_id INTEGER NOT NULL, friend_id INTEGER NOT NULL, created_at TEXT NOT NULL,
          PRIMARY KEY(user_id,friend_id), CHECK(user_id<>friend_id),
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(friend_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS direct_messages(
          id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL, receiver_id INTEGER NOT NULL,
          body TEXT NOT NULL, created_at TEXT NOT NULL,
          FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(receiver_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_dm_pair_id ON direct_messages(sender_id,receiver_id,id);
        CREATE TABLE IF NOT EXISTS aura_gifts(
          id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL, recipient_id INTEGER NOT NULL,
          amount INTEGER NOT NULL CHECK(amount>0), note TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(recipient_id) REFERENCES users(id) ON DELETE CASCADE,
          CHECK(sender_id<>recipient_id)
        );
        CREATE INDEX IF NOT EXISTS idx_aura_recipient ON aura_gifts(recipient_id,created_at DESC);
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
        # Migrate existing channel tables without losing their current records.
        channel_columns = {row["name"] for row in c.execute("PRAGMA table_info(channels)").fetchall()}
        if "image_file" not in channel_columns:
            c.execute("ALTER TABLE channels ADD COLUMN image_file TEXT")
        if "created_by" not in channel_columns:
            c.execute("ALTER TABLE channels ADD COLUMN created_by INTEGER")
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
        "/api/purchases":{"post":{"summary":"Paid purchases are disabled in this release","responses":{"410":{"description":"Payments disabled"}}}},
        "/api/integrations/me":{"get":{"summary":"Identify the API-key owner","security":[{"apiKey":[]}],"responses":{"200":{"description":"Authenticated integration identity"},"401":{"description":"Invalid API key"}}}},
        "/api/openapi.json":{"get":{"summary":"OpenAPI document","responses":{"200":{"description":"OpenAPI JSON"}}}}
      }
    })

@app.get("/api/health")
def health():
    with db() as c:
        owner_exists = c.execute("SELECT 1 FROM users WHERE role='owner' LIMIT 1").fetchone() is not None
    return jsonify(status="ok", service="GameZone API", languages=LANGUAGES, owner_exists=owner_exists)

@app.get("/api/session")
def api_session():
    return jsonify(user=current_user())

@app.post("/api/register")
@rate_limit("register", 5, 3600)
def register():
    d=request.get_json(silent=True) or {}
    username=clean_text(d.get("username"),40)
    password=str(d.get("password") or "")
    if len(username)<3 or len(password)<12 or len(password)>128:
        return jsonify(error="invalid_registration", message="نام کاربری باید حداقل ۳ کاراکتر و رمز عبور باید حداقل ۱۲ کاراکتر باشد."),400
    # The legacy schema keeps email NOT NULL; ordinary accounts do not use email.
    # A reserved .invalid address satisfies that internal column without collecting
    # or pretending to verify a real email address.
    internal_email = "user-" + hashlib.sha256(username.casefold().encode("utf-8")).hexdigest() + "@accounts.gamezone.invalid"
    try:
        with db() as c:
            if c.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE",(username,)).fetchone():
                return jsonify(error="username_exists", message="این نام کاربری قبلاً استفاده شده است."),409
            cur=c.execute("INSERT INTO users(username,email,password_hash,role,status,email_verified,created_at) VALUES(?,?,?,'user','active',1,?)",
                          (username,internal_email,generate_password_hash(password),now()))
            uid=cur.lastrowid
    except sqlite3.IntegrityError:
        return jsonify(error="email_or_username_exists"),409
    audit(uid,"register","user",uid)
    session.clear(); session["uid"]=uid; session.permanent=True
    return jsonify(user=current_user(), email_verification_required=False),201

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

@app.post("/api/login")
@rate_limit("login", 5, 900)
def login():
    d=request.get_json(silent=True) or {}
    identifier=clean_text(d.get("identifier") or d.get("email") or d.get("username"),254).strip()
    password=str(d.get("password") or "")
    with db() as c:
        u=c.execute("SELECT * FROM users WHERE lower(email)=lower(?) OR lower(username)=lower(?)",(identifier,identifier)).fetchone()
        if not u or u["status"]!="active" or not check_password_hash(u["password_hash"],password):
            return jsonify(error="email_or_password_not_found"),401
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
    mapping={"admin":os.getenv("ROLE_CODE_ADMIN", "").strip(),
             "support":os.getenv("ROLE_CODE_SUPPORT", "").strip()}
    if not mapping["admin"] or not mapping["support"]:
        return jsonify(error="role_codes_not_configured",
                       message="کدهای مدیر و پشتیبانی در تنظیمات Render کامل تنظیم نشده‌اند."),503
    target=next((role for role,secret in mapping.items() if hmac.compare_digest(code,secret)),None)
    if not target:
        return jsonify(error="invalid_invitation_code",
                       message="کد واردشده معتبر نیست. کد مدیر و پشتیبانی را از Owner دریافت کن."),403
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
@login_required
def create_game():
    u=current_user()
    title=clean_text(request.form.get("title"),120)
    category=clean_text(request.form.get("category"),30)
    description=clean_text(request.form.get("description"),5000)
    price=0  # GameZone release is free-only; paid pricing is disabled.
    f=request.files.get("file")
    if not title or category not in ("single","multi","mods","installer") or not f:
        return jsonify(error="missing_fields"),400
    original=secure_filename(f.filename or "")
    if not original: return jsonify(error="invalid_filename"),400
    ext=Path(original).suffix.lower()
    if ext not in UPLOAD_EXTS: return jsonify(error="unsupported_file_type", allowed=sorted(UPLOAD_EXTS)),400
    stored=secrets.token_hex(24)+ext
    target=UPLOAD_DIR/stored
    try:
        f.save(target)
        size=target.stat().st_size
        if size <= 0:
            target.unlink(missing_ok=True)
            return jsonify(error="empty_file"),400
        # Ordinary users and Support must wait for Owner/Admin review.
        # Executable installers always require review, including staff uploads.
        status="pending" if u["role"] not in ("owner","admin") or ext==".exe" else "published"
        with db() as c:
            cur=c.execute("""INSERT INTO games(title,category,description,price_irr,file_name,original_name,file_size,status,uploaded_by,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",(title,category,description,price,stored,original,size,status,u["id"],now()))
            gid=cur.lastrowid
            if status=="pending":
                c.execute("INSERT INTO upload_reviews(game_id,submitted_by,status) VALUES(?,?,'pending')",(gid,u["id"]))
    except Exception:
        # Never leave an unreferenced private upload behind when the DB write fails.
        target.unlink(missing_ok=True)
        app.logger.exception("Game upload failed before it could be committed")
        return jsonify(error="upload_failed"),500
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


def _channel_access(channel, user):
    if channel["is_public"]:
        return True
    if not user:
        return False
    if user["role"] in ("owner", "admin"):
        return True
    with db() as c:
        return c.execute("SELECT 1 FROM channel_members WHERE channel_id=? AND user_id=?",
                         (channel["id"], user["id"])).fetchone() is not None

@app.get("/api/channels")
def list_channels():
    user=current_user()
    with db() as c:
        rows=c.execute("SELECT id,slug,name,language,country,is_public,image_file FROM channels ORDER BY name").fetchall()
        allowed=[dict(r) for r in rows if r["is_public"] or (user and (user["role"] in ("owner","admin") or c.execute("SELECT 1 FROM channel_members WHERE channel_id=? AND user_id=?",(r["id"],user["id"])).fetchone()))]
    for row in allowed:
        row["image_url"]="/api/channel-media/"+row["image_file"] if row.get("image_file") else None
    return jsonify(channels=allowed)

@app.get("/api/channel-media/<filename>")
def channel_media(filename):
    if not re.fullmatch(r"[a-f0-9]{32}\.(png|jpg|jpeg|webp|gif)", filename):
        return jsonify(error="not_found"),404
    return send_from_directory(UPLOAD_DIR,filename,conditional=True)

@app.get("/api/admin/channels")
@roles("owner","admin")
def admin_channels():
    with db() as c:
        rows=c.execute("""SELECT ch.id,ch.slug,ch.name,ch.language,ch.country,ch.is_public,ch.image_file,
          COUNT(cm.user_id) AS member_count FROM channels ch LEFT JOIN channel_members cm ON cm.channel_id=ch.id
          GROUP BY ch.id ORDER BY ch.name""").fetchall()
    return jsonify(channels=[dict(r) for r in rows])

@app.post("/api/admin/channels")
@roles("owner","admin")
def create_channel():
    name=clean_text(request.form.get("name"),60)
    language=clean_text(request.form.get("language") or "fa",12)
    country=clean_text(request.form.get("country"),8).upper()
    is_public=1 if request.form.get("is_public","1")=="1" else 0
    if len(name)<2 or language not in LANGUAGES:
        return jsonify(error="invalid_channel_details"),400
    slug=re.sub(r"[^a-z0-9_-]+","-",name.casefold()).strip("-")
    if not slug:
        slug="channel-"+secrets.token_hex(4)
    with db() as c:
        base=slug; suffix=2
        while c.execute("SELECT 1 FROM channels WHERE slug=?",(slug,)).fetchone():
            slug=f"{base}-{suffix}"; suffix+=1
    image_file=None
    f=request.files.get("image")
    if f and f.filename:
        ext=Path(secure_filename(f.filename)).suffix.lower()
        if ext not in (".png",".jpg",".jpeg",".webp",".gif"):
            return jsonify(error="unsupported_image_type"),415
        data=f.read(3*1024*1024+1)
        if not data or len(data)>3*1024*1024:
            return jsonify(error="channel_image_too_large"),413
        image_file=secrets.token_hex(16)+ext
        (UPLOAD_DIR/image_file).write_bytes(data)
    actor=current_user()
    try:
        with db() as c:
            cur=c.execute("INSERT INTO channels(slug,name,language,country,is_public,image_file,created_by) VALUES(?,?,?,?,?,?,?)",
                          (slug,name,language,country,is_public,image_file,actor["id"]))
            channel_id=cur.lastrowid
            c.execute("INSERT OR IGNORE INTO channel_members(channel_id,user_id,added_by,created_at) VALUES(?,?,?,?)",
                      (channel_id,actor["id"],actor["id"],now()))
    except Exception:
        if image_file: (UPLOAD_DIR/image_file).unlink(missing_ok=True)
        raise
    audit(actor["id"],"create_channel","channel",channel_id,name)
    return jsonify(id=channel_id,slug=slug),201

@app.get("/api/admin/channels/<int:channel_id>/members")
@roles("owner","admin")
def channel_members(channel_id):
    with db() as c:
        if not c.execute("SELECT 1 FROM channels WHERE id=?",(channel_id,)).fetchone():
            return jsonify(error="not_found"),404
        rows=c.execute("""SELECT u.id,u.username,u.role,cm.created_at FROM channel_members cm
          JOIN users u ON u.id=cm.user_id WHERE cm.channel_id=? ORDER BY u.username""",(channel_id,)).fetchall()
    return jsonify(members=[dict(r) for r in rows])

@app.post("/api/admin/channels/<int:channel_id>/members")
@roles("owner","admin")
def add_channel_member(channel_id):
    d=request.get_json(silent=True) or {}; username=clean_text(d.get("username"),40)
    actor=current_user()
    with db() as c:
        if not c.execute("SELECT 1 FROM channels WHERE id=?",(channel_id,)).fetchone():
            return jsonify(error="not_found"),404
        target=c.execute("SELECT id FROM users WHERE username=? COLLATE NOCASE AND status='active'",(username,)).fetchone()
        if not target: return jsonify(error="user_not_found"),404
        c.execute("INSERT OR IGNORE INTO channel_members(channel_id,user_id,added_by,created_at) VALUES(?,?,?,?)",
                  (channel_id,target["id"],actor["id"],now()))
    audit(actor["id"],"add_channel_member","channel",channel_id,username)
    return jsonify(ok=True),201

@app.delete("/api/admin/channels/<int:channel_id>/members/<int:user_id>")
@roles("owner","admin")
def remove_channel_member(channel_id,user_id):
    with db() as c:
        cur=c.execute("DELETE FROM channel_members WHERE channel_id=? AND user_id=?",(channel_id,user_id))
        if not cur.rowcount: return jsonify(error="not_found"),404
    audit(session["uid"],"remove_channel_member","channel",channel_id,str(user_id))
    return jsonify(ok=True)

@app.delete("/api/admin/channels/<int:channel_id>")
@roles("owner","admin")
def delete_channel(channel_id):
    with db() as c:
        ch=c.execute("SELECT image_file FROM channels WHERE id=?",(channel_id,)).fetchone()
        if not ch: return jsonify(error="not_found"),404
        c.execute("DELETE FROM messages WHERE channel_id=?",(channel_id,))
        c.execute("DELETE FROM channel_members WHERE channel_id=?",(channel_id,))
        c.execute("DELETE FROM channels WHERE id=?",(channel_id,))
    if ch["image_file"]: (UPLOAD_DIR/ch["image_file"]).unlink(missing_ok=True)
    audit(session["uid"],"delete_channel","channel",channel_id)
    return jsonify(ok=True)

@app.get("/api/channels/<slug>/messages")
def channel_messages(slug):
    with db() as c:
        ch=c.execute("SELECT * FROM channels WHERE slug=?",(slug,)).fetchone()
        if not ch: return jsonify(error="not_found"),404
        if not _channel_access(ch,current_user()): return jsonify(error="channel_membership_required"),403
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
        ch=c.execute("SELECT * FROM channels WHERE slug=?",(slug,)).fetchone()
        if not ch: return jsonify(error="not_found"),404
        if not _channel_access(ch,u): return jsonify(error="channel_membership_required"),403
        cur=c.execute("INSERT INTO messages(channel_id,user_id,body,created_at) VALUES(?,?,?,?)",(ch["id"],u["id"],body,now()))
    return jsonify(id=cur.lastrowid,role=u["role"]),201

@app.get("/api/friends")
@login_required
def list_friends():
    u=current_user()
    with db() as c:
        friends=c.execute("""SELECT u.id,u.username,f.created_at FROM friendships f
          JOIN users u ON u.id=f.friend_id WHERE f.user_id=? AND u.status='active'
          ORDER BY u.username COLLATE NOCASE""",(u["id"],)).fetchall()
        incoming=c.execute("""SELECT r.id,u.id AS user_id,u.username,r.created_at
          FROM friend_requests r JOIN users u ON u.id=r.sender_id
          WHERE r.receiver_id=? AND r.status='pending' ORDER BY r.id DESC""",(u["id"],)).fetchall()
        outgoing=c.execute("""SELECT r.id,u.id AS user_id,u.username,r.created_at
          FROM friend_requests r JOIN users u ON u.id=r.receiver_id
          WHERE r.sender_id=? AND r.status='pending' ORDER BY r.id DESC""",(u["id"],)).fetchall()
    return jsonify(friends=[dict(x) for x in friends],incoming=[dict(x) for x in incoming],outgoing=[dict(x) for x in outgoing])

@app.post("/api/friends/requests")
@login_required
@rate_limit("friend_request", 20, 3600)
def create_friend_request():
    u=current_user(); d=request.get_json(silent=True) or {}
    username=clean_text(d.get("username"),40)
    with db() as c:
        target=c.execute("SELECT id,username FROM users WHERE username=? COLLATE NOCASE AND status='active'",(username,)).fetchone()
        if not target: return jsonify(error="user_not_found",message="این نام کاربری پیدا نشد."),404
        if target["id"]==u["id"]: return jsonify(error="self_friend",message="نمی‌توانی خودت را اضافه کنی."),400
        if c.execute("SELECT 1 FROM friendships WHERE user_id=? AND friend_id=?",(u["id"],target["id"])).fetchone():
            return jsonify(error="already_friends",message="این کاربر از قبل دوست توست."),409
        existing=c.execute("SELECT id,status FROM friend_requests WHERE sender_id=? AND receiver_id=?",(target["id"],u["id"])).fetchone()
        if existing and existing["status"]=="pending":
            return jsonify(error="incoming_request_exists",message="این کاربر قبلاً برایت درخواست فرستاده؛ درخواست را قبول کن."),409
        c.execute("INSERT INTO friend_requests(sender_id,receiver_id,status,created_at) VALUES(?,?,'pending',?) ON CONFLICT(sender_id,receiver_id) DO UPDATE SET status='pending',created_at=excluded.created_at,responded_at=NULL",(u["id"],target["id"],now()))
    audit(u["id"],"friend_request","user",target["id"])
    return jsonify(ok=True,message="درخواست دوستی ارسال شد."),201

@app.post("/api/friends/requests/<int:request_id>/<action>")
@login_required
def respond_friend_request(request_id,action):
    if action not in ("accept","decline"): return jsonify(error="invalid_action"),400
    u=current_user()
    with db() as c:
        req=c.execute("SELECT * FROM friend_requests WHERE id=? AND receiver_id=? AND status='pending'",(request_id,u["id"])).fetchone()
        if not req: return jsonify(error="request_not_found"),404
        status="accepted" if action=="accept" else "declined"
        c.execute("UPDATE friend_requests SET status=?,responded_at=? WHERE id=?",(status,now(),request_id))
        if action=="accept":
            c.execute("INSERT OR IGNORE INTO friendships(user_id,friend_id,created_at) VALUES(?,?,?)",(u["id"],req["sender_id"],now()))
            c.execute("INSERT OR IGNORE INTO friendships(user_id,friend_id,created_at) VALUES(?,?,?)",(req["sender_id"],u["id"],now()))
    audit(u["id"],"friend_"+action,"friend_request",request_id)
    return jsonify(ok=True,message="درخواست پذیرفته شد." if action=="accept" else "درخواست رد شد.")

@app.delete("/api/friends/<int:friend_id>")
@login_required
def remove_friend(friend_id):
    u=current_user()
    with db() as c:
        c.execute("DELETE FROM friendships WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)",(u["id"],friend_id,friend_id,u["id"]))
    return jsonify(ok=True)

def _are_friends(c,a,b):
    return c.execute("SELECT 1 FROM friendships WHERE user_id=? AND friend_id=?",(a,b)).fetchone() is not None

@app.get("/api/friends/<int:friend_id>/messages")
@login_required
def get_direct_messages(friend_id):
    u=current_user()
    with db() as c:
        friend=c.execute("SELECT id,username FROM users WHERE id=? AND status='active'",(friend_id,)).fetchone()
        if not friend or not _are_friends(c,u["id"],friend_id): return jsonify(error="friends_only",message="گفت‌وگوی خصوصی فقط بین دوستان فعال است."),403
        rows=c.execute("""SELECT m.id,m.sender_id,m.receiver_id,m.body,m.created_at,
          s.username AS sender_username FROM direct_messages m JOIN users s ON s.id=m.sender_id
          WHERE (m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?)
          ORDER BY m.id DESC LIMIT 100""",(u["id"],friend_id,friend_id,u["id"])).fetchall()
    return jsonify(friend=dict(friend),messages=[dict(x) for x in reversed(rows)])

@app.post("/api/friends/<int:friend_id>/messages")
@login_required
@rate_limit("direct_message", 60, 60)
def send_direct_message(friend_id):
    u=current_user(); d=request.get_json(silent=True) or {}; body=clean_text(d.get("body"),1000)
    if not body: return jsonify(error="empty_message"),400
    if filtered_message(body): return jsonify(error="message_blocked"),422
    with db() as c:
        friend=c.execute("SELECT id FROM users WHERE id=? AND status='active'",(friend_id,)).fetchone()
        if not friend or not _are_friends(c,u["id"],friend_id): return jsonify(error="friends_only"),403
        cur=c.execute("INSERT INTO direct_messages(sender_id,receiver_id,body,created_at) VALUES(?,?,?,?)",(u["id"],friend_id,body,now()))
    return jsonify(id=cur.lastrowid),201

@app.get("/api/aura")
@login_required
def get_aura():
    u=current_user()
    with db() as c:
        total=c.execute("SELECT COALESCE(SUM(amount),0) FROM aura_gifts WHERE recipient_id=?",(u["id"],)).fetchone()[0]
        recent=c.execute("""SELECT g.amount,g.note,g.created_at,s.username FROM aura_gifts g
          JOIN users s ON s.id=g.sender_id WHERE g.recipient_id=? ORDER BY g.id DESC LIMIT 20""",(u["id"],)).fetchall()
        leaderboard=c.execute("""SELECT u.username,COALESCE(SUM(g.amount),0) AS aura
          FROM users u LEFT JOIN aura_gifts g ON g.recipient_id=u.id
          WHERE u.status='active' GROUP BY u.id ORDER BY aura DESC,u.username COLLATE NOCASE LIMIT 10""").fetchall()
    return jsonify(total=("∞" if u["role"] in ("owner","admin") else total),
      is_unlimited=u["role"] in ("owner","admin"),
      recent=[dict(x) for x in recent],leaderboard=[dict(x) for x in leaderboard])

@app.post("/api/aura/give")
@login_required
@rate_limit("aura_gift", 30, 3600)
def give_aura():
    u=current_user(); d=request.get_json(silent=True) or {}
    username=clean_text(d.get("username"),40)
    note=clean_text(d.get("note"),160)
    staff_unlimited=u["role"] in ("owner","admin")
    try:
        amount=int(d.get("amount",1)) if staff_unlimited else 1
    except (TypeError,ValueError):
        return jsonify(error="invalid_amount",message="مقدار Aura نامعتبر است."),400
    if amount<1 or amount>1000000000:
        return jsonify(error="invalid_amount",message="مقدار باید بین ۱ تا یک میلیارد باشد."),400
    with db() as c:
        target=c.execute("SELECT id,username FROM users WHERE username=? COLLATE NOCASE AND status='active'",(username,)).fetchone()
        if not target: return jsonify(error="user_not_found",message="این نام کاربری پیدا نشد."),404
        if target["id"]==u["id"]: return jsonify(error="self_gift",message="نمی‌توانی به خودت Aura بدهی."),400
        c.execute("INSERT INTO aura_gifts(sender_id,recipient_id,amount,note,created_at) VALUES(?,?,?,?,?)",
          (u["id"],target["id"],amount,note,now()))
    audit(u["id"],"aura_gift","user",target["id"],str(amount))
    return jsonify(ok=True,message=f"{target['username']}، {amount} Aura دریافت کرد.",amount=amount),201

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
    for key, low, high in (("width", 40, 1200), ("height", 30, 900)):
        dimension = value.get(key)
        if isinstance(dimension, (int, float)) and low <= dimension <= high:
            clean[key] = int(dimension)
    placement = value.get("placement")
    if placement in ("inline", "bottom-right", "bottom-left", "top-right", "top-left"):
        clean["placement"] = placement
    duration = value.get("duration")
    if isinstance(duration, (int, float)) and 0 <= duration <= 3600:
        clean["duration"] = int(duration)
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
        if not isinstance(item, dict) or item.get("type") not in ("text", "image", "video", "audio", "shape") or item.get("section") not in allowed_sections:
            return jsonify(error="invalid_editor_block"), 400
        content = item.get("content", "")
        if not isinstance(content, str) or not content.strip() or len(content) > 2000:
            return jsonify(error="invalid_editor_content"), 400
        if item["type"] in ("image", "video", "audio"):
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
    allowed = {".png", ".jpg", ".jpeg", ".webp", ".gif"} if kind == "image" else {".mp4", ".webm"} if kind == "video" else {".mp3", ".wav", ".ogg", ".m4a"} if kind == "audio" else set()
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
        if not g["file_name"]: return jsonify(error="file_unavailable"),404
        file_name=g["file_name"]; original=g["original_name"] or file_name
    audit(u["id"],"download","game",gid)
    record_user_history(u["id"],"download",gid,g["title"],original)
    return send_from_directory(UPLOAD_DIR,file_name,as_attachment=True,download_name=original)

@app.post("/api/purchases")
@login_required
def create_purchase():
    """Paid purchases are intentionally disabled in this release."""
    return jsonify(error="payments_disabled",
                   message="خرید پولی در GameZone غیرفعال است؛ فقط محتوای رایگان قابل دانلود است."),410

@app.get("/api/payments/zarinpal/callback")
def zarinpal_callback():
    """Payment callbacks are disabled together with paid purchases."""
    return jsonify(error="payments_disabled"),410

@app.get("/api/integrations/me")
@login_required
def integrations_me():
    u=current_user()
    return jsonify(user={"id":u["id"],"username":u["username"],"role":u["role"]})

@app.get("/api/integrations/status")
def integrations_status():
    """Public capability status; never reveals credentials or secret values."""
    return jsonify(api={"version":"1.0","base_path":"/api","auth":"session-cookie+CSRF"},
                   payment={"enabled":False, "provider":None, "configured":False,
                            "sandbox":False, "reason":"payments_disabled_in_this_release"})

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
