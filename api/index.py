import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import mimetypes
import uuid
from functools import wraps
from pathlib import Path
from urllib.parse import quote, urlparse

import requests
from flask import Flask, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

mimetypes.add_type("font/woff2", ".woff2")
app = Flask(__name__, static_folder=str(STATIC_DIR))
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024 + 256 * 1024

ADMIN_ID = "adminSafwat"
TOKEN_TTL_SECONDS = 60 * 60 * 24 * 30
MAX_UPLOAD_BYTES = 4 * 1024 * 1024
MAX_TEXT_LEN = 2000
EDIT_WINDOW_MS = 15 * 60 * 1000
STATUS_TTL_MS = 24 * 60 * 60 * 1000
MAX_STATUSES = 60
DISAPPEARING_OPTIONS = {0: "off", 86400: "24 hours", 604800: "7 days"}
MESSAGE_TYPES = ("text", "image", "video", "audio", "document")
FORWARDABLE_TYPES = ("text", "image", "video", "audio", "document")
EDITABLE_TYPES = ("text", "image", "video", "audio", "document")
AVATAR_TYPES = {
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/gif": "gif",
    "image/webp": "webp",
    "image/avif": "avif",
}

BLOB_TOKEN = os.environ.get("BLOB_READ_WRITE_TOKEN", "").strip()
BLOB_API_BASE = "https://vercel.com/api/blob"
BLOB_API_VERSION = "13"
BLOB_ACCESS = "public"
DATA_BLOB_PREFIX = "friends_hub_data"

BLOB_STORE_ID = os.environ.get("BLOB_STORE_ID", "").strip()
if BLOB_STORE_ID.startswith("store_"):
    BLOB_STORE_ID = BLOB_STORE_ID[len("store_"):]
if not BLOB_STORE_ID and BLOB_TOKEN.count("_") >= 3:
    BLOB_STORE_ID = BLOB_TOKEN.split("_")[3]

# Signing key for session tokens. SESSION_SECRET is optional; otherwise the Blob
# token is reused so tokens stay valid across serverless instances. Without either,
# a random per-process key is used and sessions simply expire when the process does.
_SIGNING_KEY = (os.environ.get("SESSION_SECRET") or BLOB_TOKEN or secrets.token_hex(32)).encode("utf-8")

USER_DIRECTORY = {
    "UserAradhya": {
        "name": "Aradhya",
        "role": "member",
        "welcome": "Welcome to Friends Hub, Aradhya! Ready to catch up with the gang?",
    },
    "User_Anindita": {
        "name": "Anindita",
        "role": "member",
        "welcome": "Hey Anindita! Glad you're here—jump right into the chat.",
    },
    "User1Sampad": {
        "name": "Sampad",
        "role": "member",
        "welcome": "Welcome back, Sampad! Your seat in the Friends Hub is ready.",
    },
    "DhrubeshMone": {
        "name": "Dhrubesh",
        "role": "member",
        "welcome": "Hey Dhrubesh! Good to see you online in Friends Hub.",
    },
    "UserBipasa": {
        "name": "Bipasa",
        "role": "member",
        "welcome": "Welcome, Bipasa! Everyone's waiting for you in the chat.",
    },
    "UserBona": {
        "name": "Samriddhi",
        "role": "member",
        "welcome": "Hey Samriddhi! Welcome to Friends Hub—let's chat.",
    },
    "adminSafwat": {
        "name": "Safwat",
        "role": "developer",
        "welcome": "Welcome, Developer Safwat! Admin controls and theme settings are unlocked.",
    },
}

_session = requests.Session()
if BLOB_TOKEN:
    _session.headers.update({
        "Authorization": f"Bearer {BLOB_TOKEN}",
        "x-api-version": BLOB_API_VERSION,
        "x-vercel-blob-store-id": BLOB_STORE_ID,
    })

# Public blob reads reuse connections without the API credentials attached.
_cdn_session = requests.Session()

_DATA_LOCK = threading.RLock()
_typing_users = {}

_local_store = {
    "users": {},
    "passwords": {},
    "avatars": {},
    "typing": {},
    "muted": [],
    "pinned_message": None,
    "emergency_presets": {},
    "messages": [],
    "statuses": [],
    "disappearing": 0,
    "theme": {
        "accent": "#2de2e6",
        "bg": "#050a13",
        "surface": "#0b1424",
        "wallpaper": "default",
    },
}

DEFAULT_THEME = {
    "accent": "#2de2e6",
    "bg": "#050a13",
    "surface": "#0b1424",
    "wallpaper": "default",
}
LEGACY_DEFAULT_THEME = {"accent": "#00a884", "bg": "#0b141a", "surface": "#111b21"}


def theme_payload(data):
    theme = data.get("theme")
    if not isinstance(theme, dict) or not theme:
        return dict(DEFAULT_THEME)
    # Snapshots saved before the HUD palette only hold the old default colors.
    if all(theme.get(key) == value for key, value in LEGACY_DEFAULT_THEME.items()):
        return dict(DEFAULT_THEME)
    return {**DEFAULT_THEME, **theme}

_cache_data = None
_cache_fetched_at = 0.0
# Short-lived read cache so concurrent pollers on the same instance share one
# Blob round trip. Writes always read fresh data.
_READ_CACHE_TTL = 0.5


def hash_pw_legacy(pw: str) -> str:
    return hashlib.sha256(pw.encode("utf-8")).hexdigest()


def is_current_hash(stored: str) -> bool:
    return stored.startswith(("scrypt:", "pbkdf2:"))


def verify_password(stored: str, pw: str) -> bool:
    if is_current_hash(stored):
        try:
            return check_password_hash(stored, pw)
        except ValueError:
            return False
    return hmac.compare_digest(stored, hash_pw_legacy(pw))


def _data_blob_urls():
    list_resp = _session.get(
        f"{BLOB_API_BASE}?prefix={DATA_BLOB_PREFIX}&limit=20",
        timeout=4,
    )
    list_resp.raise_for_status()
    blobs = list_resp.json().get("blobs", [])
    blobs.sort(key=lambda b: b.get("uploadedAt", ""), reverse=True)
    return [b["url"] for b in blobs if b.get("url")]


def _load_data_fresh():
    global _cache_data, _local_store

    if not BLOB_TOKEN:
        return _local_store

    try:
        # Each save writes a new pathname (versioned blob) because the Blob CDN can
        # serve an overwritten pathname stale for a while. The newest blob is unique
        # and therefore never cached from an earlier version.
        urls = _data_blob_urls()
        for index, url in enumerate(urls):
            try:
                data_resp = _cdn_session.get(url, timeout=4)
                if data_resp.status_code != 200:
                    continue
                payload = data_resp.json()
                _cache_data = payload
                try:
                    g.blob_urls_to_clean = urls[index + 1:]
                except RuntimeError:
                    pass
                return payload
            except Exception as e:
                print(f"Blob read error: {e}")
        return _cache_data if _cache_data is not None else _local_store
    except Exception as e:
        print(f"Blob load error: {e}")
        return _cache_data if _cache_data is not None else _local_store


def load_data():
    # One read per request: the auth check and the handler share the same snapshot.
    global _cache_fetched_at
    try:
        cached = g.get("friends_hub_data")
    except RuntimeError:
        cached = None
    if cached is not None:
        return cached
    try:
        is_get = request.method == "GET"
    except RuntimeError:
        is_get = False
    if (
        is_get
        and _cache_data is not None
        and (time.monotonic() - _cache_fetched_at) < _READ_CACHE_TTL
    ):
        data = _cache_data
    else:
        data = _load_data_fresh()
        _cache_fetched_at = time.monotonic()
    try:
        g.friends_hub_data = data
    except RuntimeError:
        pass
    return data


def save_data(data):
    global _local_store, _cache_data, _cache_fetched_at
    _local_store = data
    _cache_data = data
    _cache_fetched_at = time.monotonic()
    try:
        g.friends_hub_data = data
    except RuntimeError:
        pass

    if not BLOB_TOKEN:
        return True

    pathname = f"{DATA_BLOB_PREFIX}/{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}.json"
    headers = {
        "x-content-type": "application/json",
        "x-vercel-blob-access": BLOB_ACCESS,
        "x-add-random-suffix": "0",
        "x-allow-overwrite": "0",
        "x-cache-control-max-age": "60",
    }
    try:
        resp = _session.put(
            f"{BLOB_API_BASE}/?pathname={quote(pathname, safe='')}",
            headers=headers,
            data=json.dumps(data),
            timeout=6,
        )
        resp.raise_for_status()
    except Exception as e:
        print(f"Blob save error: {e}")
        return False

    try:
        old_urls = g.get("blob_urls_to_clean") or []
        if old_urls:
            _session.post(
                f"{BLOB_API_BASE}/delete",
                headers={"content-type": "application/json"},
                json={"urls": old_urls},
                timeout=6,
            )
    except Exception as e:
        print(f"Blob cleanup error: {e}")
    return True


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def make_token(user_id: str) -> str:
    now = int(time.time())
    payload = _b64e(json.dumps({"uid": user_id, "iat": now, "exp": now + TOKEN_TTL_SECONDS}).encode())
    signature = _b64e(hmac.new(_SIGNING_KEY, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{signature}"


def verify_token(token: str):
    if not token or "." not in token:
        return None
    try:
        payload, signature = token.split(".", 1)
        expected = _b64e(hmac.new(_SIGNING_KEY, payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return None
        claims = json.loads(_b64d(payload))
        now = time.time()
        if int(claims.get("exp", 0)) < now:
            return None
        user_id = claims.get("uid")
        if user_id not in USER_DIRECTORY:
            return None
        return user_id, int(claims.get("iat", 0))
    except Exception:
        return None


def current_user_id():
    header = request.headers.get("Authorization", "")
    token = header[7:].strip() if header.startswith("Bearer ") else ""
    if not token and request.endpoint == "heartbeat":
        # navigator.sendBeacon cannot set headers, so the offline heartbeat takes a body token.
        body = request.get_json(silent=True)
        if isinstance(body, dict):
            token = str(body.get("token", "")).strip()
    verified = verify_token(token)
    if not verified:
        return None
    user_id, issued_at = verified
    data = load_data()
    if issued_at * 1000 < data.get("revoked_before", {}).get(user_id, 0):
        return None
    return user_id


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user_id = current_user_id()
        if not user_id:
            return jsonify({"error": "Your session has expired. Please log in again."}), 401
        return view(user_id, *args, **kwargs)

    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user_id = current_user_id()
        if not user_id:
            return jsonify({"error": "Your session has expired. Please log in again."}), 401
        if user_id != ADMIN_ID:
            return jsonify({"error": "Only Developer Safwat can do that."}), 403
        return view(user_id, *args, **kwargs)

    return wrapper


def user_display_name(data, user_id: str) -> str:
    stored = data.get("users", {}).get(user_id, {}).get("username")
    return stored or USER_DIRECTORY.get(user_id, {}).get("name", "Friend")


def user_avatar_url(data, user_id: str) -> str:
    avatars = data.get("avatars")
    if not isinstance(avatars, dict):
        return ""
    return clean_media_url(avatars.get(user_id, ""))


def clean_color(value, fallback: str) -> str:
    color = str(value or "").strip()
    return color if re.fullmatch(r"#[0-9a-fA-F]{6}", color) else fallback


def clean_media_url(value) -> str:
    url = str(value or "").strip()
    if not url or len(url) > 1000:
        return ""
    return url if url.startswith("https://") else ""


def sniff_image_type(payload: bytes) -> str:
    if payload.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if payload[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if len(payload) >= 12 and payload[:4] == b"RIFF" and payload[8:12] == b"WEBP":
        return "image/webp"
    if len(payload) >= 16 and payload[4:8] == b"ftyp":
        brands = payload[8:12] + payload[16:64]
        if b"avif" in brands or b"avis" in brands:
            return "image/avif"
    return ""


def is_avatar_blob_url(url: str) -> bool:
    try:
        parsed = urlparse(clean_media_url(url))
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return (
        parsed.scheme == "https"
        and host.endswith(".public.blob.vercel-storage.com")
        and parsed.path.startswith("/avatars/")
    )


def delete_blob_urls(urls):
    if not BLOB_TOKEN or not urls:
        return
    try:
        _session.post(
            f"{BLOB_API_BASE}/delete",
            headers={"content-type": "application/json"},
            json={"urls": list(urls)},
            timeout=6,
        )
    except Exception as e:
        print(f"Blob delete error: {e}")


def clean_reply(value):
    if not isinstance(value, dict):
        return None
    msg_id = str(value.get("id", ""))[:80]
    if not msg_id:
        return None
    return {
        "id": msg_id,
        "username": str(value.get("username", ""))[:60],
        "text": str(value.get("text", ""))[:300],
    }


def clean_file_name(value) -> str:
    name = re.sub(r"[\x00-\x1f\x7f]", "", str(value or "")).replace("\\", "/")
    name = name.rsplit("/", 1)[-1].strip()
    return name[:120]


def purge_expired(data) -> bool:
    """Drop expired statuses and messages past the disappearing-messages timer."""
    now = int(time.time() * 1000)
    changed = False

    statuses = data.get("statuses")
    if statuses is not None:
        kept_statuses = [s for s in statuses if now - int(s.get("timestamp", 0)) < STATUS_TTL_MS]
        if len(kept_statuses) != len(statuses):
            data["statuses"] = kept_statuses
            changed = True

    ttl = int(data.get("disappearing") or 0)
    if ttl > 0:
        messages = data.get("messages", [])
        kept_messages = [m for m in messages if now - int(m.get("timestamp", 0)) < ttl * 1000]
        if len(kept_messages) != len(messages):
            data["messages"] = kept_messages
            changed = True

    return changed


def is_muted(data, user_id: str) -> bool:
    return user_id in data.get("muted", []) and user_id != ADMIN_ID


def trim_messages(data):
    if len(data.get("messages", [])) > 150:
        data["messages"] = data["messages"][-150:]


@app.after_request
def set_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Permissions-Policy", "camera=(), geolocation=(), microphone=(self)")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob: https:; "
        "media-src 'self' blob: https:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'",
    )
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=63072000")

    if request.path.startswith("/static/"):
        # Static assets are content-addressed by the ?v= query in the page.
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"

    # The HTML entry point is compressed once in serve_index; compress JSON here.
    accepts_gzip = "gzip" in (request.headers.get("Accept-Encoding") or "").lower()
    if (
        accepts_gzip
        and response.status_code == 200
        and "Content-Encoding" not in response.headers
        and response.mimetype in ("application/json", "text/css", "application/javascript", "text/javascript")
    ):
        if response.direct_passthrough:
            response.direct_passthrough = False
        body = response.get_data()
        if len(body) > 512:
            response.set_data(gzip.compress(body, compresslevel=5))
            response.headers["Content-Encoding"] = "gzip"
            vary = response.headers.get("Vary")
            response.headers["Vary"] = f"{vary}, Accept-Encoding" if vary else "Accept-Encoding"
    return response


@app.errorhandler(413)
def file_too_large(_error):
    return jsonify({"error": "File is too large. Maximum size is 4 MB."}), 413


_index_file_cache = {"stamp": None, "raw": b"", "gz": b"", "etag": ""}


def _read_index_file():
    path = STATIC_DIR / "index.html"
    stat = path.stat()
    stamp = (stat.st_mtime_ns, stat.st_size)
    if _index_file_cache["stamp"] != stamp:
        raw = path.read_bytes()
        _index_file_cache.update({
            "stamp": stamp,
            "raw": raw,
            "gz": gzip.compress(raw, compresslevel=6),
            "etag": '"' + hashlib.sha256(raw).hexdigest()[:20] + '"',
        })
    return _index_file_cache


@app.route("/", methods=["GET"])
def serve_index():
    try:
        cached = _read_index_file()
    except FileNotFoundError:
        return jsonify({"error": "index.html not found"}), 404

    if request.headers.get("If-None-Match") == cached["etag"]:
        resp = app.response_class(status=304)
        resp.headers["ETag"] = cached["etag"]
        resp.headers["Cache-Control"] = "public, max-age=0, must-revalidate"
        return resp

    use_gzip = "gzip" in (request.headers.get("Accept-Encoding") or "").lower()
    resp = app.response_class(cached["gz"] if use_gzip else cached["raw"], mimetype="text/html")
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    resp.headers["ETag"] = cached["etag"]
    resp.headers["Cache-Control"] = "public, max-age=0, must-revalidate"
    resp.headers["Vary"] = "Accept-Encoding"
    if use_gzip:
        resp.headers["Content-Encoding"] = "gzip"
    return resp


def json_etag_response(payload):
    """JSON response with a weak ETag so unchanged polls cost a 304 with no body."""
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    etag = 'W/"' + hashlib.sha1(body).hexdigest() + '"'
    if request.headers.get("If-None-Match") == etag:
        resp = app.response_class(status=304)
    else:
        resp = app.response_class(body, mimetype="application/json")
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = "private, no-cache"
    return resp


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"ok": True, "blob_configured": bool(BLOB_TOKEN)})


@app.route("/api/check-id", methods=["POST"])
def check_id():
    body = request.get_json(silent=True) or {}
    user_id = str(body.get("user_id", "")).strip()
    if user_id not in USER_DIRECTORY:
        return jsonify({"error": "Invalid User ID. Contact Safwat for access."}), 403

    data = load_data()
    info = USER_DIRECTORY[user_id]
    return jsonify({
        "ok": True,
        "name": info["name"],
        "role": info["role"],
        "has_password": user_id in data.get("passwords", {}),
    })


_login_failures = {}
LOGIN_MAX_FAILURES = 10
LOGIN_WINDOW_SECONDS = 300


def _prune_login_failures(now: float):
    if len(_login_failures) < 200:
        return
    for key in sorted(_login_failures, key=lambda k: _login_failures[k][-1])[:100]:
        if now - _login_failures[key][-1] >= LOGIN_WINDOW_SECONDS:
            _login_failures.pop(key, None)


def login_throttled(user_id: str) -> bool:
    now = time.time()
    attempts = [t for t in _login_failures.get(user_id, []) if now - t < LOGIN_WINDOW_SECONDS]
    if attempts:
        _login_failures[user_id] = attempts
    else:
        _login_failures.pop(user_id, None)
    return len(attempts) >= LOGIN_MAX_FAILURES


def record_login_failure(user_id: str):
    now = time.time()
    _prune_login_failures(now)
    _login_failures.setdefault(user_id, []).append(now)


@app.route("/api/login", methods=["POST"])
def login():
    body = request.get_json(silent=True) or {}
    user_id = str(body.get("user_id", "")).strip()
    username = re.sub(r"[\x00-\x1f\x7f]", "", str(body.get("username", ""))).strip()[:40]
    password = str(body.get("password", "")).strip()

    if user_id not in USER_DIRECTORY:
        return jsonify({"error": "Invalid User ID."}), 403
    if len(password) < 4 or len(password) > 128:
        return jsonify({"error": "Password must be between 4 and 128 characters."}), 400
    if login_throttled(user_id):
        return jsonify({"error": "Too many attempts. Please wait a few minutes and try again."}), 429

    info = USER_DIRECTORY[user_id]
    display_name = username or info["name"]

    with _DATA_LOCK:
        data = load_data()
        passwords = data.setdefault("passwords", {})
        stored = passwords.get(user_id)

        if stored:
            if not verify_password(stored, password):
                record_login_failure(user_id)
                return jsonify({"error": "Wrong password for this User ID."}), 401
            _login_failures.pop(user_id, None)
            if not is_current_hash(stored):
                passwords[user_id] = generate_password_hash(password)
        else:
            passwords[user_id] = generate_password_hash(password)

        data.setdefault("users", {})[user_id] = {
            "username": display_name,
            "role": info["role"],
            "last_seen": int(time.time() * 1000),
            "offline": False,
        }
        data.setdefault("messages", []).append({
            "id": str(uuid.uuid4()),
            "user_id": "SYSTEM",
            "username": "Friends Hub",
            "text": info["welcome"],
            "type": "system",
            "timestamp": int(time.time() * 1000),
        })
        trim_messages(data)
        save_data(data)

    return jsonify({
        "ok": True,
        "user": {
            "user_id": user_id,
            "username": display_name,
            "role": info["role"],
            "welcome": info["welcome"],
            "avatar_url": user_avatar_url(data, user_id),
            "token": make_token(user_id),
        },
        "theme": theme_payload(data),
    })


@app.route("/api/typing", methods=["POST"])
@login_required
def set_typing(user_id):
    body = request.get_json(silent=True) or {}
    now = int(time.time() * 1000)

    for uid in [uid for uid, info in _typing_users.items() if info.get("expires_at", 0) <= now]:
        _typing_users.pop(uid, None)

    if bool(body.get("is_typing", False)):
        data = load_data()
        _typing_users[user_id] = {
            "username": user_display_name(data, user_id),
            "expires_at": now + 6000,
        }
    else:
        _typing_users.pop(user_id, None)
    return jsonify({"ok": True})


@app.route("/api/messages", methods=["GET"])
@login_required
def get_messages(user_id):
    with _DATA_LOCK:
        data = load_data()
        changed = purge_expired(data)
        now = int(time.time() * 1000)

        # Messages this user removed from their own view stay hidden for them only.
        visible = [m for m in data.get("messages", []) if user_id not in (m.get("deleted_for") or [])]

        viewer_name = user_display_name(data, user_id)
        newly_read_ids = []
        for m in [m for m in visible if m.get("type") != "system"][-30:]:
            read_by = m.setdefault("read_by", {})
            if user_id not in read_by:
                read_by[user_id] = viewer_name
                newly_read_ids.append(m.get("id"))
                changed = True
        if changed:
            save_data(data)

    online_users = []
    members = []
    for directory_id, info in USER_DIRECTORY.items():
        stored = data.get("users", {}).get(directory_id, {})
        online = bool(stored) and not stored.get("offline") and (now - stored.get("last_seen", 0)) < 35000
        name = user_display_name(data, directory_id)
        avatar_url = user_avatar_url(data, directory_id)
        last_seen = int(stored.get("last_seen", 0) or 0)
        if online:
            online_users.append({
                "user_id": directory_id,
                "username": name,
                "role": info["role"],
                "avatar_url": avatar_url,
            })
        members.append({
            "user_id": directory_id,
            "username": name,
            "role": info["role"],
            "online": online,
            "last_seen": last_seen,
            "avatar_url": avatar_url,
        })
    members.sort(key=lambda m: (not m["online"], -m["last_seen"], m["username"].lower()))

    typing_users = [
        {"user_id": uid, "username": info["username"]}
        for uid, info in _typing_users.items()
        if info.get("expires_at", 0) > now and uid != user_id
    ]

    statuses = []
    for s in data.get("statuses", []):
        if now - int(s.get("timestamp", 0)) >= STATUS_TTL_MS:
            continue
        owner = s.get("user_id")
        statuses.append({
            "id": s.get("id"),
            "user_id": owner,
            "username": user_display_name(data, owner) if owner in USER_DIRECTORY else s.get("username", "Friend"),
            "avatar_url": user_avatar_url(data, owner) if owner in USER_DIRECTORY else "",
            "type": s.get("type", "text"),
            "text": s.get("text", ""),
            "media_url": s.get("media_url", ""),
            "bg": s.get("bg", "#00a884"),
            "timestamp": int(s.get("timestamp", 0)),
            "viewed_by": s.get("viewed_by") or {},
        })
    statuses.sort(key=lambda s: s["timestamp"])

    muted_list = data.get("muted", [])
    return json_etag_response({
        "messages": visible,
        "newly_read_ids": newly_read_ids,
        "online_users": online_users,
        "members": members,
        "typing_users": typing_users,
        "statuses": statuses,
        "pinned_message": data.get("pinned_message"),
        "is_muted": user_id in muted_list,
        "muted_users": muted_list if user_id == ADMIN_ID else [],
        "disappearing_seconds": int(data.get("disappearing") or 0),
        "emergency_preset": data.get("emergency_presets", {}).get(user_id, {
            "text": "EMERGENCY! Please check the chat right now!",
            "color": "#ef4444",
            "sound": True,
        }),
        "theme": theme_payload(data),
    })


@app.route("/api/messages", methods=["POST"])
@login_required
def send_message(user_id):
    body = request.get_json(silent=True) or {}
    text = str(body.get("text", "")).strip()[:MAX_TEXT_LEN]
    client_id = re.sub(r"[^A-Za-z0-9_-]", "", str(body.get("client_id", "")))[:64]
    msg_type = body.get("type", "text")
    if msg_type not in MESSAGE_TYPES:
        msg_type = "text"
    media_url = clean_media_url(body.get("media_url", ""))
    reply_to = clean_reply(body.get("reply_to"))
    forwarded = bool(body.get("forwarded", False))
    file_name = ""
    file_size = 0
    if msg_type == "document":
        file_name = clean_file_name(body.get("file_name", "")) or "Document"
        try:
            file_size = max(0, min(int(body.get("file_size", 0) or 0), 100 * 1024 * 1024))
        except (TypeError, ValueError):
            file_size = 0
        if not media_url:
            return jsonify({"error": "Document link is required."}), 400

    if not text and not media_url:
        return jsonify({"error": "Message cannot be empty."}), 400

    with _DATA_LOCK:
        data = load_data()
        if is_muted(data, user_id):
            return jsonify({"error": "You have been muted by Safwat. Contact him to be unmuted."}), 403

        if client_id:
            # Retries reuse the client id, so a re-sent optimistic message never duplicates.
            for existing in data.get("messages", []):
                if existing.get("client_id") == client_id and existing.get("user_id") == user_id:
                    return jsonify({"ok": True, "message": existing, "duplicate": True})

        username = user_display_name(data, user_id)
        data.setdefault("users", {})[user_id] = {
            "username": username,
            "role": USER_DIRECTORY[user_id]["role"],
            "last_seen": int(time.time() * 1000),
            "offline": False,
        }

        msg = {
            "id": str(uuid.uuid4()),
            "user_id": user_id,
            "username": username,
            "text": text,
            "type": msg_type,
            "media_url": media_url,
            "reply_to": reply_to,
            "forwarded": forwarded,
            "reactions": {},
            "read_by": {user_id: username},
            "deleted": False,
            "timestamp": int(time.time() * 1000),
        }
        if client_id:
            msg["client_id"] = client_id
        if msg_type == "document":
            msg["file_name"] = file_name
            msg["file_size"] = file_size
        data.setdefault("messages", []).append(msg)
        trim_messages(data)
        save_data(data)

    return jsonify({"ok": True, "message": msg})


@app.route("/api/emergency/settings", methods=["POST"])
@login_required
def save_emergency_settings(user_id):
    body = request.get_json(silent=True) or {}
    text = str(body.get("text", "")).strip()[:200] or "EMERGENCY! Please check the chat right now!"
    color = clean_color(body.get("color"), "#ef4444")
    sound = bool(body.get("sound", True))

    with _DATA_LOCK:
        data = load_data()
        data.setdefault("emergency_presets", {})[user_id] = {
            "text": text,
            "color": color,
            "sound": sound,
        }
        save_data(data)
    return jsonify({"ok": True, "preset": data["emergency_presets"][user_id]})


@app.route("/api/emergency/send", methods=["POST"])
@login_required
def send_emergency_alert(user_id):
    body = request.get_json(silent=True) or {}

    with _DATA_LOCK:
        data = load_data()
        if user_id in data.get("muted", []) and user_id != ADMIN_ID:
            return jsonify({"error": "You have been muted by Safwat. Contact him to be unmuted."}), 403

        preset = data.get("emergency_presets", {}).get(user_id, {
            "text": "EMERGENCY! Please check the chat right now!",
            "color": "#ef4444",
            "sound": True,
        })
        username = user_display_name(data, user_id)

        msg = {
            "id": str(uuid.uuid4()),
            "user_id": user_id,
            "username": username,
            "text": str(body.get("text", "")).strip()[:200] or preset["text"],
            "type": "emergency",
            "alert_color": clean_color(body.get("color"), preset["color"]),
            "media_url": "",
            "reply_to": None,
            "reactions": {},
            "read_by": {user_id: username},
            "deleted": False,
            "timestamp": int(time.time() * 1000),
        }
        data.setdefault("messages", []).append(msg)
        trim_messages(data)
        save_data(data)

    return jsonify({"ok": True, "message": msg})


@app.route("/api/messages/<msg_id>/react", methods=["POST"])
@login_required
def react_message(user_id, msg_id):
    body = request.get_json(silent=True) or {}
    emoji = str(body.get("emoji", "")).strip()[:16]
    if not emoji:
        return jsonify({"error": "Missing emoji."}), 400

    with _DATA_LOCK:
        data = load_data()
        for m in data.get("messages", []):
            if m.get("id") == msg_id and not m.get("deleted") and user_id not in (m.get("deleted_for") or []):
                reactions = m.setdefault("reactions", {})
                if reactions.get(user_id) == emoji:
                    del reactions[user_id]
                else:
                    reactions[user_id] = emoji
                break
        save_data(data)
    return jsonify({"ok": True})


@app.route("/api/messages/<msg_id>/delete", methods=["POST"])
@login_required
def delete_message(user_id, msg_id):
    with _DATA_LOCK:
        data = load_data()
        changed = False
        for m in data.get("messages", []):
            if m.get("id") == msg_id and (m.get("user_id") == user_id or user_id == ADMIN_ID):
                m["deleted"] = True
                m["text"] = "This message was deleted"
                m["media_url"] = ""
                m["type"] = "deleted"
                m.pop("file_name", None)
                m.pop("file_size", None)
                m.pop("poll", None)
                changed = True
                break
        if changed:
            save_data(data)
    return jsonify({"ok": True})


@app.route("/api/messages/<msg_id>/edit", methods=["POST"])
@login_required
def edit_message(user_id, msg_id):
    body = request.get_json(silent=True) or {}
    new_text = str(body.get("text", "")).strip()[:MAX_TEXT_LEN]

    with _DATA_LOCK:
        data = load_data()
        if is_muted(data, user_id):
            return jsonify({"error": "You have been muted by Safwat. Contact him to be unmuted."}), 403

        for m in data.get("messages", []):
            if m.get("id") != msg_id:
                continue
            if m.get("deleted") or m.get("type") not in EDITABLE_TYPES:
                return jsonify({"error": "This message can't be edited."}), 400
            if m.get("user_id") != user_id:
                return jsonify({"error": "You can only edit your own messages."}), 403
            if int(time.time() * 1000) - int(m.get("timestamp", 0)) > EDIT_WINDOW_MS:
                return jsonify({"error": "Messages can only be edited within 15 minutes."}), 400
            if not new_text and not m.get("media_url"):
                return jsonify({"error": "Message cannot be empty."}), 400
            m["text"] = new_text
            m["edited"] = True
            m["edited_at"] = int(time.time() * 1000)
            save_data(data)
            return jsonify({"ok": True, "message": m})

    return jsonify({"error": "Message not found."}), 404


@app.route("/api/messages/<msg_id>/forward", methods=["POST"])
@login_required
def forward_message(user_id, msg_id):
    with _DATA_LOCK:
        data = load_data()
        if is_muted(data, user_id):
            return jsonify({"error": "You have been muted by Safwat. Contact him to be unmuted."}), 403

        original = None
        for m in data.get("messages", []):
            if m.get("id") == msg_id:
                original = m
                break
        if not original or user_id in (original.get("deleted_for") or []):
            return jsonify({"error": "Message not found."}), 404
        if (
            original.get("deleted")
            or original.get("type") not in FORWARDABLE_TYPES
            or (original.get("type") == "poll")
        ):
            return jsonify({"error": "This message can't be forwarded."}), 400

        username = user_display_name(data, user_id)
        data.setdefault("users", {})[user_id] = {
            "username": username,
            "role": USER_DIRECTORY[user_id]["role"],
            "last_seen": int(time.time() * 1000),
            "offline": False,
        }
        msg = {
            "id": str(uuid.uuid4()),
            "user_id": user_id,
            "username": username,
            "text": str(original.get("text") or "")[:MAX_TEXT_LEN],
            "type": original.get("type") if original.get("type") in FORWARDABLE_TYPES else "text",
            "media_url": original.get("media_url") or "",
            "reply_to": None,
            "forwarded": True,
            "reactions": {},
            "read_by": {user_id: username},
            "deleted": False,
            "timestamp": int(time.time() * 1000),
        }
        if msg["type"] == "document":
            msg["file_name"] = original.get("file_name") or "Document"
            msg["file_size"] = int(original.get("file_size") or 0)
        data.setdefault("messages", []).append(msg)
        trim_messages(data)
        save_data(data)

    return jsonify({"ok": True, "message": msg})


@app.route("/api/messages/<msg_id>/star", methods=["POST"])
@login_required
def star_message(user_id, msg_id):
    with _DATA_LOCK:
        data = load_data()
        for m in data.get("messages", []):
            if m.get("id") == msg_id and user_id not in (m.get("deleted_for") or []):
                starred = m.setdefault("starred_by", [])
                if user_id in starred:
                    starred.remove(user_id)
                    active = False
                else:
                    starred.append(user_id)
                    active = True
                save_data(data)
                return jsonify({"ok": True, "starred": active})
    return jsonify({"error": "Message not found."}), 404


@app.route("/api/messages/<msg_id>/hide", methods=["POST"])
@login_required
def hide_message_for_me(user_id, msg_id):
    with _DATA_LOCK:
        data = load_data()
        for m in data.get("messages", []):
            if m.get("id") == msg_id and m.get("type") != "system":
                hidden = m.setdefault("deleted_for", [])
                if user_id not in hidden:
                    hidden.append(user_id)
                save_data(data)
                return jsonify({"ok": True})
    return jsonify({"error": "Message not found."}), 404


@app.route("/api/polls", methods=["POST"])
@login_required
def create_poll(user_id):
    body = request.get_json(silent=True) or {}
    question = str(body.get("question", "")).strip()[:200]
    raw_options = body.get("options")
    options = []
    if isinstance(raw_options, list):
        for opt in raw_options[:6]:
            label = str(opt).strip()[:80]
            if label:
                options.append({"id": uuid.uuid4().hex[:8], "text": label})

    if not question:
        return jsonify({"error": "Poll question is required."}), 400
    if len(options) < 2:
        return jsonify({"error": "Add at least two options."}), 400

    with _DATA_LOCK:
        data = load_data()
        if is_muted(data, user_id):
            return jsonify({"error": "You have been muted by Safwat. Contact him to be unmuted."}), 403

        username = user_display_name(data, user_id)
        data.setdefault("users", {})[user_id] = {
            "username": username,
            "role": USER_DIRECTORY[user_id]["role"],
            "last_seen": int(time.time() * 1000),
            "offline": False,
        }
        msg = {
            "id": str(uuid.uuid4()),
            "user_id": user_id,
            "username": username,
            "text": question,
            "type": "poll",
            "media_url": "",
            "reply_to": None,
            "reactions": {},
            "read_by": {user_id: username},
            "deleted": False,
            "poll": {"question": question, "options": options, "votes": {}},
            "timestamp": int(time.time() * 1000),
        }
        data.setdefault("messages", []).append(msg)
        trim_messages(data)
        save_data(data)

    return jsonify({"ok": True, "message": msg})


@app.route("/api/messages/<msg_id>/vote", methods=["POST"])
@login_required
def vote_poll(user_id, msg_id):
    body = request.get_json(silent=True) or {}
    option_id = str(body.get("option_id", "")).strip()[:16]

    with _DATA_LOCK:
        data = load_data()
        if is_muted(data, user_id):
            return jsonify({"error": "You have been muted by Safwat. Contact him to be unmuted."}), 403

        for m in data.get("messages", []):
            if m.get("id") != msg_id or user_id in (m.get("deleted_for") or []):
                continue
            if m.get("deleted") or m.get("type") != "poll":
                return jsonify({"error": "This poll is no longer available."}), 400
            poll = m.setdefault("poll", {})
            if not any(o.get("id") == option_id for o in poll.get("options", [])):
                return jsonify({"error": "Invalid poll option."}), 400
            votes = poll.setdefault("votes", {})
            if votes.get(user_id) == option_id:
                votes.pop(user_id)
            else:
                votes[user_id] = option_id
            save_data(data)
            return jsonify({"ok": True, "poll": poll})

    return jsonify({"error": "Poll not found."}), 404


@app.route("/api/statuses", methods=["POST"])
@login_required
def create_status(user_id):
    body = request.get_json(silent=True) or {}
    status_type = body.get("type", "text")
    if status_type not in ("text", "image"):
        status_type = "text"
    text = str(body.get("text", "")).strip()[:700]
    media_url = clean_media_url(body.get("media_url", ""))
    bg = clean_color(body.get("bg"), "#00a884")

    if status_type == "image" and not media_url:
        return jsonify({"error": "Choose a photo for your status."}), 400
    if status_type == "text" and not text:
        return jsonify({"error": "Status text is required."}), 400

    with _DATA_LOCK:
        data = load_data()
        if is_muted(data, user_id):
            return jsonify({"error": "You have been muted by Safwat. Contact him to be unmuted."}), 403

        username = user_display_name(data, user_id)
        status_obj = {
            "id": str(uuid.uuid4()),
            "user_id": user_id,
            "username": username,
            "type": status_type,
            "text": text,
            "media_url": media_url,
            "bg": bg,
            "timestamp": int(time.time() * 1000),
            "viewed_by": {},
        }
        statuses = data.setdefault("statuses", [])
        statuses.append(status_obj)
        purge_expired(data)
        if len(data["statuses"]) > MAX_STATUSES:
            data["statuses"] = data["statuses"][-MAX_STATUSES:]
        save_data(data)

    return jsonify({"ok": True, "status": status_obj})


@app.route("/api/statuses/<status_id>/view", methods=["POST"])
@login_required
def view_status(user_id, status_id):
    with _DATA_LOCK:
        data = load_data()
        for s in data.get("statuses", []):
            if s.get("id") == status_id and s.get("user_id") != user_id:
                viewed = s.setdefault("viewed_by", {})
                if user_id not in viewed:
                    viewed[user_id] = int(time.time() * 1000)
                    save_data(data)
                break
    return jsonify({"ok": True})


@app.route("/api/statuses/<status_id>/delete", methods=["POST"])
@login_required
def delete_status(user_id, status_id):
    with _DATA_LOCK:
        data = load_data()
        before = len(data.get("statuses", []))
        data["statuses"] = [
            s for s in data.get("statuses", [])
            if not (s.get("id") == status_id and (s.get("user_id") == user_id or user_id == ADMIN_ID))
        ]
        if len(data["statuses"]) != before:
            save_data(data)
            return jsonify({"ok": True})
    return jsonify({"error": "Status not found."}), 404


ALLOWED_UPLOAD_TYPES = {
    "image/jpeg", "image/png", "image/gif", "image/webp", "image/avif", "image/heic",
    "video/mp4", "video/webm", "video/quicktime", "video/ogg",
    "audio/webm", "audio/mpeg", "audio/mp4", "audio/ogg", "audio/wav", "audio/x-m4a",
    "application/pdf",
    "application/msword", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.ms-excel", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-powerpoint", "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.oasis.opendocument.text", "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    "application/zip", "application/x-zip-compressed", "application/vnd.rar", "application/x-rar-compressed",
    "text/plain", "text/csv", "application/rtf", "text/rtf",
}


@app.route("/api/upload", methods=["POST"])
@login_required
def upload_media(_user_id):
    if "file" not in request.files:
        return jsonify({"error": "No file provided."}), 400

    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "Empty filename."}), 400

    content_type = (file.content_type or "").split(";")[0].strip().lower()
    if content_type not in ALLOWED_UPLOAD_TYPES:
        return jsonify({"error": "Only photos, videos, audio, and documents can be uploaded."}), 400

    if not BLOB_TOKEN:
        return jsonify({
            "error": "Blob token required: connect the friends-hub Blob store in Vercel and redeploy."
        }), 400

    payload = file.read(MAX_UPLOAD_BYTES + 1)
    if not payload:
        return jsonify({"error": "Empty file."}), 400
    if len(payload) > MAX_UPLOAD_BYTES:
        return jsonify({"error": "File is too large. Maximum size is 4 MB."}), 413
    if content_type.startswith("image/"):
        detected = sniff_image_type(payload)
        if detected and detected != content_type:
            return jsonify({"error": "That file doesn't look like a valid image."}), 400

    base_name = secure_filename(file.filename) or "upload"
    safe_name = f"media/{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}_{base_name[:80]}"
    headers = {
        "x-content-type": content_type,
        "x-vercel-blob-access": BLOB_ACCESS,
        "x-add-random-suffix": "1",
        "x-allow-overwrite": "0",
    }
    try:
        resp = _session.put(
            f"{BLOB_API_BASE}/?pathname={quote(safe_name, safe='')}",
            headers=headers,
            data=payload,
            timeout=25,
        )
        resp.raise_for_status()
        return jsonify({
            "ok": True,
            "url": resp.json().get("url"),
            "content_type": content_type,
            "name": base_name[:120],
            "size": len(payload),
        })
    except Exception as e:
        print(f"Upload error: {e}")
        return jsonify({"error": "Upload failed. Please try again."}), 502


@app.route("/api/profile/photo", methods=["POST"])
@login_required
def upload_profile_photo(user_id):
    if "file" not in request.files:
        return jsonify({"error": "Choose a photo to upload."}), 400

    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "Choose a photo to upload."}), 400

    content_type = (file.content_type or "").split(";")[0].strip().lower()
    if content_type == "image/jpg":
        content_type = "image/jpeg"
    if content_type not in AVATAR_TYPES:
        return jsonify({"error": "Profile photos must be JPG, PNG, GIF, WebP, or AVIF images."}), 400

    if not BLOB_TOKEN:
        return jsonify({
            "error": "Photo storage is not configured. Connect the Blob store and redeploy."
        }), 503

    payload = file.read(MAX_UPLOAD_BYTES + 1)
    if not payload:
        return jsonify({"error": "The selected file is empty."}), 400
    if len(payload) > MAX_UPLOAD_BYTES:
        return jsonify({"error": "Photo is too large. Maximum size is 4 MB."}), 413
    if sniff_image_type(payload) != content_type:
        return jsonify({"error": "That file doesn't look like a valid image."}), 400

    safe_name = f"avatars/{user_id}/{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}.{AVATAR_TYPES[content_type]}"
    headers = {
        "x-content-type": content_type,
        "x-vercel-blob-access": BLOB_ACCESS,
        "x-add-random-suffix": "0",
        "x-allow-overwrite": "0",
        "x-cache-control-max-age": "31536000",
    }
    try:
        resp = _session.put(
            f"{BLOB_API_BASE}/?pathname={quote(safe_name, safe='')}",
            headers=headers,
            data=payload,
            timeout=25,
        )
        resp.raise_for_status()
        url = clean_media_url(resp.json().get("url"))
    except Exception as e:
        print(f"Avatar upload error: {e}")
        return jsonify({"error": "Could not upload your photo. Please try again."}), 502
    if not url:
        return jsonify({"error": "Could not upload your photo. Please try again."}), 502

    old_url = ""
    saved = False
    with _DATA_LOCK:
        data = load_data()
        avatars = data.get("avatars")
        if not isinstance(avatars, dict):
            avatars = {}
            data["avatars"] = avatars
        previous = avatars.get(user_id)
        old_url = clean_media_url(previous)
        avatars[user_id] = url
        saved = save_data(data)
        if not saved:
            if previous is not None:
                avatars[user_id] = previous
            else:
                avatars.pop(user_id, None)

    if not saved:
        if is_avatar_blob_url(url):
            delete_blob_urls([url])
        return jsonify({"error": "Could not save your photo. Please try again."}), 502

    if old_url and old_url != url and is_avatar_blob_url(old_url):
        delete_blob_urls([old_url])

    return jsonify({"ok": True, "avatar_url": url})


@app.route("/api/profile/photo", methods=["DELETE"])
@login_required
def delete_profile_photo(user_id):
    old_url = ""
    with _DATA_LOCK:
        data = load_data()
        avatars = data.get("avatars")
        if isinstance(avatars, dict) and user_id in avatars:
            raw_old = avatars.pop(user_id)
            old_url = clean_media_url(raw_old)
            if not save_data(data):
                avatars[user_id] = raw_old
                return jsonify({"error": "Could not remove your photo. Please try again."}), 502

    if old_url and is_avatar_blob_url(old_url):
        delete_blob_urls([old_url])

    return jsonify({"ok": True, "avatar_url": ""})


@app.route("/api/pin", methods=["POST"])
@admin_required
def pin_message(_user_id):
    body = request.get_json(silent=True) or {}
    msg_id = str(body.get("msg_id") or "").strip()[:80]
    text = str(body.get("text", "")).strip()[:200]
    username = str(body.get("username", "Safwat")).strip()[:60] or "Safwat"

    with _DATA_LOCK:
        data = load_data()
        if not text and msg_id:
            for m in data.get("messages", []):
                if m.get("id") == msg_id:
                    text = (m.get("text") or "Media announcement")[:200]
                    username = m.get("username", "Safwat")
                    break

        if not text:
            return jsonify({"error": "Announcement text is required."}), 400

        data["pinned_message"] = {
            "id": msg_id or str(uuid.uuid4()),
            "text": text,
            "username": username,
            "pinned_at": int(time.time() * 1000),
        }
        save_data(data)
        pinned = data["pinned_message"]
    return jsonify({"ok": True, "pinned_message": pinned})


@app.route("/api/pin/clear", methods=["POST"])
@admin_required
def unpin_message(_user_id):
    with _DATA_LOCK:
        data = load_data()
        data["pinned_message"] = None
        save_data(data)
    return jsonify({"ok": True})


@app.route("/api/settings/disappearing", methods=["POST"])
@admin_required
def set_disappearing(_user_id):
    body = request.get_json(silent=True) or {}
    try:
        seconds = int(body.get("seconds", 0))
    except (TypeError, ValueError):
        seconds = 0
    if seconds not in DISAPPEARING_OPTIONS:
        return jsonify({"error": "Choose Off, 24 hours, or 7 days."}), 400

    with _DATA_LOCK:
        data = load_data()
        data["disappearing"] = seconds
        data.setdefault("messages", []).append({
            "id": str(uuid.uuid4()),
            "user_id": "SYSTEM",
            "username": "Friends Hub",
            "text": f"Disappearing messages turned {DISAPPEARING_OPTIONS[seconds]}.",
            "type": "system",
            "timestamp": int(time.time() * 1000),
        })
        trim_messages(data)
        save_data(data)

    return jsonify({"ok": True, "seconds": seconds})


@app.route("/api/theme", methods=["POST"])
@admin_required
def update_theme(_user_id):
    body = request.get_json(silent=True) or {}
    wallpaper = re.sub(r"[^a-z0-9_-]", "", str(body.get("wallpaper", "default")).lower())[:30] or "default"

    with _DATA_LOCK:
        data = load_data()
        data["theme"] = {
            "accent": clean_color(body.get("accent"), DEFAULT_THEME["accent"]),
            "bg": clean_color(body.get("bg"), DEFAULT_THEME["bg"]),
            "surface": clean_color(body.get("surface"), DEFAULT_THEME["surface"]),
            "wallpaper": wallpaper,
        }
        save_data(data)
    return jsonify({"ok": True, "theme": data["theme"]})


@app.route("/api/admin/members", methods=["POST"])
@admin_required
def admin_members(_user_id):
    data = load_data()
    muted_list = data.get("muted", [])
    members = [
        {
            "user_id": uid,
            "name": info["name"],
            "has_password": uid in data.get("passwords", {}),
            "is_muted": uid in muted_list,
        }
        for uid, info in USER_DIRECTORY.items()
        if uid != ADMIN_ID
    ]
    return jsonify({"ok": True, "members": members})


@app.route("/api/admin/reset-password", methods=["POST"])
@admin_required
def admin_reset_password(_user_id):
    body = request.get_json(silent=True) or {}
    target_id = str(body.get("target_id", "")).strip()
    if target_id not in USER_DIRECTORY:
        return jsonify({"error": "Invalid target User ID."}), 404

    with _DATA_LOCK:
        data = load_data()
        data.get("passwords", {}).pop(target_id, None)
        data.setdefault("revoked_before", {})[target_id] = int(time.time() * 1000)
        data.setdefault("messages", []).append({
            "id": str(uuid.uuid4()),
            "user_id": "SYSTEM",
            "username": "Friends Hub",
            "text": f"Password for {USER_DIRECTORY[target_id]['name']} was reset by Safwat.",
            "type": "system",
            "timestamp": int(time.time() * 1000),
        })
        trim_messages(data)
        save_data(data)
    return jsonify({"ok": True})


@app.route("/api/admin/mute", methods=["POST"])
@admin_required
def admin_mute_user(_user_id):
    body = request.get_json(silent=True) or {}
    target_id = str(body.get("target_id", "")).strip()
    action = body.get("action", "mute")
    if target_id not in USER_DIRECTORY or target_id == ADMIN_ID:
        return jsonify({"error": "Invalid target user."}), 400

    with _DATA_LOCK:
        data = load_data()
        muted = data.setdefault("muted", [])
        name = USER_DIRECTORY[target_id]["name"]

        if action == "mute":
            if target_id not in muted:
                muted.append(target_id)
            note = f"{name} has been muted by Safwat."
        else:
            if target_id in muted:
                muted.remove(target_id)
            note = f"{name} has been unmuted by Safwat."

        data.setdefault("messages", []).append({
            "id": str(uuid.uuid4()),
            "user_id": "SYSTEM",
            "username": "Friends Hub",
            "text": note,
            "type": "system",
            "timestamp": int(time.time() * 1000),
        })
        trim_messages(data)
        save_data(data)
    return jsonify({"ok": True})


@app.route("/api/admin/clear-chat", methods=["POST"])
@admin_required
def admin_clear_chat(_user_id):
    with _DATA_LOCK:
        data = load_data()
        data["messages"] = [{
            "id": str(uuid.uuid4()),
            "user_id": "SYSTEM",
            "username": "Friends Hub",
            "text": "Chat history was cleared by Developer Safwat.",
            "type": "system",
            "timestamp": int(time.time() * 1000),
        }]
        data["pinned_message"] = None
        save_data(data)
    return jsonify({"ok": True})


@app.route("/api/heartbeat", methods=["POST"])
@login_required
def heartbeat(user_id):
    body = request.get_json(silent=True) or {}
    offline = bool(body.get("offline", False))

    with _DATA_LOCK:
        data = load_data()
        existing = data.setdefault("users", {}).get(user_id, {})
        data["users"][user_id] = {
            "username": existing.get("username") or USER_DIRECTORY[user_id]["name"],
            "role": USER_DIRECTORY[user_id]["role"],
            "last_seen": 0 if offline else int(time.time() * 1000),
            "offline": offline,
        }
        save_data(data)
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
