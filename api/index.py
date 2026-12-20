import os
import json
import time
import uuid
import hashlib
from pathlib import Path
import requests
from flask import Flask, request, jsonify, send_file

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

app = Flask(__name__, static_folder=str(STATIC_DIR))


def resolve_blob_token() -> str:
    direct = os.environ.get("BLOB_READ_WRITE_TOKEN", "").strip()
    if direct:
        return direct
    for key, val in os.environ.items():
        if key.endswith("_READ_WRITE_TOKEN") and val.strip():
            return val.strip()
    return ""


BLOB_TOKEN = resolve_blob_token()
BLOB_API_BASE = "https://blob.vercel-storage.com"
DATA_BLOB_NAME = "friends_hub_data.json"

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
    _session.headers.update({"Authorization": f"Bearer {BLOB_TOKEN}"})

_local_store = {
    "users": {},
    "passwords": {},
    "typing": {},
    "muted": [],
    "pinned_message": None,
    "emergency_presets": {},
    "messages": [],
    "theme": {
        "accent": "#00a884",
        "bg": "#0b141a",
        "surface": "#111b21",
        "wallpaper": "default",
    },
}

_cache_data = None
_cache_time = 0.0
_cached_blob_url = None
CACHE_TTL = 2.0


def hash_pw(pw: str) -> str:
    return hashlib.sha256(pw.encode("utf-8")).hexdigest()


def load_data(force=False):
    global _local_store, _cache_data, _cache_time, _cached_blob_url

    if not BLOB_TOKEN:
        return _local_store

    now = time.time()
    if not force and _cache_data is not None and (now - _cache_time) < CACHE_TTL:
        return _cache_data

    try:
        if not _cached_blob_url:
            list_resp = _session.get(
                f"{BLOB_API_BASE}?prefix={DATA_BLOB_NAME}&limit=5",
                timeout=4,
            )
            list_resp.raise_for_status()
            blobs = list_resp.json().get("blobs", [])
            if not blobs:
                _cache_data = _local_store
                _cache_time = now
                return _local_store
            blobs.sort(key=lambda b: b.get("uploadedAt", ""), reverse=True)
            _cached_blob_url = blobs[0]["url"]

        data_resp = _session.get(f"{_cached_blob_url}?t={int(now * 1000)}", timeout=4)
        if data_resp.status_code == 404:
            _cached_blob_url = None
            return _local_store
        data_resp.raise_for_status()
        _cache_data = data_resp.json()
        _cache_time = now
        return _cache_data
    except Exception as e:
        print(f"Blob load error: {e}")
        return _cache_data if _cache_data is not None else _local_store


def save_data(data):
    global _local_store, _cache_data, _cache_time, _cached_blob_url
    _local_store = data
    _cache_data = data
    _cache_time = time.time()

    if not BLOB_TOKEN:
        return True

    headers = {
        "x-content-type": "application/json",
        "x-add-random-suffix": "false",
        "x-allow-overwrite": "true",
    }
    try:
        resp = _session.put(
            f"{BLOB_API_BASE}/{DATA_BLOB_NAME}",
            headers=headers,
            data=json.dumps(data),
            timeout=6,
        )
        resp.raise_for_status()
        new_url = resp.json().get("url")
        if new_url:
            _cached_blob_url = new_url
        return True
    except Exception as e:
        print(f"Blob save error: {e}")
        return False


@app.route("/", methods=["GET"])
def serve_index():
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        return jsonify({"error": "index.html not found", "static_dir": str(STATIC_DIR)}), 404
    return send_file(index_file)


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "blob_configured": bool(BLOB_TOKEN),
        "blob_store_expected": "friends-hub",
        "static_dir": str(STATIC_DIR),
        "index_exists": (STATIC_DIR / "index.html").exists(),
    })


@app.route("/api/check-id", methods=["POST"])
def check_id():
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id", "").strip()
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


@app.route("/api/login", methods=["POST"])
def login():
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id", "").strip()
    username = body.get("username", "").strip()
    password = body.get("password", "").strip()

    if user_id not in USER_DIRECTORY:
        return jsonify({"error": "Invalid User ID."}), 403
    if not password or len(password) < 4:
        return jsonify({"error": "Password must be at least 4 characters."}), 400

    info = USER_DIRECTORY[user_id]
    display_name = username if username else info["name"]

    data = load_data(force=True)
    passwords = data.setdefault("passwords", {})

    if user_id in passwords:
        if passwords[user_id] != hash_pw(password):
            return jsonify({"error": "Wrong password for this User ID."}), 401
    else:
        passwords[user_id] = hash_pw(password)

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

    save_data(data)
    return jsonify({
        "ok": True,
        "user": {
            "user_id": user_id,
            "username": display_name,
            "role": info["role"],
            "welcome": info["welcome"],
        },
        "theme": data.get("theme", {}),
    })


@app.route("/api/typing", methods=["POST"])
def set_typing():
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id", "").strip()
    username = body.get("username", "").strip()
    is_typing = bool(body.get("is_typing", False))

    if user_id not in USER_DIRECTORY:
        return jsonify({"error": "Unauthorized."}), 403

    data = load_data()
    typing_map = data.setdefault("typing", {})

    if is_typing:
        typing_map[user_id] = {
            "username": username or USER_DIRECTORY[user_id]["name"],
            "expires_at": int(time.time() * 1000) + 6000,
        }
    else:
        typing_map.pop(user_id, None)

    global _cache_data, _cache_time
    _cache_data = data
    _cache_time = time.time()
    return jsonify({"ok": True})


@app.route("/api/messages", methods=["GET"])
def get_messages():
    data = load_data()
    now = int(time.time() * 1000)
    viewer_id = request.args.get("user_id", "").strip()

    if viewer_id in USER_DIRECTORY:
        viewer_name = data.get("users", {}).get(viewer_id, {}).get("username") or USER_DIRECTORY[viewer_id]["name"]
        changed = False
        for m in data.get("messages", [])[-30:]:
            if m.get("type") == "system":
                continue
            read_by = m.setdefault("read_by", {})
            if viewer_id not in read_by:
                read_by[viewer_id] = viewer_name
                changed = True
        if changed:
            save_data(data)

    online_users = [
        {"user_id": uid, "username": info["username"], "role": info.get("role", "member")}
        for uid, info in data.get("users", {}).items()
        if not info.get("offline") and (now - info.get("last_seen", 0)) < 35000
    ]

    typing_users = [
        {"user_id": uid, "username": info["username"]}
        for uid, info in data.get("typing", {}).items()
        if info.get("expires_at", 0) > now
    ]

    muted_list = data.get("muted", [])
    return jsonify({
        "messages": data.get("messages", []),
        "online_users": online_users,
        "typing_users": typing_users,
        "pinned_message": data.get("pinned_message"),
        "is_muted": viewer_id in muted_list,
        "muted_users": muted_list if viewer_id == "adminSafwat" else [],
        "emergency_preset": data.get("emergency_presets", {}).get(viewer_id, {
            "text": "EMERGENCY! Please check the chat right now!",
            "color": "#ef4444",
            "sound": True,
        }),
        "theme": data.get("theme", {}),
    })


@app.route("/api/messages", methods=["POST"])
def send_message():
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id", "").strip()
    username = body.get("username", "").strip()
    text = body.get("text", "").strip()
    msg_type = body.get("type", "text")
    media_url = body.get("media_url", "")
    reply_to = body.get("reply_to")

    if not user_id or (not text and not media_url):
        return jsonify({"error": "Message cannot be empty."}), 400

    data = load_data(force=True)
    if user_id in data.get("muted", []) and user_id != "adminSafwat":
        return jsonify({"error": "You have been muted by Safwat. Contact him to be unmuted."}), 403

    data.setdefault("users", {})[user_id] = {
        "username": username,
        "role": USER_DIRECTORY.get(user_id, {}).get("role", "member"),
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
        "reactions": {},
        "read_by": {user_id: username},
        "deleted": False,
        "timestamp": int(time.time() * 1000),
    }
    data.setdefault("messages", []).append(msg)
    if len(data["messages"]) > 150:
        data["messages"] = data["messages"][-150:]

    save_data(data)
    return jsonify({"ok": True, "message": msg})


@app.route("/api/emergency/settings", methods=["POST"])
def save_emergency_settings():
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id", "").strip()
    if user_id not in USER_DIRECTORY:
        return jsonify({"error": "Invalid User ID."}), 403

    text = body.get("text", "").strip() or "EMERGENCY! Please check the chat right now!"
    color = body.get("color", "#ef4444").strip() or "#ef4444"
    sound = bool(body.get("sound", True))

    data = load_data()
    data.setdefault("emergency_presets", {})[user_id] = {
        "text": text[:200],
        "color": color,
        "sound": sound,
    }
    save_data(data)
    return jsonify({"ok": True, "preset": data["emergency_presets"][user_id]})


@app.route("/api/emergency/send", methods=["POST"])
def send_emergency_alert():
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id", "").strip()
    username = body.get("username", "").strip()
    if user_id not in USER_DIRECTORY:
        return jsonify({"error": "Invalid User ID."}), 403

    data = load_data(force=True)
    preset = data.get("emergency_presets", {}).get(user_id, {
        "text": "EMERGENCY! Please check the chat right now!",
        "color": "#ef4444",
        "sound": True,
    })

    msg = {
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "username": username or USER_DIRECTORY[user_id]["name"],
        "text": body.get("text", "").strip() or preset["text"],
        "type": "emergency",
        "alert_color": body.get("color", "").strip() or preset["color"],
        "media_url": "",
        "reply_to": None,
        "reactions": {},
        "read_by": {user_id: username or USER_DIRECTORY[user_id]["name"]},
        "deleted": False,
        "timestamp": int(time.time() * 1000),
    }
    data.setdefault("messages", []).append(msg)
    if len(data["messages"]) > 150:
        data["messages"] = data["messages"][-150:]

    save_data(data)
    return jsonify({"ok": True, "message": msg})


@app.route("/api/messages/<msg_id>/react", methods=["POST"])
def react_message(msg_id):
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id", "")
    emoji = body.get("emoji", "")
    if not user_id or not emoji:
        return jsonify({"error": "Missing fields."}), 400

    data = load_data()
    for m in data.get("messages", []):
        if m.get("id") == msg_id:
            reactions = m.setdefault("reactions", {})
            if reactions.get(user_id) == emoji:
                del reactions[user_id]
            else:
                reactions[user_id] = emoji
            break
    save_data(data)
    return jsonify({"ok": True})


@app.route("/api/messages/<msg_id>/delete", methods=["POST"])
def delete_message(msg_id):
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id", "")
    data = load_data()
    for m in data.get("messages", []):
        if m.get("id") == msg_id and (m.get("user_id") == user_id or user_id == "adminSafwat"):
            m["deleted"] = True
            m["text"] = "This message was deleted"
            m["media_url"] = ""
            m["type"] = "deleted"
            break
    save_data(data)
    return jsonify({"ok": True})


@app.route("/api/upload", methods=["POST"])
def upload_media():
    if "file" not in request.files:
        return jsonify({"error": "No file provided."}), 400

    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "Empty filename."}), 400

    if not BLOB_TOKEN:
        return jsonify({
            "error": "Blob token required: connect the friends-hub Blob store in Vercel and redeploy."
        }), 400

    safe_name = f"media/{int(time.time())}_{file.filename.replace(' ', '_')}"
    headers = {
        "x-content-type": file.content_type or "application/octet-stream",
        "x-add-random-suffix": "true",
    }
    try:
        resp = _session.put(
            f"{BLOB_API_BASE}/{safe_name}",
            headers=headers,
            data=file.read(),
            timeout=25,
        )
        resp.raise_for_status()
        return jsonify({"ok": True, "url": resp.json().get("url"), "content_type": file.content_type})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pin", methods=["POST"])
def pin_message():
    body = request.get_json(silent=True) or {}
    if body.get("user_id", "").strip() != "adminSafwat":
        return jsonify({"error": "Only Developer Safwat can pin announcements."}), 403

    data = load_data()
    msg_id = body.get("msg_id")
    text = body.get("text", "").strip()
    username = body.get("username", "Safwat").strip()

    if not text and msg_id:
        for m in data.get("messages", []):
            if m.get("id") == msg_id:
                text = m.get("text") or "Media announcement"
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
    return jsonify({"ok": True, "pinned_message": data["pinned_message"]})


@app.route("/api/pin/clear", methods=["POST"])
def unpin_message():
    body = request.get_json(silent=True) or {}
    if body.get("user_id", "").strip() != "adminSafwat":
        return jsonify({"error": "Only Developer Safwat can unpin announcements."}), 403

    data = load_data()
    data["pinned_message"] = None
    save_data(data)
    return jsonify({"ok": True})


@app.route("/api/theme", methods=["POST"])
def update_theme():
    body = request.get_json(silent=True) or {}
    if body.get("user_id", "") != "adminSafwat":
        return jsonify({"error": "Only Developer Safwat can change the global appearance."}), 403

    data = load_data()
    data["theme"] = {
        "accent": body.get("accent", "#00a884"),
        "bg": body.get("bg", "#0b141a"),
        "surface": body.get("surface", "#111b21"),
        "wallpaper": body.get("wallpaper", "default"),
    }
    save_data(data)
    return jsonify({"ok": True, "theme": data["theme"]})


@app.route("/api/admin/members", methods=["POST"])
def admin_members():
    body = request.get_json(silent=True) or {}
    if body.get("user_id", "").strip() != "adminSafwat":
        return jsonify({"error": "Unauthorized."}), 403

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
        if uid != "adminSafwat"
    ]
    return jsonify({"ok": True, "members": members})


@app.route("/api/admin/reset-password", methods=["POST"])
def admin_reset_password():
    body = request.get_json(silent=True) or {}
    if body.get("admin_id", "").strip() != "adminSafwat":
        return jsonify({"error": "Only Developer Safwat can reset passwords."}), 403

    target_id = body.get("target_id", "").strip()
    if target_id not in USER_DIRECTORY:
        return jsonify({"error": "Invalid target User ID."}), 404

    data = load_data()
    data.get("passwords", {}).pop(target_id, None)
    data.setdefault("messages", []).append({
        "id": str(uuid.uuid4()),
        "user_id": "SYSTEM",
        "username": "Friends Hub",
        "text": f"Password for {USER_DIRECTORY[target_id]['name']} was reset by Safwat.",
        "type": "system",
        "timestamp": int(time.time() * 1000),
    })
    save_data(data)
    return jsonify({"ok": True})


@app.route("/api/admin/mute", methods=["POST"])
def admin_mute_user():
    body = request.get_json(silent=True) or {}
    if body.get("admin_id", "").strip() != "adminSafwat":
        return jsonify({"error": "Only Developer Safwat can mute users."}), 403

    target_id = body.get("target_id", "").strip()
    action = body.get("action", "mute")
    if target_id not in USER_DIRECTORY or target_id == "adminSafwat":
        return jsonify({"error": "Invalid target user."}), 400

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
    save_data(data)
    return jsonify({"ok": True})


@app.route("/api/admin/clear-chat", methods=["POST"])
def admin_clear_chat():
    body = request.get_json(silent=True) or {}
    if body.get("admin_id", "").strip() != "adminSafwat":
        return jsonify({"error": "Only Developer Safwat can clear chat history."}), 403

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
def heartbeat():
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id", "")
    username = body.get("username", "")
    offline = bool(body.get("offline", False))
    if user_id in USER_DIRECTORY:
        data = load_data()
        existing = data.setdefault("users", {}).get(user_id, {})
        data["users"][user_id] = {
            "username": username or existing.get("username") or USER_DIRECTORY[user_id]["name"],
            "role": USER_DIRECTORY[user_id]["role"],
            "last_seen": 0 if offline else int(time.time() * 1000),
            "offline": offline,
        }
        save_data(data)
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(debug=True, port=5000)
