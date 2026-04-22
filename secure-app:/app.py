from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import mimetypes
import os
import re
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from io import BytesIO
from pathlib import Path

import bcrypt
from cryptography.fernet import Fernet, InvalidToken
from flask import (
    Flask,
    abort,
    flash,
    g,
    has_request_context,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from werkzeug.utils import secure_filename


class LocalPyJWTError(Exception):
    pass


# JWT helper utils keep tokens URL-safe and compact.
def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("utf-8")


def b64url_decode(raw: str) -> bytes:
    padding = "=" * ((4 - len(raw) % 4) % 4)
    return base64.urlsafe_b64decode(raw + padding)


class LocalJWT:
    PyJWTError = LocalPyJWTError

    @staticmethod
    def encode(payload: dict, secret: str, algorithm: str = "HS256") -> str:
        if algorithm != "HS256":
            raise LocalPyJWTError("Unsupported algorithm")

        # Manual JWT build lets app run even if PyJWT pkg is missing.
        header = {"typ": "JWT", "alg": "HS256"}
        header_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        payload_b64 = b64url_encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")
        signature = hmac.new(
            secret.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        signature_b64 = b64url_encode(signature)
        return f"{header_b64}.{payload_b64}.{signature_b64}"

    @staticmethod
    def decode(token: str, secret: str, algorithms=None, options=None) -> dict:
        allowed_algorithms = algorithms or ["HS256"]
        if "HS256" not in allowed_algorithms:
            raise LocalPyJWTError("Unsupported algorithm")

        # Basic decode flow: split, verify sig, then validate req claims.
        parts = token.split(".")
        if len(parts) != 3:
            raise LocalPyJWTError("Invalid token format")

        header_b64, payload_b64, signature_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")
        expected_signature = hmac.new(
            secret.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        try:
            provided_signature = b64url_decode(signature_b64)
        except (binascii.Error, ValueError) as exc:
            raise LocalPyJWTError("Invalid signature encoding") from exc

        if not hmac.compare_digest(expected_signature, provided_signature):
            raise LocalPyJWTError("Invalid signature")

        try:
            payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
        except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
            raise LocalPyJWTError("Invalid payload encoding") from exc

        required_claims = (options or {}).get("require", [])
        for claim in required_claims:
            if claim not in payload:
                raise LocalPyJWTError(f"Missing claim: {claim}")

        exp = payload.get("exp")
        if exp is not None:
            try:
                if int(exp) < int(datetime.now(timezone.utc).timestamp()):
                    raise LocalPyJWTError("Token expired")
            except (ValueError, TypeError) as exc:
                raise LocalPyJWTError("Invalid exp claim") from exc

        return payload


try:
    import jwt as pyjwt

    jwt = pyjwt
except ModuleNotFoundError:
    jwt = LocalJWT()


# Centralized paths keep the file-based storage tidy + predictable.
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
LOGS_DIR = BASE_DIR / "logs"
STORAGE_DIR = DATA_DIR / "storage"
USERS_FILE = DATA_DIR / "users.json"
SESSIONS_FILE = DATA_DIR / "sessions.json"
DOCUMENTS_FILE = DATA_DIR / "documents.json"
AUDIT_FILE = DATA_DIR / "audit_trail.json"
SECURITY_LOG_FILE = LOGS_DIR / "security.log"
ACCESS_LOG_FILE = LOGS_DIR / "access.log"
ENCRYPTION_KEY_FILE = DATA_DIR / "encryption.key"
JWT_SECRET_FILE = DATA_DIR / "jwt_secret.key"
SECURITY_CONFIG_FILE = DATA_DIR / "security_config.json"

DATA_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)
STORAGE_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTENSIONS = {"pdf", "txt", "doc", "docx", "png", "jpg", "jpeg"}
ALLOWED_MIME_TYPES = {
    "application/pdf",
    "text/plain",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "image/png",
    "image/jpeg",
}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
LOCKOUT_ATTEMPTS = 5
LOCKOUT_DURATION = timedelta(minutes=15)
LOGIN_RATE_LIMIT_MAX = 10
LOGIN_RATE_LIMIT_WINDOW = timedelta(minutes=1)
SESSION_DURATION = timedelta(hours=8)
JWT_ALGORITHM = "HS256"

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
DOC_TITLE_RE = re.compile(r"^[A-Za-z0-9 _.,()\-]{1,120}$")

JSON_DEFAULTS = {
    USERS_FILE: {"users": []},
    SESSIONS_FILE: {"sessions": []},
    DOCUMENTS_FILE: {"documents": []},
    AUDIT_FILE: {"events": []},
    SECURITY_CONFIG_FILE: {
        "force_secure_cookies": os.getenv("FORCE_SECURE_COOKIES", "false").lower() == "true",
        "enforce_https": os.getenv("ENFORCE_HTTPS", "false").lower() == "true",
        "updated_at": None,
        "updated_by": None,
    },
}

FILE_LOCK = threading.Lock()
LOGIN_RATE_LIMIT_STATE = {}


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
# Runtime cfg can be toggled from env or admin panel settings.
app.config["FORCE_SECURE_COOKIES"] = (
    os.getenv("FORCE_SECURE_COOKIES", "false").lower() == "true"
)
app.config["ENFORCE_HTTPS"] = os.getenv("ENFORCE_HTTPS", "false").lower() == "true"
app.secret_key = os.getenv("FLASK_SECRET_KEY", secrets.token_hex(32))


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def from_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    candidate = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def atomic_write_json(path: Path, data: dict) -> None:
    # Write tmp file first, then rename so writes stay atomic.
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp_path, path)


def read_json(path: Path, default_data: dict) -> dict:
    # If JSON is missing/corrupt, self-heal to known defaults.
    with FILE_LOCK:
        if not path.exists():
            atomic_write_json(path, default_data)
            return json.loads(json.dumps(default_data))
        with path.open("r", encoding="utf-8") as fh:
            try:
                data = json.load(fh)
            except json.JSONDecodeError:
                data = json.loads(json.dumps(default_data))
                atomic_write_json(path, data)
        return data


def write_json(path: Path, data: dict) -> None:
    with FILE_LOCK:
        atomic_write_json(path, data)


def load_security_config() -> dict:
    return read_json(SECURITY_CONFIG_FILE, JSON_DEFAULTS[SECURITY_CONFIG_FILE])


def save_security_config(config: dict) -> None:
    write_json(SECURITY_CONFIG_FILE, config)


def apply_security_config(config: dict) -> None:
    # Keep app cfg synced w/ persisted security config.
    app.config["FORCE_SECURE_COOKIES"] = bool(config.get("force_secure_cookies", False))
    app.config["ENFORCE_HTTPS"] = bool(config.get("enforce_https", False))


class SecurityLogger:
    def __init__(self, log_file: Path = SECURITY_LOG_FILE):
        self.logger = logging.getLogger("security_logger")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        if not self.logger.handlers:
            handler = logging.FileHandler(log_file)
            formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)

    def log_event(self, event_type, user_id, details, severity="INFO"):
        # req context data helps with incident triage later.
        ip_address = request.remote_addr if has_request_context() else None
        user_agent = request.headers.get("User-Agent") if has_request_context() else None
        log_entry = {
            "timestamp": to_iso(utcnow()),
            "event_type": event_type,
            "user_id": user_id,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "details": details,
            "severity": severity,
        }
        message = json.dumps(log_entry)
        if severity == "CRITICAL":
            self.logger.critical(message)
        elif severity == "ERROR":
            self.logger.error(message)
        elif severity == "WARNING":
            self.logger.warning(message)
        else:
            self.logger.info(message)


security_log = SecurityLogger()
access_logger = logging.getLogger("access_logger")
access_logger.setLevel(logging.INFO)
access_logger.propagate = False
if not access_logger.handlers:
    access_handler = logging.FileHandler(ACCESS_LOG_FILE)
    access_handler.setFormatter(logging.Formatter("%(asctime)s - %(message)s"))
    access_logger.addHandler(access_handler)


def ensure_storage_layout() -> None:
    DATA_DIR.mkdir(exist_ok=True)
    LOGS_DIR.mkdir(exist_ok=True)
    STORAGE_DIR.mkdir(exist_ok=True)

    for path, default_data in JSON_DEFAULTS.items():
        if not path.exists():
            atomic_write_json(path, default_data)

    if not ENCRYPTION_KEY_FILE.exists():
        ENCRYPTION_KEY_FILE.write_bytes(Fernet.generate_key())

    if not JWT_SECRET_FILE.exists():
        JWT_SECRET_FILE.write_text(secrets.token_hex(32), encoding="utf-8")

    SECURITY_LOG_FILE.touch(exist_ok=True)
    ACCESS_LOG_FILE.touch(exist_ok=True)


def get_fernet() -> Fernet:
    return Fernet(ENCRYPTION_KEY_FILE.read_bytes())


def get_jwt_secret() -> str:
    return JWT_SECRET_FILE.read_text(encoding="utf-8").strip()


def append_audit_event(event_type, user_id, details=None, document_id=None, severity="INFO"):
    # Audit trail is append-only style so we keep a verifiable history.
    payload = read_json(AUDIT_FILE, JSON_DEFAULTS[AUDIT_FILE])
    entry = {
        "id": uuid.uuid4().hex,
        "timestamp": to_iso(utcnow()),
        "event_type": event_type,
        "user_id": user_id,
        "document_id": document_id,
        "ip_address": request.remote_addr,
        "user_agent": request.headers.get("User-Agent"),
        "details": details or {},
        "severity": severity,
    }
    payload["events"].append(entry)
    if len(payload["events"]) > 10000:
        payload["events"] = payload["events"][-10000:]
    write_json(AUDIT_FILE, payload)


def log_access_event(user_id, action, resource, details=None):
    # Separate access log keeps CRUD activity easy to filter.
    entry = {
        "timestamp": to_iso(utcnow()),
        "user_id": user_id,
        "action": action,
        "resource": resource,
        "ip_address": request.remote_addr,
        "details": details or {},
    }
    access_logger.info(json.dumps(entry))


# ---------- User Management ----------
def load_users_payload() -> dict:
    return read_json(USERS_FILE, JSON_DEFAULTS[USERS_FILE])


def save_users_payload(data: dict) -> None:
    write_json(USERS_FILE, data)


def find_user_by_username(username: str) -> dict | None:
    users = load_users_payload()["users"]
    target = username.lower()
    return next((u for u in users if u["username"].lower() == target), None)


def find_user_by_email(email: str) -> dict | None:
    users = load_users_payload()["users"]
    target = email.lower()
    return next((u for u in users if u["email"].lower() == target), None)


def find_user_by_id(user_id: str) -> dict | None:
    users = load_users_payload()["users"]
    return next((u for u in users if u["id"] == user_id), None)


def username_for(user_id: str) -> str:
    user = find_user_by_id(user_id)
    return user["username"] if user else "Unknown"


def validate_password_complexity(password: str) -> list[str]:
    errors = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include at least 1 uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include at least 1 lowercase letter.")
    if not re.search(r"[0-9]", password):
        errors.append("Password must include at least 1 number.")
    if not re.search(r"[!@#$%^&*]", password):
        errors.append("Password must include at least 1 special character (!@#$%^&*).")
    return errors


def validate_registration_form(form: dict) -> list[str]:
    # Whitelist checks first; reject anything outside known-good formats.
    errors = []
    username = (form.get("username") or "").strip()
    email = (form.get("email") or "").strip()
    password = form.get("password") or ""
    confirm_password = form.get("confirm_password") or ""

    if not USERNAME_RE.fullmatch(username):
        errors.append("Username must be 3-20 characters (letters, numbers, underscore only).")

    if not EMAIL_RE.fullmatch(email):
        errors.append("Enter a valid email address.")

    if len(email) > 254:
        errors.append("Email is too long.")

    errors.extend(validate_password_complexity(password))

    if password != confirm_password:
        errors.append("Password confirmation does not match.")

    if find_user_by_username(username):
        errors.append("Username is already in use.")

    if find_user_by_email(email):
        errors.append("Email is already in use.")

    return errors


def validate_password_change_form(new_password: str, confirm_password: str) -> list[str]:
    errors = []
    if len(new_password) > 256:
        errors.append("New password exceeds maximum length.")
    errors.extend(validate_password_complexity(new_password))
    if new_password != confirm_password:
        errors.append("Password confirmation does not match.")
    return errors


def is_account_locked(user: dict) -> bool:
    lockout_until = from_iso(user.get("lockout_until"))
    return bool(lockout_until and lockout_until > utcnow())


def update_failed_login(user: dict) -> None:
    # Lock acct after repeated fails in the lockout window.
    now = utcnow()
    last_failed = from_iso(user.get("last_failed_login_at"))
    attempts = user.get("failed_login_attempts", 0)

    if not last_failed or (now - last_failed) > LOCKOUT_DURATION:
        attempts = 1
    else:
        attempts += 1

    user["failed_login_attempts"] = attempts
    user["last_failed_login_at"] = to_iso(now)

    if attempts >= LOCKOUT_ATTEMPTS:
        user["lockout_until"] = to_iso(now + LOCKOUT_DURATION)
        user["failed_login_attempts"] = 0
        security_log.log_event(
            "ACCOUNT_LOCKED",
            user_id=user["id"],
            details={"reason": "5 failed login attempts"},
            severity="ERROR",
        )
        append_audit_event(
            "ACCOUNT_LOCKED",
            user_id=user["id"],
            details={"reason": "5 failed login attempts"},
            severity="ERROR",
        )


def reset_login_failures(user: dict) -> None:
    user["failed_login_attempts"] = 0
    user["last_failed_login_at"] = None
    user["lockout_until"] = None


# ---------- Session Management ----------
def load_sessions_payload() -> dict:
    return read_json(SESSIONS_FILE, JSON_DEFAULTS[SESSIONS_FILE])


def save_sessions_payload(data: dict) -> None:
    write_json(SESSIONS_FILE, data)


def prune_expired_sessions() -> None:
    payload = load_sessions_payload()
    now = utcnow()
    payload["sessions"] = [
        s for s in payload["sessions"] if (from_iso(s.get("expires_at")) or now) > now
    ]
    save_sessions_payload(payload)


def create_session(user: dict) -> tuple[str, dict]:
    # JTI lets us revoke this sess server-side at any time.
    now = utcnow()
    expires_at = now + SESSION_DURATION
    jti = uuid.uuid4().hex

    token_payload = {
        "sub": user["id"],
        "role": user["role"],
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }

    token = jwt.encode(token_payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)

    sessions = load_sessions_payload()
    sessions["sessions"] = [
        s for s in sessions["sessions"] if (from_iso(s.get("expires_at")) or now) > now
    ]
    sessions["sessions"].append(
        {
            "session_id": uuid.uuid4().hex,
            "jti": jti,
            "user_id": user["id"],
            "created_at": to_iso(now),
            "expires_at": to_iso(expires_at),
            "ip_address": request.remote_addr,
            "user_agent": request.headers.get("User-Agent"),
        }
    )
    save_sessions_payload(sessions)

    append_audit_event(
        "SESSION_CREATED",
        user_id=user["id"],
        details={"jti": jti},
    )

    security_log.log_event(
        "SESSION_CREATED",
        user_id=user["id"],
        details={"jti": jti},
    )

    return token, token_payload


def remove_session(jti: str | None) -> None:
    if not jti:
        return
    sessions = load_sessions_payload()
    before = len(sessions["sessions"])
    sessions["sessions"] = [s for s in sessions["sessions"] if s.get("jti") != jti]
    if len(sessions["sessions"]) != before:
        save_sessions_payload(sessions)


def remove_user_sessions(user_id: str) -> int:
    sessions = load_sessions_payload()
    before = len(sessions["sessions"])
    sessions["sessions"] = [s for s in sessions["sessions"] if s.get("user_id") != user_id]
    removed = before - len(sessions["sessions"])
    if removed:
        save_sessions_payload(sessions)
    return removed


def get_session_by_jti(jti: str) -> dict | None:
    sessions = load_sessions_payload()["sessions"]
    now = utcnow()
    for session in sessions:
        if session.get("jti") == jti and (from_iso(session.get("expires_at")) or now) > now:
            return session
    return None


def resolve_current_user() -> tuple[dict | None, dict | None]:
    # Missing cookie is normal; just treat req as anonymous.
    token = request.cookies.get("mission_session")
    if not token:
        return None, None

    # We log a short hash only, never the raw token value.
    token_fingerprint = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]

    try:
        payload = jwt.decode(
            token,
            get_jwt_secret(),
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "exp", "jti"]},
        )
    except jwt.PyJWTError as exc:
        security_log.log_event(
            "SUSPICIOUS_ACTIVITY",
            user_id=None,
            details={
                "reason": "Invalid session token",
                "token_fingerprint": token_fingerprint,
                "error": str(exc),
            },
            severity="WARNING",
        )
        append_audit_event(
            "SUSPICIOUS_ACTIVITY",
            user_id=None,
            details={
                "reason": "Invalid session token",
                "token_fingerprint": token_fingerprint,
            },
            severity="WARNING",
        )
        g.clear_invalid_session_cookie = True
        return None, None

    jti = payload.get("jti")
    session = get_session_by_jti(jti)
    if not session:
        security_log.log_event(
            "SUSPICIOUS_ACTIVITY",
            user_id=None,
            details={
                "reason": "Unknown or expired session token",
                "token_fingerprint": token_fingerprint,
                "jti": jti,
            },
            severity="WARNING",
        )
        append_audit_event(
            "SUSPICIOUS_ACTIVITY",
            user_id=None,
            details={"reason": "Unknown or expired session token", "jti": jti},
            severity="WARNING",
        )
        g.clear_invalid_session_cookie = True
        return None, None

    user = find_user_by_id(payload.get("sub"))
    if not user:
        remove_session(jti)
        security_log.log_event(
            "SUSPICIOUS_ACTIVITY",
            user_id=None,
            details={"reason": "Session points to unknown user", "jti": jti},
            severity="WARNING",
        )
        append_audit_event(
            "SUSPICIOUS_ACTIVITY",
            user_id=None,
            details={"reason": "Session points to unknown user", "jti": jti},
            severity="WARNING",
        )
        g.clear_invalid_session_cookie = True
        return None, None

    return user, payload


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not g.current_user:
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapper


def require_app_role(*allowed_roles):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            # App-level authz gate for admin/user/guest protected routes.
            user = g.current_user
            if not user:
                flash("Please sign in to continue.", "warning")
                return redirect(url_for("login"))
            if user.get("role") not in allowed_roles:
                security_log.log_event(
                    "ACCESS_DENIED",
                    user_id=user["id"],
                    details={
                        "resource": request.path,
                        "reason": "Insufficient privileges",
                        "required_roles": list(allowed_roles),
                    },
                    severity="WARNING",
                )
                append_audit_event(
                    "ACCESS_DENIED",
                    user_id=user["id"],
                    details={
                        "resource": request.path,
                        "reason": "Insufficient privileges",
                        "required_roles": list(allowed_roles),
                    },
                    severity="WARNING",
                )
                abort(403)
            return view(*args, **kwargs)

        return wrapper

    return decorator


# ---------- Document & Sharing ----------
def load_documents_payload() -> dict:
    return read_json(DOCUMENTS_FILE, JSON_DEFAULTS[DOCUMENTS_FILE])


def save_documents_payload(data: dict) -> None:
    write_json(DOCUMENTS_FILE, data)


def find_document(doc_id: str) -> dict | None:
    docs = load_documents_payload()["documents"]
    return next((d for d in docs if d["id"] == doc_id), None)


def validate_doc_title(title: str) -> list[str]:
    errors = []
    if not title:
        errors.append("Document title is required.")
    elif not DOC_TITLE_RE.fullmatch(title):
        errors.append(
            "Document title must be 1-120 chars and only include letters, numbers, spaces, and . , ( ) - _"
        )
    return errors


def detect_mime_type(filename: str, uploaded_mime: str | None) -> str | None:
    uploaded_mime = (uploaded_mime or "").lower()
    if uploaded_mime in ALLOWED_MIME_TYPES:
        return uploaded_mime
    guessed, _ = mimetypes.guess_type(filename)
    if guessed in ALLOWED_MIME_TYPES:
        return guessed
    return None


def basic_malware_screen(content: bytes) -> bool:
    signatures = [b"MZ", b"\x7fELF", b"#!/bin"]
    return not any(content.startswith(sig) for sig in signatures)


def validate_upload(file_obj) -> tuple[bool, str, str | None, str | None, bytes | None]:
    # Upload validation is strict: ext + MIME + size + quick malware sig scan.
    if not file_obj or not file_obj.filename:
        return False, "Select a file to upload.", None, None, None

    filename = secure_filename(file_obj.filename)
    if not filename or "." not in filename:
        return False, "Invalid file name.", None, None, None

    extension = filename.rsplit(".", 1)[1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        return False, "File extension is not allowed.", None, None, None

    mime_type = detect_mime_type(filename, file_obj.mimetype)
    if not mime_type:
        return False, "File MIME type is not allowed.", None, None, None

    content = file_obj.read()
    if not content:
        return False, "File cannot be empty.", None, None, None

    if len(content) > MAX_UPLOAD_BYTES:
        return False, f"File exceeds maximum size ({MAX_UPLOAD_BYTES // (1024 * 1024)}MB).", None, None, None

    if not basic_malware_screen(content):
        return False, "File failed malware signature screening.", None, None, None

    return True, "", filename, mime_type, content


def role_for_document(user: dict, document: dict) -> str | None:
    if user.get("role") == "admin":
        return "owner"

    if document.get("owner_user_id") == user.get("id"):
        return "owner"

    for share in document.get("shares", []):
        if share.get("user_id") == user.get("id"):
            return share.get("role")

    return None


def can_view_document(user: dict, document: dict) -> bool:
    return role_for_document(user, document) in {"owner", "editor", "viewer"}


def can_edit_document(user: dict, document: dict) -> bool:
    if user.get("role") == "guest":
        return False
    return role_for_document(user, document) in {"owner", "editor"}


def can_share_document(user: dict, document: dict) -> bool:
    if user.get("role") == "admin":
        return True
    return document.get("owner_user_id") == user.get("id")


def can_delete_document(user: dict, document: dict) -> bool:
    if user.get("role") == "admin":
        return True
    return document.get("owner_user_id") == user.get("id")


def safe_document_file_path(doc_id: str, stored_filename: str) -> Path:
    # Path traversal guard: resolved path must stay in this doc dir.
    doc_dir = (STORAGE_DIR / doc_id).resolve()
    file_path = (doc_dir / stored_filename).resolve()

    if file_path.parent != doc_dir:
        raise ValueError("Path traversal attempt detected")

    return file_path


def secure_delete_file(path: Path) -> None:
    # Best-effort wipe befor delete; helps for local forensics risk.
    if not path.exists() or not path.is_file():
        return
    try:
        file_size = path.stat().st_size
        with path.open("r+b") as fh:
            fh.write(os.urandom(file_size))
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        path.unlink()
    except OSError:
        pass


def secure_delete_document_storage(document: dict) -> None:
    doc_id = document.get("id")
    if not doc_id:
        return
    for version in document.get("versions", []):
        stored_filename = version.get("stored_filename")
        if not stored_filename:
            continue
        try:
            path = safe_document_file_path(doc_id, stored_filename)
            secure_delete_file(path)
        except ValueError:
            continue

    doc_dir = STORAGE_DIR / doc_id
    try:
        if doc_dir.exists() and doc_dir.is_dir() and not any(doc_dir.iterdir()):
            doc_dir.rmdir()
    except OSError:
        pass


def visible_documents_for(user: dict) -> list[dict]:
    docs = load_documents_payload()["documents"]
    visible = []
    for doc in docs:
        access_role = role_for_document(user, doc)
        if access_role:
            visible.append(
                {
                    "id": doc["id"],
                    "title": doc["title"],
                    "owner_user_id": doc["owner_user_id"],
                    "owner_username": username_for(doc["owner_user_id"]),
                    "latest_version": doc.get("latest_version", 0),
                    "updated_at": doc.get("updated_at"),
                    "access_role": access_role,
                }
            )

    visible.sort(key=lambda d: d.get("updated_at") or "", reverse=True)
    return visible


def enforce_login_rate_limit(ip_addr: str) -> bool:
    # Simple in-memory limiter: max reqs per IP in rolling 1-min window.
    now = utcnow()
    attempts = LOGIN_RATE_LIMIT_STATE.get(ip_addr, [])
    attempts = [t for t in attempts if now - t <= LOGIN_RATE_LIMIT_WINDOW]

    if len(attempts) >= LOGIN_RATE_LIMIT_MAX:
        LOGIN_RATE_LIMIT_STATE[ip_addr] = attempts
        return False

    attempts.append(now)
    LOGIN_RATE_LIMIT_STATE[ip_addr] = attempts
    return True


# ---------- Request Hooks ----------
@app.before_request
def before_request_handler():
    # Flag used later in after_request to clear bad sess cookies.
    g.clear_invalid_session_cookie = False

    # HTTPS redirect can be forced, but skip localhost for dev UX.
    if app.config["ENFORCE_HTTPS"]:
        forwarded_proto = request.headers.get("X-Forwarded-Proto", "http").lower()
        request_host = (request.host or "").split(":", 1)[0].lower()
        is_local_host = request_host in {"localhost", "127.0.0.1", "::1"}
        if not is_local_host and not request.is_secure and forwarded_proto != "https":
            secure_url = request.url.replace("http://", "https://", 1)
            return redirect(secure_url, code=301)

    prune_expired_sessions()
    g.current_user, g.current_token_payload = resolve_current_user()


@app.context_processor
def inject_user_context():
    return {
        "current_user": getattr(g, "current_user", None),
    }


@app.after_request
def set_security_headers(response):
    # Content Security Policy
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "  # avoid unsafe-inline in prod env
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )
    # Prevent clickjacking
    response.headers["X-Frame-Options"] = "DENY"
    # Prevent MIME type sniffing
    response.headers["X-Content-Type-Options"] = "nosniff"
    # XSS protection (legacy but still helps old browers)
    response.headers["X-XSS-Protection"] = "1; mode=block"
    # Referrer policy
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # Permissions policy
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    # HSTS (HTTP Strict Transport Security)
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    # no-store helps avoid sensitive page caching.
    response.headers["Cache-Control"] = "no-store"
    if getattr(g, "clear_invalid_session_cookie", False):
        response.delete_cookie("mission_session")
    return response


# ---------- Routes ----------
@app.route("/")
def index():
    if g.current_user:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        # Normalize/sanitize req form fields up front.
        form = {
            "username": request.form.get("username", ""),
            "email": request.form.get("email", ""),
            "password": request.form.get("password", ""),
            "confirm_password": request.form.get("confirm_password", ""),
            "requested_role": request.form.get("role", "user").strip().lower(),
        }

        errors = validate_registration_form(form)

        if errors:
            for err in errors:
                flash(err, "error")
            security_log.log_event(
                "INPUT_VALIDATION_FAILED",
                user_id=None,
                details={"field": "registration", "errors": errors},
                severity="WARNING",
            )
            return render_template("register.html", form_data=form)

        payload = load_users_payload()
        users = payload["users"]

        # First account becomes admin so system always has an owner.
        assigned_role = "admin" if not users else form["requested_role"]
        if assigned_role not in {"admin", "user", "guest"}:
            assigned_role = "user"

        if assigned_role == "admin" and users:
            assigned_role = "user"

        password_hash = bcrypt.hashpw(
            form["password"].encode("utf-8"), bcrypt.gensalt(rounds=12)
        ).decode("utf-8")

        user_record = {
            "id": uuid.uuid4().hex,
            "username": form["username"].strip(),
            "email": form["email"].strip().lower(),
            "password_hash": password_hash,
            "role": assigned_role,
            "created_at": to_iso(utcnow()),
            "last_login_at": None,
            "failed_login_attempts": 0,
            "last_failed_login_at": None,
            "lockout_until": None,
        }

        users.append(user_record)
        save_users_payload(payload)

        security_log.log_event(
            "USER_REGISTERED",
            user_id=user_record["id"],
            details={"username": user_record["username"], "role": assigned_role},
        )
        append_audit_event(
            "USER_REGISTERED",
            user_id=user_record["id"],
            details={"username": user_record["username"], "role": assigned_role},
        )

        if assigned_role == "admin":
            flash("Registration successful. You were assigned Admin role as the first user.", "success")
        else:
            flash("Registration successful. Please sign in.", "success")

        return redirect(url_for("login"))

    return render_template("register.html", form_data={})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        # Keep raw form parsing tiny and explicit for easier audits.
        username_or_email = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ip_addr = request.remote_addr or "unknown"

        if len(username_or_email) > 254 or len(password) > 256:
            flash("Invalid input length.", "error")
            security_log.log_event(
                "INPUT_VALIDATION_FAILED",
                user_id=None,
                details={"field": "login", "reason": "Length violation"},
                severity="WARNING",
            )
            return render_template("login.html")

        if not enforce_login_rate_limit(ip_addr):
            # Rapid login bursts are treated as suspicious activity.
            flash("Too many login attempts from this IP. Please wait a minute.", "error")
            security_log.log_event(
                "SUSPICIOUS_ACTIVITY",
                user_id=None,
                details={"reason": "Rate limit exceeded", "ip": ip_addr},
                severity="WARNING",
            )
            append_audit_event(
                "RATE_LIMITED_LOGIN",
                user_id=None,
                details={"ip": ip_addr},
                severity="WARNING",
            )
            return render_template("login.html"), 429

        user = find_user_by_username(username_or_email) or find_user_by_email(username_or_email)

        if user and is_account_locked(user):
            security_log.log_event(
                "LOGIN_FAILED",
                user_id=user["id"],
                details={"username": username_or_email, "reason": "Account locked"},
                severity="WARNING",
            )
            flash("Account is locked due to repeated failed logins. Try again later.", "error")
            return render_template("login.html")

        valid = bool(
            user
            and bcrypt.checkpw(password.encode("utf-8"), user["password_hash"].encode("utf-8"))
        )

        users_payload = load_users_payload()
        if not valid:
            if user:
                record = next((u for u in users_payload["users"] if u["id"] == user["id"]), None)
                if record:
                    update_failed_login(record)
                    save_users_payload(users_payload)

            security_log.log_event(
                "LOGIN_FAILED",
                user_id=user["id"] if user else None,
                details={"username": username_or_email, "reason": "Invalid credentials"},
                severity="WARNING",
            )
            append_audit_event(
                "LOGIN_FAILED",
                user_id=user["id"] if user else None,
                details={"username": username_or_email, "reason": "Invalid credentials"},
                severity="WARNING",
            )
            flash("Invalid username/email or password.", "error")
            return render_template("login.html")

        record = next((u for u in users_payload["users"] if u["id"] == user["id"]), None)
        if record:
            reset_login_failures(record)
            record["last_login_at"] = to_iso(utcnow())
            save_users_payload(users_payload)
            user = record

        token, _payload = create_session(user)  # keep payload avail for future auth telemetry.

        security_log.log_event(
            "LOGIN_SUCCESS",
            user_id=user["id"],
            details={"username": user["username"]},
        )
        append_audit_event(
            "LOGIN_SUCCESS",
            user_id=user["id"],
            details={"username": user["username"]},
        )

        response = make_response(redirect(url_for("dashboard")))
        # secure=True can be forced by cfg even when proxied HTTP in dev.
        secure_cookie = app.config["FORCE_SECURE_COOKIES"] or request.is_secure
        response.set_cookie(
            "mission_session",
            token,
            httponly=True,
            secure=secure_cookie,
            samesite="Strict",
            max_age=int(SESSION_DURATION.total_seconds()),
        )
        return response

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    user = g.current_user
    jti = (g.current_token_payload or {}).get("jti")
    remove_session(jti)

    security_log.log_event(
        "SESSION_DESTROYED",
        user_id=user["id"],
        details={"jti": jti},
    )
    append_audit_event(
        "SESSION_DESTROYED",
        user_id=user["id"],
        details={"jti": jti},
    )

    response = make_response(redirect(url_for("login")))
    response.delete_cookie("mission_session")
    flash("Logged out.", "success")
    return response


@app.route("/account/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    user = g.current_user

    if request.method == "POST":
        # Validate lengths + complexity befor touching stored creds.
        current_password = request.form.get("current_password") or ""
        new_password = request.form.get("new_password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        errors = []
        if len(current_password) > 256:
            errors.append("Current password exceeds maximum length.")
        errors.extend(validate_password_change_form(new_password, confirm_password))

        if errors:
            for err in errors:
                flash(err, "error")
            security_log.log_event(
                "INPUT_VALIDATION_FAILED",
                user_id=user["id"],
                details={"field": "change_password", "errors": errors},
                severity="WARNING",
            )
            append_audit_event(
                "INPUT_VALIDATION_FAILED",
                user_id=user["id"],
                details={"field": "change_password", "errors": errors},
                severity="WARNING",
            )
            return render_template("change_password.html")

        users_payload = load_users_payload()
        record = next((u for u in users_payload["users"] if u["id"] == user["id"]), None)
        if not record:
            abort(404)

        if not bcrypt.checkpw(
            current_password.encode("utf-8"), record["password_hash"].encode("utf-8")
        ):
            security_log.log_event(
                "PASSWORD_CHANGE_FAILED",
                user_id=user["id"],
                details={"reason": "Current password mismatch"},
                severity="WARNING",
            )
            append_audit_event(
                "PASSWORD_CHANGE_FAILED",
                user_id=user["id"],
                details={"reason": "Current password mismatch"},
                severity="WARNING",
            )
            flash("Current password is incorrect.", "error")
            return render_template("change_password.html")

        if bcrypt.checkpw(new_password.encode("utf-8"), record["password_hash"].encode("utf-8")):
            flash("New password must be different from current password.", "error")
            return render_template("change_password.html")

        record["password_hash"] = bcrypt.hashpw(
            new_password.encode("utf-8"), bcrypt.gensalt(rounds=12)
        ).decode("utf-8")
        record["updated_at"] = to_iso(utcnow())
        save_users_payload(users_payload)

        revoked_count = remove_user_sessions(user["id"])
        token, _payload = create_session(record)

        security_log.log_event(
            "PASSWORD_CHANGED",
            user_id=user["id"],
            details={"revoked_sessions": revoked_count},
        )
        append_audit_event(
            "PASSWORD_CHANGED",
            user_id=user["id"],
            details={"revoked_sessions": revoked_count},
        )

        response = make_response(redirect(url_for("dashboard")))
        secure_cookie = app.config["FORCE_SECURE_COOKIES"] or request.is_secure
        response.set_cookie(
            "mission_session",
            token,
            httponly=True,
            secure=secure_cookie,
            samesite="Strict",
            max_age=int(SESSION_DURATION.total_seconds()),
        )
        flash("Password updated successfully.", "success")
        return response

    return render_template("change_password.html")


@app.route("/dashboard")
@login_required
def dashboard():
    user = g.current_user
    documents = visible_documents_for(user)

    log_access_event(user["id"], "READ", "dashboard", {"document_count": len(documents)})
    append_audit_event(
        "DATA_ACCESS",
        user_id=user["id"],
        details={"resource": "dashboard", "action": "read"},
    )

    return render_template("dashboard.html", documents=documents)


@app.route("/documents/upload", methods=["GET", "POST"])
@login_required
def upload_document():
    user = g.current_user
    if user["role"] == "guest":
        security_log.log_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            details={"resource": "/documents/upload", "reason": "Guest cannot upload"},
            severity="WARNING",
        )
        append_audit_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            details={"resource": "/documents/upload", "reason": "Guest cannot upload"},
            severity="WARNING",
        )
        abort(403)

    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        errors = validate_doc_title(title)

        ok, upload_error, safe_name, mime_type, content = validate_upload(request.files.get("document"))
        if not ok:
            errors.append(upload_error)

        if errors:
            for err in errors:
                flash(err, "error")
            security_log.log_event(
                "INPUT_VALIDATION_FAILED",
                user_id=user["id"],
                details={"field": "document_upload", "errors": errors},
                severity="WARNING",
            )
            return render_template("upload.html")

        doc_id = uuid.uuid4().hex
        version_number = 1
        stored_filename = f"{uuid.uuid4().hex}.bin"

        doc_dir = STORAGE_DIR / doc_id
        doc_dir.mkdir(parents=True, exist_ok=True)

        # Encrypt at rest before writing any bytes to disk.
        encrypted_bytes = get_fernet().encrypt(content)
        file_path = safe_document_file_path(doc_id, stored_filename)
        file_path.write_bytes(encrypted_bytes)

        now = to_iso(utcnow())
        doc_entry = {
            "id": doc_id,
            "title": title,
            "owner_user_id": user["id"],
            "created_at": now,
            "updated_at": now,
            "latest_version": version_number,
            "shares": [],
            "versions": [
                {
                    "version": version_number,
                    "stored_filename": stored_filename,
                    "original_filename": safe_name,
                    "mime_type": mime_type,
                    "size_bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "uploaded_by": user["id"],
                    "uploaded_at": now,
                }
            ],
        }

        docs_payload = load_documents_payload()
        docs_payload["documents"].append(doc_entry)
        save_documents_payload(docs_payload)

        security_log.log_event(
            "DATA_ACCESS",
            user_id=user["id"],
            details={"resource": f"document/{doc_id}", "action": "create"},
        )
        log_access_event(
            user["id"],
            "CREATE",
            f"document/{doc_id}",
            {"title": title, "version": version_number},
        )
        append_audit_event(
            "DOCUMENT_CREATED",
            user_id=user["id"],
            document_id=doc_id,
            details={"title": title, "version": version_number},
        )

        flash("Encrypted document uploaded successfully.", "success")
        return redirect(url_for("document_detail", doc_id=doc_id))

    return render_template("upload.html")


@app.route("/documents/<doc_id>")
@login_required
def document_detail(doc_id):
    user = g.current_user
    document = find_document(doc_id)
    if not document:
        abort(404)

    if not can_view_document(user, document):
        security_log.log_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            details={"resource": f"/documents/{doc_id}", "reason": "No document access"},
            severity="WARNING",
        )
        append_audit_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            document_id=doc_id,
            details={"resource": f"/documents/{doc_id}", "reason": "No document access"},
            severity="WARNING",
        )
        abort(403)

    versions = sorted(document.get("versions", []), key=lambda v: v.get("version", 0), reverse=True)
    # Resolve uploader names once so templates stay dumb/simple.
    for version in versions:
        version["uploaded_by_name"] = username_for(version.get("uploaded_by"))

    shares = []
    for share in document.get("shares", []):
        shares.append(
            {
                "username": username_for(share.get("user_id")),
                "role": share.get("role"),
                "shared_at": share.get("shared_at"),
                "shared_by": username_for(share.get("shared_by")),
            }
        )

    log_access_event(user["id"], "READ", f"document/{doc_id}")
    append_audit_event(
        "DATA_ACCESS",
        user_id=user["id"],
        document_id=doc_id,
        details={"resource": f"document/{doc_id}", "action": "read"},
    )

    return render_template(
        "document_detail.html",
        document=document,
        versions=versions,
        shares=shares,
        current_doc_role=role_for_document(user, document),
        can_upload=can_edit_document(user, document),
        can_share=can_share_document(user, document),
        can_delete=can_delete_document(user, document),
        owner_username=username_for(document["owner_user_id"]),
    )


@app.route("/documents/<doc_id>/download/<int:version>")
@login_required
def download_document_version(doc_id, version):
    user = g.current_user
    document = find_document(doc_id)
    if not document:
        abort(404)

    if not can_view_document(user, document):
        security_log.log_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            details={"resource": f"/documents/{doc_id}/download/{version}", "reason": "No document access"},
            severity="WARNING",
        )
        append_audit_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            document_id=doc_id,
            details={"resource": f"download/{doc_id}/{version}", "reason": "No document access"},
            severity="WARNING",
        )
        abort(403)

    version_entry = next(
        (v for v in document.get("versions", []) if int(v.get("version", -1)) == int(version)),
        None,
    )
    if not version_entry:
        abort(404)

    try:
        # Decrypt only in-memory; plaintext is never persisted to storage.
        path = safe_document_file_path(doc_id, version_entry["stored_filename"])
        encrypted_content = path.read_bytes()
        decrypted_content = get_fernet().decrypt(encrypted_content)
    except (FileNotFoundError, InvalidToken, ValueError):
        abort(500)

    security_log.log_event(
        "DATA_ACCESS",
        user_id=user["id"],
        details={"resource": f"document/{doc_id}", "action": "download", "version": version},
    )
    log_access_event(
        user["id"],
        "DOWNLOAD",
        f"document/{doc_id}",
        {"version": version},
    )
    append_audit_event(
        "DATA_ACCESS",
        user_id=user["id"],
        document_id=doc_id,
        details={"resource": f"document/{doc_id}", "action": "download", "version": version},
    )

    return send_file(
        BytesIO(decrypted_content),
        as_attachment=True,
        download_name=version_entry["original_filename"],
        mimetype=version_entry["mime_type"],
    )


@app.route("/documents/<doc_id>/upload-version", methods=["POST"])
@login_required
def upload_new_version(doc_id):
    user = g.current_user
    document = find_document(doc_id)
    if not document:
        abort(404)

    if not can_edit_document(user, document):
        security_log.log_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            details={"resource": f"/documents/{doc_id}/upload-version", "reason": "Edit not allowed"},
            severity="WARNING",
        )
        append_audit_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            document_id=doc_id,
            details={"resource": f"document/{doc_id}", "reason": "Edit not allowed"},
            severity="WARNING",
        )
        abort(403)

    ok, upload_error, safe_name, mime_type, content = validate_upload(request.files.get("document"))
    if not ok:
        security_log.log_event(
            "INPUT_VALIDATION_FAILED",
            user_id=user["id"],
            details={"field": "upload_new_version", "errors": [upload_error]},
            severity="WARNING",
        )
        append_audit_event(
            "INPUT_VALIDATION_FAILED",
            user_id=user["id"],
            document_id=doc_id,
            details={"field": "upload_new_version", "errors": [upload_error]},
            severity="WARNING",
        )
        flash(upload_error, "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    docs_payload = load_documents_payload()
    target_doc = next((d for d in docs_payload["documents"] if d["id"] == doc_id), None)
    if not target_doc:
        abort(404)

    next_version = int(target_doc.get("latest_version", 0)) + 1
    stored_filename = f"{uuid.uuid4().hex}.bin"
    # Same at-rest enc flow as initial upload.
    encrypted_bytes = get_fernet().encrypt(content)

    path = safe_document_file_path(doc_id, stored_filename)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encrypted_bytes)

    now = to_iso(utcnow())
    version_entry = {
        "version": next_version,
        "stored_filename": stored_filename,
        "original_filename": safe_name,
        "mime_type": mime_type,
        "size_bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "uploaded_by": user["id"],
        "uploaded_at": now,
    }

    target_doc.setdefault("versions", []).append(version_entry)
    target_doc["latest_version"] = next_version
    target_doc["updated_at"] = now
    save_documents_payload(docs_payload)

    security_log.log_event(
        "DATA_ACCESS",
        user_id=user["id"],
        details={"resource": f"document/{doc_id}", "action": "update", "version": next_version},
    )
    log_access_event(
        user["id"],
        "UPDATE",
        f"document/{doc_id}",
        {"version": next_version},
    )
    append_audit_event(
        "DOCUMENT_VERSION_UPLOADED",
        user_id=user["id"],
        document_id=doc_id,
        details={"version": next_version, "filename": safe_name},
    )

    flash(f"Version {next_version} uploaded successfully.", "success")
    return redirect(url_for("document_detail", doc_id=doc_id))


@app.route("/documents/<doc_id>/share", methods=["POST"])
@login_required
def share_document(doc_id):
    user = g.current_user
    document = find_document(doc_id)
    if not document:
        abort(404)

    if not can_share_document(user, document):
        security_log.log_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            details={"resource": f"/documents/{doc_id}/share", "reason": "Share not allowed"},
            severity="WARNING",
        )
        append_audit_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            document_id=doc_id,
            details={"resource": f"document/{doc_id}/share", "reason": "Share not allowed"},
            severity="WARNING",
        )
        abort(403)

    target_username = (request.form.get("username") or "").strip()
    role = (request.form.get("role") or "").strip().lower()

    errors = []
    # Input whitelist: username regex + fixed role enum only.
    if not USERNAME_RE.fullmatch(target_username):
        errors.append("Share username is invalid.")
    if role not in {"editor", "viewer"}:
        errors.append("Share role must be editor or viewer.")

    target_user = find_user_by_username(target_username)
    if not target_user:
        errors.append("Target user was not found.")
    elif target_user["id"] == document["owner_user_id"]:
        errors.append("Owner already has full access.")

    if errors:
        for err in errors:
            flash(err, "error")
        security_log.log_event(
            "INPUT_VALIDATION_FAILED",
            user_id=user["id"],
            details={"field": "document_share", "errors": errors},
            severity="WARNING",
        )
        return redirect(url_for("document_detail", doc_id=doc_id))

    docs_payload = load_documents_payload()
    target_doc = next((d for d in docs_payload["documents"] if d["id"] == doc_id), None)
    if not target_doc:
        abort(404)

    existing = next(
        (s for s in target_doc.get("shares", []) if s.get("user_id") == target_user["id"]),
        None,
    )

    now = to_iso(utcnow())
    if existing:
        existing["role"] = role
        existing["shared_at"] = now
        existing["shared_by"] = user["id"]
    else:
        target_doc.setdefault("shares", []).append(
            {
                "user_id": target_user["id"],
                "role": role,
                "shared_at": now,
                "shared_by": user["id"],
            }
        )

    target_doc["updated_at"] = now
    save_documents_payload(docs_payload)

    security_log.log_event(
        "DATA_ACCESS",
        user_id=user["id"],
        details={
            "resource": f"document/{doc_id}",
            "action": "share",
            "target_user": target_username,
            "role": role,
        },
    )
    log_access_event(
        user["id"],
        "SHARE",
        f"document/{doc_id}",
        {"target_user": target_username, "role": role},
    )
    append_audit_event(
        "DOCUMENT_SHARED",
        user_id=user["id"],
        document_id=doc_id,
        details={"target_user": target_username, "role": role},
    )

    flash(f"Document shared with {target_username} as {role}.", "success")
    return redirect(url_for("document_detail", doc_id=doc_id))


@app.route("/documents/<doc_id>/delete", methods=["POST"])
@login_required
def delete_document(doc_id):
    user = g.current_user
    document = find_document(doc_id)
    if not document:
        abort(404)

    if not can_delete_document(user, document):
        security_log.log_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            details={"resource": f"/documents/{doc_id}/delete", "reason": "Delete not allowed"},
            severity="WARNING",
        )
        append_audit_event(
            "ACCESS_DENIED",
            user_id=user["id"],
            document_id=doc_id,
            details={"resource": f"/documents/{doc_id}/delete", "reason": "Delete not allowed"},
            severity="WARNING",
        )
        abort(403)

    docs_payload = load_documents_payload()
    target_index = next(
        (idx for idx, item in enumerate(docs_payload["documents"]) if item.get("id") == doc_id),
        None,
    )
    if target_index is None:
        abort(404)

    target_doc = docs_payload["documents"].pop(target_index)
    # Secure-delete tries to overwrite bytes, then removes file path.
    secure_delete_document_storage(target_doc)
    save_documents_payload(docs_payload)

    security_log.log_event(
        "DATA_ACCESS",
        user_id=user["id"],
        details={"resource": f"document/{doc_id}", "action": "delete"},
    )
    log_access_event(user["id"], "DELETE", f"document/{doc_id}")
    append_audit_event(
        "DATA_ACCESS",
        user_id=user["id"],
        document_id=doc_id,
        details={"resource": f"document/{doc_id}", "action": "delete"},
    )
    append_audit_event(
        "DOCUMENT_DELETED",
        user_id=user["id"],
        document_id=doc_id,
        details={"title": target_doc.get("title")},
    )

    flash("Document deleted and encrypted files securely erased.", "success")
    return redirect(url_for("dashboard"))


@app.route("/admin/users")
@login_required
@require_app_role("admin")
def admin_users():
    users = load_users_payload()["users"]
    return render_template("admin_users.html", users=users)


@app.route("/admin/security-config", methods=["GET", "POST"])
@login_required
@require_app_role("admin")
def admin_security_config():
    user = g.current_user
    current_config = load_security_config()

    if request.method == "POST":
        # Admin can toggle runtime sec settings without code changes.
        updated_config = {
            "force_secure_cookies": request.form.get("force_secure_cookies") == "on",
            "enforce_https": request.form.get("enforce_https") == "on",
            "updated_at": to_iso(utcnow()),
            "updated_by": user["id"],
        }

        changed = {
            key: {
                "old": current_config.get(key),
                "new": updated_config.get(key),
            }
            for key in ("force_secure_cookies", "enforce_https")
            if current_config.get(key) != updated_config.get(key)
        }

        if changed:
            save_security_config(updated_config)
            apply_security_config(updated_config)
            security_log.log_event(
                "SECURITY_CONFIG_CHANGED",
                user_id=user["id"],
                details={"changes": changed},
                severity="WARNING",
            )
            append_audit_event(
                "SECURITY_CONFIG_CHANGED",
                user_id=user["id"],
                details={"changes": changed},
                severity="WARNING",
            )
            log_access_event(user["id"], "UPDATE", "admin/security-config", {"changes": changed})
            flash("Security configuration updated.", "success")
        else:
            flash("No configuration changes detected.", "warning")

        return redirect(url_for("admin_security_config"))

    return render_template("admin_security_config.html", config=current_config)


@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message="Access denied."), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, message="Resource not found."), 404


@app.errorhandler(413)
def too_large(_error):
    return render_template("error.html", code=413, message="Uploaded file is too large."), 413


@app.errorhandler(500)
def internal_error(_error):
    return render_template("error.html", code=500, message="An internal error occurred."), 500


ensure_storage_layout()
apply_security_config(load_security_config())
# Log startup-applied cfg so ops can verify boot-time sec state.
security_log.log_event(
    "SECURITY_CONFIG_APPLIED",
    user_id=None,
    details={
        "force_secure_cookies": app.config["FORCE_SECURE_COOKIES"],
        "enforce_https": app.config["ENFORCE_HTTPS"],
    },
)


if __name__ == "__main__":
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=True)
