"""AgribizNetwork local clone with YAML-backed Sign Up and Login authentication.

Runs purely on the Python 3 standard library (with optional PyYAML support if installed).
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import html
import http.cookies
import json
import os
from pathlib import Path
import re
import secrets
from socketserver import ThreadingMixIn
import threading
import time
from typing import Any, Callable
import urllib.parse
from wsgiref.simple_server import WSGIServer, make_server

try:
    import yaml as _pyyaml
except ImportError:  # pragma: no cover - covered via fallback unit tests
    _pyyaml = None  # type: ignore[assignment]

BASE_DIR = Path(__file__).resolve().parent
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
LITESPEED_VARY_SNIPPET = (
    'fetch("/wp-content/plugins/litespeed-cache/guest.vary.php"'
)


class _ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in ("null", "~"):
        return None
    if val == "[]":
        return []
    if val == "{}":
        return {}
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        try:
            return json.loads(val)
        except ValueError:
            return val[1:-1]
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1].replace("''", "'")
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def _dump_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if value == []:
        return "[]"
    return json.dumps(str(value), ensure_ascii=False)


def _split_kv(line: str) -> tuple[str, str]:
    key, raw_val = line.split(":", 1)
    return key.strip(), raw_val.strip()


def load_yaml_fallback(text: str) -> dict[str, Any]:
    """Minimal YAML loader supporting mappings and lists of flat mappings."""
    root: dict[str, Any] = {}
    current_section: str | None = None
    current_item: dict[str, Any] | None = None

    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if indent == 0 and ":" in stripped:
            key, val = _split_kv(stripped)
            current_item = None
            if val == "":
                root[key] = {}
                current_section = key
            else:
                root[key] = _parse_scalar(val)
                current_section = None
            continue

        if current_section is None:
            continue

        if stripped.startswith("- "):
            if not isinstance(root.get(current_section), list):
                root[current_section] = []
            rest = stripped[2:].strip()
            current_item = {}
            root[current_section].append(current_item)
            if ":" in rest:
                k, v = _split_kv(rest)
                current_item[k] = _parse_scalar(v)
            continue

        if ":" in stripped:
            k, v = _split_kv(stripped)
            if current_item is not None and indent >= 4:
                current_item[k] = _parse_scalar(v)
            elif isinstance(root.get(current_section), dict):
                root[current_section][k] = _parse_scalar(v)

    return root


def dump_yaml_fallback(data: dict[str, Any]) -> str:
    """Serialize mappings and lists of flat mappings to clean YAML."""
    lines: list[str] = []
    for key, value in data.items():
        if isinstance(value, dict):
            lines.append(f"{key}:")
            for sub_k, sub_v in value.items():
                lines.append(f"  {sub_k}: {_dump_scalar(sub_v)}")
        elif isinstance(value, list):
            if not value:
                lines.append(f"{key}: []")
                continue
            lines.append(f"{key}:")
            for item in value:
                if isinstance(item, dict) and item:
                    items = list(item.items())
                    first_k, first_v = items[0]
                    lines.append(f"  - {first_k}: {_dump_scalar(first_v)}")
                    for sub_k, sub_v in items[1:]:
                        lines.append(f"    {sub_k}: {_dump_scalar(sub_v)}")
                else:
                    lines.append(f"  - {_dump_scalar(item)}")
        else:
            lines.append(f"{key}: {_dump_scalar(value)}")
    return "\n".join(lines) + "\n"


def load_yaml_text(text: str) -> dict[str, Any]:
    """Parse YAML using PyYAML if installed, otherwise the built-in parser."""
    if _pyyaml is not None:
        loaded = _pyyaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    return load_yaml_fallback(text)


def dump_yaml_text(data: dict[str, Any]) -> str:
    """Dump YAML using PyYAML if installed, otherwise the built-in serializer."""
    if _pyyaml is not None:
        return _pyyaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    return dump_yaml_fallback(data)


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load YAML application configuration and resolve relative paths."""
    path = config_path or Path(os.environ.get("AGRIBIZ_CONFIG", BASE_DIR / "config.yml"))
    cfg = load_yaml_text(path.read_text(encoding="utf-8"))

    root = path.parent
    storage = cfg.setdefault("storage", {})
    for key in ("users_file", "template_file", "secret_file"):
        raw = storage.get(key)
        if raw:
            p = Path(raw)
            storage[key] = str(p if p.is_absolute() else (root / p).resolve())
    return cfg


def load_or_create_secret(secret_file: Path) -> bytes:
    """Return HMAC signing key from env var or persistent secret file."""
    env_secret = os.environ.get("AGRIBIZ_SECRET_KEY")
    if env_secret:
        return env_secret.encode("utf-8")

    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored.encode("utf-8")

    generated = secrets.token_hex(32)
    secret_file.write_text(generated, encoding="utf-8")
    return generated.encode("utf-8")


class YamlUserStore:
    """Thread-safe YAML storage for registered user accounts."""

    def __init__(self, file_path: Path) -> None:
        self.file_path = file_path
        self._lock = threading.Lock()
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.file_path.exists():
            self._write_data({"users": []})

    def _read_data(self) -> dict[str, Any]:
        if not self.file_path.exists():
            return {"users": []}
        data = load_yaml_text(self.file_path.read_text(encoding="utf-8"))
        if not isinstance(data.get("users"), list):
            return {"users": []}
        return data

    def _write_data(self, data: dict[str, Any]) -> None:
        tmp_path = self.file_path.with_suffix(".yml.tmp")
        tmp_path.write_text(dump_yaml_text(data), encoding="utf-8")
        os.replace(tmp_path, self.file_path)

    def list_users(self) -> list[dict[str, Any]]:
        """Return all stored user records."""
        with self._lock:
            return list(self._read_data()["users"])

    def find_by_identifier(self, identifier: str) -> dict[str, Any] | None:
        """Find a user by case-insensitive username or email."""
        needle = identifier.strip().lower()
        if not needle:
            return None
        with self._lock:
            for user in self._read_data()["users"]:
                if (
                    str(user.get("username", "")).lower() == needle
                    or str(user.get("email", "")).lower() == needle
                ):
                    return dict(user)
        return None

    def create_user(
        self,
        *,
        full_name: str,
        username: str,
        email: str,
        password_hash: str,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Persist a new user if username and email are unique."""
        norm_username = username.lower()
        norm_email = email.lower()

        with self._lock:
            data = self._read_data()
            users = data["users"]
            for existing in users:
                if str(existing.get("username", "")).lower() == norm_username:
                    return None, "Username sudah terdaftar."
                if str(existing.get("email", "")).lower() == norm_email:
                    return None, "Email sudah terdaftar."

            record = {
                "id": secrets.token_hex(8),
                "full_name": full_name,
                "username": username,
                "email": norm_email,
                "password_hash": password_hash,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            users.append(record)
            self._write_data(data)
            return dict(record), None


def hash_password(password: str, iterations: int = 200_000) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    parts = encoded.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def create_session_token(username: str, secret: bytes, ttl_seconds: int) -> str:
    """Create an HMAC-SHA256 signed session token."""
    payload = json.dumps(
        {"u": username, "exp": int(time.time()) + ttl_seconds},
        separators=(",", ":"),
    ).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii")
    sig = hmac.new(secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def read_session_token(token: str | None, secret: bytes) -> str | None:
    """Validate an HMAC-SHA256 signed session token and return the username."""
    if not token or "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    expected_sig = hmac.new(secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if int(data.get("exp", 0)) < int(time.time()):
        return None
    return data.get("u")


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    """Strip sensitive fields from a user record before exposing it."""
    return {
        "id": user.get("id"),
        "full_name": user.get("full_name"),
        "username": user.get("username"),
        "email": user.get("email"),
        "created_at": user.get("created_at"),
    }


def build_auth_injection(user: dict[str, Any] | None, notice: str | None = None) -> str:
    """Build CSS, top member bar, and Sign Up / Login modal injected into the site HTML."""
    notice_html = ""
    if notice:
        notice_html = (
            f'<div class="ag-auth-toast" id="agAuthToast">'
            f"{html.escape(notice)}"
            f'<button type="button" onclick="this.parentElement.remove()" aria-label="Tutup">&times;</button>'
            f"</div>"
        )

    if user:
        safe_name = html.escape(str(user.get("full_name") or user.get("username") or "Member"))
        safe_username = html.escape(str(user.get("username") or ""))
        actions_html = (
            f'<span class="ag-auth-user">Halo, <strong>{safe_name}</strong> (@{safe_username})</span>'
            f'<a class="ag-btn ag-btn-outline" href="/dashboard">Dashboard</a>'
            f'<form method="post" action="/logout" style="display:inline;margin:0">'
            f'<button type="submit" class="ag-btn ag-btn-primary">Logout</button>'
            f"</form>"
        )
    else:
        actions_html = (
            '<button type="button" class="ag-btn ag-btn-outline" onclick="agOpenAuth(\'login\')">Login</button>'
            '<button type="button" class="ag-btn ag-btn-primary" onclick="agOpenAuth(\'signup\')">Sign Up</button>'
            '<a class="ag-auth-link" href="/login">Halaman Login</a>'
            '<a class="ag-auth-link" href="/signup">Halaman Sign Up</a>'
        )

    return f"""
<style id="ag-auth-styles">
  .ag-auth-bar {{
    background: #14532d;
    color: #ffffff;
    font-family: "Lato", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-size: 14px;
    padding: 10px 20px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    position: sticky;
    top: 0;
    z-index: 99990;
    box-shadow: 0 2px 8px rgba(0, 0, 0, 0.16);
  }}
  .ag-auth-brand {{
    font-weight: 700;
    letter-spacing: 0.03em;
    color: #dcfce7;
  }}
  .ag-auth-actions {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }}
  .ag-auth-user {{
    color: #f0fdf4;
  }}
  .ag-auth-link {{
    color: #bbf7d0;
    text-decoration: underline;
    font-size: 12px;
  }}
  .ag-btn {{
    border: none;
    border-radius: 6px;
    padding: 7px 15px;
    font-size: 13px;
    font-weight: 700;
    cursor: pointer;
    text-decoration: none;
    display: inline-block;
    line-height: 1.3;
  }}
  .ag-btn-primary {{
    background: #22c55e;
    color: #052e16 !important;
  }}
  .ag-btn-primary:hover {{
    background: #4ade80;
  }}
  .ag-btn-outline {{
    background: transparent;
    color: #ffffff !important;
    border: 1px solid #86efac;
  }}
  .ag-btn-outline:hover {{
    background: rgba(255, 255, 255, 0.12);
  }}
  .ag-auth-toast {{
    position: fixed;
    right: 20px;
    bottom: 20px;
    background: #166534;
    color: #fff;
    padding: 12px 18px;
    border-radius: 8px;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
    z-index: 99999;
    display: flex;
    align-items: center;
    gap: 12px;
    font-family: "Lato", sans-serif;
  }}
  .ag-auth-toast button {{
    background: none;
    border: none;
    color: #fff;
    font-size: 18px;
    cursor: pointer;
  }}
  .ag-modal-backdrop {{
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.6);
    display: none;
    align-items: center;
    justify-content: center;
    z-index: 99998;
    padding: 16px;
  }}
  .ag-modal-backdrop.open {{
    display: flex;
  }}
  .ag-modal-card {{
    background: #ffffff;
    color: #1f2937;
    width: 100%;
    max-width: 420px;
    border-radius: 10px;
    padding: 24px;
    box-shadow: 0 20px 45px rgba(0, 0, 0, 0.3);
    font-family: "Lato", sans-serif;
    position: relative;
  }}
  .ag-modal-close {{
    position: absolute;
    top: 12px;
    right: 14px;
    background: none;
    border: none;
    font-size: 22px;
    cursor: pointer;
    color: #6b7280;
  }}
  .ag-tabs {{
    display: flex;
    gap: 8px;
    margin-bottom: 18px;
    border-bottom: 2px solid #e5e7eb;
    padding-bottom: 10px;
  }}
  .ag-tab-btn {{
    flex: 1;
    padding: 8px 10px;
    border: none;
    border-radius: 6px;
    background: #f3f4f6;
    color: #374151;
    font-weight: 700;
    cursor: pointer;
  }}
  .ag-tab-btn.active {{
    background: #14532d;
    color: #ffffff;
  }}
  .ag-form-group {{
    margin-bottom: 12px;
  }}
  .ag-form-group label {{
    display: block;
    font-size: 13px;
    font-weight: 700;
    margin-bottom: 4px;
    color: #374151;
  }}
  .ag-form-group input {{
    width: 100%;
    box-sizing: border-box;
    padding: 9px 11px;
    border: 1px solid #d1d5db;
    border-radius: 6px;
    font-size: 14px;
  }}
  .ag-form-error {{
    color: #b91c1c;
    background: #fef2f2;
    border: 1px solid #fecaca;
    padding: 8px 10px;
    border-radius: 6px;
    font-size: 13px;
    margin-bottom: 12px;
    display: none;
  }}
  .ag-form-error.visible {{
    display: block;
  }}
</style>
<div class="ag-auth-bar" id="ag-auth-bar">
  <div class="ag-auth-brand">AGRIBIZNETWORK &bull; Member Portal</div>
  <div class="ag-auth-actions">{actions_html}</div>
</div>
{notice_html}
<div class="ag-modal-backdrop" id="agAuthModal" role="dialog" aria-modal="true" aria-labelledby="agAuthTitle">
  <div class="ag-modal-card">
    <button type="button" class="ag-modal-close" onclick="agCloseAuth()" aria-label="Tutup">&times;</button>
    <h2 id="agAuthTitle" style="margin:0 0 12px;font-size:20px;color:#14532d;">Akun AgribizNetwork</h2>
    <div class="ag-tabs">
      <button type="button" class="ag-tab-btn active" id="agTabLogin" onclick="agSwitchAuth('login')">Login</button>
      <button type="button" class="ag-tab-btn" id="agTabSignup" onclick="agSwitchAuth('signup')">Sign Up</button>
    </div>
    <div id="agModalError" class="ag-form-error"></div>

    <form id="agLoginForm" onsubmit="return agSubmitAuth(event, '/api/login')">
      <div class="ag-form-group">
        <label for="agLoginId">Username atau Email</label>
        <input id="agLoginId" name="identifier" type="text" required autocomplete="username" placeholder="contoh: budi atau budi@mail.com">
      </div>
      <div class="ag-form-group">
        <label for="agLoginPass">Password</label>
        <input id="agLoginPass" name="password" type="password" required autocomplete="current-password" placeholder="Masukkan password">
      </div>
      <button type="submit" class="ag-btn ag-btn-primary" style="width:100%;padding:10px;">Masuk (Login)</button>
    </form>

    <form id="agSignupForm" style="display:none" onsubmit="return agSubmitAuth(event, '/api/signup')">
      <div class="ag-form-group">
        <label for="agFullName">Nama Lengkap</label>
        <input id="agFullName" name="full_name" type="text" required placeholder="Nama lengkap Anda">
      </div>
      <div class="ag-form-group">
        <label for="agUsername">Username</label>
        <input id="agUsername" name="username" type="text" required pattern="[A-Za-z0-9_.-]{{3,30}}" placeholder="3-30 karakter huruf/angka">
      </div>
      <div class="ag-form-group">
        <label for="agEmail">Email</label>
        <input id="agEmail" name="email" type="email" required placeholder="nama@email.com">
      </div>
      <div class="ag-form-group">
        <label for="agPassword">Password</label>
        <input id="agPassword" name="password" type="password" required minlength="6" placeholder="Minimal 6 karakter">
      </div>
      <div class="ag-form-group">
        <label for="agConfirmPassword">Konfirmasi Password</label>
        <input id="agConfirmPassword" name="confirm_password" type="password" required minlength="6" placeholder="Ulangi password">
      </div>
      <button type="submit" class="ag-btn ag-btn-primary" style="width:100%;padding:10px;">Daftar (Sign Up)</button>
    </form>
  </div>
</div>
<script>
  function agOpenAuth(mode) {{
    document.getElementById('agAuthModal').classList.add('open');
    agSwitchAuth(mode || 'login');
  }}
  function agCloseAuth() {{
    document.getElementById('agAuthModal').classList.remove('open');
  }}
  function agSwitchAuth(mode) {{
    var isSignup = mode === 'signup';
    document.getElementById('agLoginForm').style.display = isSignup ? 'none' : 'block';
    document.getElementById('agSignupForm').style.display = isSignup ? 'block' : 'none';
    document.getElementById('agTabLogin').classList.toggle('active', !isSignup);
    document.getElementById('agTabSignup').classList.toggle('active', isSignup);
    var err = document.getElementById('agModalError');
    err.classList.remove('visible');
    err.textContent = '';
  }}
  async function agSubmitAuth(event, endpoint) {{
    event.preventDefault();
    var form = event.target;
    var errBox = document.getElementById('agModalError');
    errBox.classList.remove('visible');
    var data = Object.fromEntries(new FormData(form).entries());
    try {{
      var res = await fetch(endpoint, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(data)
      }});
      var body = await res.json();
      if (!res.ok || !body.ok) {{
        errBox.textContent = body.error || 'Terjadi kesalahan.';
        errBox.classList.add('visible');
        return false;
      }}
      window.location.href = '/dashboard';
    }} catch (e) {{
      errBox.textContent = 'Gagal terhubung ke server.';
      errBox.classList.add('visible');
    }}
    return false;
  }}
  document.getElementById('agAuthModal').addEventListener('click', function(e) {{
    if (e.target === this) agCloseAuth();
  }});
</script>
"""


def render_cloned_homepage(
    template_path: Path, user: dict[str, Any] | None, notice: str | None = None
) -> str:
    """Load the copied agribiznetwork.com HTML and inject the Sign Up / Login UI."""
    raw_html = template_path.read_text(encoding="utf-8", errors="replace")
    cleaned = raw_html.replace(
        LITESPEED_VARY_SNIPPET,
        'Promise.resolve({reload:"no"}) && false && fetch("/wp-content/plugins/litespeed-cache/guest.vary.php"',
    )
    injection = build_auth_injection(user, notice=notice)
    body_match = re.search(r"<body[^>]*>", cleaned, flags=re.IGNORECASE)
    if body_match:
        idx = body_match.end()
        return cleaned[:idx] + injection + cleaned[idx:]
    return injection + cleaned


def render_auth_page(
    *,
    title: str,
    heading: str,
    form_html: str,
    error: str | None = None,
    footer_html: str = "",
) -> str:
    """Render a standalone Sign Up, Login, or Dashboard page styled for AgribizNetwork."""
    error_html = (
        f'<div style="background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;'
        f'padding:10px 12px;border-radius:6px;margin-bottom:14px;font-size:14px;">'
        f"{html.escape(error)}</div>"
        if error
        else ""
    )
    return f"""<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} - AgribizNetwork</title>
  <style>
    body {{
      margin: 0;
      font-family: "Lato", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: #f3f7f4;
      color: #1f2937;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }}
    .topbar {{
      background: #14532d;
      color: #fff;
      padding: 12px 24px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }}
    .topbar a {{
      color: #dcfce7;
      text-decoration: none;
      font-weight: 700;
    }}
    .container {{
      max-width: 460px;
      width: 100%;
      margin: 48px auto;
      padding: 0 16px;
      box-sizing: border-box;
    }}
    .card {{
      background: #fff;
      border-radius: 12px;
      padding: 28px;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.08);
    }}
    h1 {{
      margin: 0 0 18px;
      font-size: 24px;
      color: #14532d;
    }}
    .field {{
      margin-bottom: 14px;
    }}
    .field label {{
      display: block;
      font-size: 13px;
      font-weight: 700;
      margin-bottom: 5px;
    }}
    .field input {{
      width: 100%;
      box-sizing: border-box;
      padding: 10px 12px;
      border: 1px solid #d1d5db;
      border-radius: 6px;
      font-size: 14px;
    }}
    .btn {{
      width: 100%;
      padding: 11px 16px;
      border: none;
      border-radius: 6px;
      background: #15803d;
      color: #fff;
      font-size: 15px;
      font-weight: 700;
      cursor: pointer;
    }}
    .btn:hover {{
      background: #166534;
    }}
    .footer-links {{
      margin-top: 16px;
      font-size: 14px;
      text-align: center;
      color: #4b5563;
    }}
    .footer-links a {{
      color: #15803d;
      font-weight: 700;
      text-decoration: none;
    }}
  </style>
</head>
<body>
  <div class="topbar">
    <a href="/">AGRIBIZNETWORK</a>
    <a href="/">Kembali ke Beranda</a>
  </div>
  <div class="container">
    <div class="card">
      <h1>{html.escape(heading)}</h1>
      {error_html}
      {form_html}
      <div class="footer-links">{footer_html}</div>
    </div>
  </div>
</body>
</html>"""


SIGNUP_FORM_HTML = """
<form method="post" action="/signup">
  <div class="field"><label for="full_name">Nama Lengkap</label><input id="full_name" name="full_name" required></div>
  <div class="field"><label for="username">Username</label><input id="username" name="username" required pattern="[A-Za-z0-9_.-]{3,30}"></div>
  <div class="field"><label for="email">Email</label><input id="email" name="email" type="email" required></div>
  <div class="field"><label for="password">Password</label><input id="password" name="password" type="password" required minlength="6"></div>
  <div class="field"><label for="confirm_password">Konfirmasi Password</label><input id="confirm_password" name="confirm_password" type="password" required minlength="6"></div>
  <button class="btn" type="submit">Daftar Sekarang</button>
</form>
"""

LOGIN_FORM_HTML = """
<form method="post" action="/login">
  <div class="field"><label for="identifier">Username atau Email</label><input id="identifier" name="identifier" required></div>
  <div class="field"><label for="password">Password</label><input id="password" name="password" type="password" required></div>
  <button class="btn" type="submit">Login</button>
</form>
"""

STATUS_TEXT = {
    200: "200 OK",
    201: "201 Created",
    302: "302 Found",
    400: "400 Bad Request",
    401: "401 Unauthorized",
    404: "404 Not Found",
    405: "405 Method Not Allowed",
}


def _make_cookie_header(name: str, value: str, max_age: int) -> tuple[str, str]:
    cookie = http.cookies.SimpleCookie()
    cookie[name] = value
    cookie[name]["path"] = "/"
    cookie[name]["max-age"] = max_age
    cookie[name]["httponly"] = True
    cookie[name]["samesite"] = "Lax"
    return "Set-Cookie", cookie[name].OutputString()


def create_app(config_path: Path | None = None) -> Callable[[dict[str, Any], Any], list[bytes]]:
    """Create and configure the zero-dependency WSGI application."""
    cfg = load_config(config_path)
    storage = cfg["storage"]
    auth_cfg = cfg["auth"]

    store = YamlUserStore(Path(storage["users_file"]))
    template_path = Path(storage["template_file"])
    secret = load_or_create_secret(Path(storage["secret_file"]))
    cookie_name = str(auth_cfg.get("session_cookie", "agribiz_session"))
    ttl_seconds = int(auth_cfg.get("session_ttl_seconds", 86400))
    min_pw_len = int(auth_cfg.get("min_password_length", 6))
    pbkdf2_iters = int(auth_cfg.get("pbkdf2_iterations", 200_000))

    def get_current_user(environ: dict[str, Any]) -> dict[str, Any] | None:
        raw_cookie = environ.get("HTTP_COOKIE", "")
        if not raw_cookie:
            return None
        parsed = http.cookies.SimpleCookie()
        parsed.load(raw_cookie)
        morsel = parsed.get(cookie_name)
        token = morsel.value if morsel else None
        username = read_session_token(token, secret)
        return store.find_by_identifier(username) if username else None

    def register_user(payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        full_name = str(payload.get("full_name", "")).strip()
        username = str(payload.get("username", "")).strip()
        email = str(payload.get("email", "")).strip().lower()
        password = str(payload.get("password", ""))
        confirm = payload.get("confirm_password")

        if not full_name or len(full_name) < 2:
            return None, "Nama lengkap minimal 2 karakter."
        if not USERNAME_RE.match(username):
            return None, "Username harus 3-30 karakter (huruf, angka, _, ., -)."
        if not EMAIL_RE.match(email):
            return None, "Format email tidak valid."
        if len(password) < min_pw_len:
            return None, f"Password minimal {min_pw_len} karakter."
        if confirm is not None and password != str(confirm):
            return None, "Konfirmasi password tidak cocok."

        pw_hash = hash_password(password, iterations=pbkdf2_iters)
        return store.create_user(
            full_name=full_name,
            username=username,
            email=email,
            password_hash=pw_hash,
        )

    def authenticate_user(payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        identifier = str(payload.get("identifier", "")).strip()
        password = str(payload.get("password", ""))
        if not identifier or not password:
            return None, "Username/email dan password wajib diisi."

        user = store.find_by_identifier(identifier)
        if not user or not verify_password(password, str(user.get("password_hash", ""))):
            return None, "Username/email atau password salah."
        return user, None

    def read_payload(environ: dict[str, Any]) -> dict[str, Any]:
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        raw = environ["wsgi.input"].read(length) if length > 0 else b""
        content_type = str(environ.get("CONTENT_TYPE", "")).lower()
        text = raw.decode("utf-8", errors="replace")
        if "application/json" in content_type:
            try:
                parsed = json.loads(text) if text else {}
                return parsed if isinstance(parsed, dict) else {}
            except ValueError:
                return {}
        fields = urllib.parse.parse_qs(text, keep_blank_values=True)
        return {k: v[0] if v else "" for k, v in fields.items()}

    def html_response(
        status: int, body: str, extra_headers: list[tuple[str, str]] | None = None
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        headers = [("Content-Type", "text/html; charset=utf-8")]
        if extra_headers:
            headers.extend(extra_headers)
        return status, headers, body.encode("utf-8")

    def json_response(
        status: int, data: dict[str, Any], extra_headers: list[tuple[str, str]] | None = None
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        headers = [("Content-Type", "application/json; charset=utf-8")]
        if extra_headers:
            headers.extend(extra_headers)
        return status, headers, json.dumps(data, ensure_ascii=False).encode("utf-8")

    def redirect_response(
        location: str, extra_headers: list[tuple[str, str]] | None = None
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        headers = [("Location", location)]
        if extra_headers:
            headers.extend(extra_headers)
        return 302, headers, b""

    def session_header(username: str) -> tuple[str, str]:
        token = create_session_token(username, secret, ttl_seconds)
        return _make_cookie_header(cookie_name, token, ttl_seconds)

    def handle_request(environ: dict[str, Any]) -> tuple[int, list[tuple[str, str]], bytes]:
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path = str(environ.get("PATH_INFO", "/")) or "/"
        query = urllib.parse.parse_qs(str(environ.get("QUERY_STRING", "")))
        user = get_current_user(environ)

        if path == "/" and method == "GET":
            notice = query.get("notice", [None])[0]
            return html_response(200, render_cloned_homepage(template_path, user, notice=notice))

        if path == "/portal" and method == "GET":
            portal_file = BASE_DIR / "index_6menu.html"
            if not portal_file.exists():
                return html_response(404, "Not Found")
            return html_response(200, portal_file.read_text(encoding="utf-8"))

        if path == "/signup":
            if method == "GET":
                if user:
                    return redirect_response("/dashboard")
                return html_response(
                    200,
                    render_auth_page(
                        title="Sign Up",
                        heading="Daftar Akun Baru",
                        form_html=SIGNUP_FORM_HTML,
                        footer_html='Sudah punya akun? <a href="/login">Login di sini</a>',
                    ),
                )
            if method == "POST":
                created, error = register_user(read_payload(environ))
                if error or not created:
                    return html_response(
                        400,
                        render_auth_page(
                            title="Sign Up",
                            heading="Daftar Akun Baru",
                            form_html=SIGNUP_FORM_HTML,
                            error=error or "Pendaftaran gagal.",
                            footer_html='Sudah punya akun? <a href="/login">Login di sini</a>',
                        ),
                    )
                return redirect_response("/dashboard", [session_header(str(created["username"]))])
            return html_response(405, "Method Not Allowed")

        if path == "/login":
            if method == "GET":
                if user:
                    return redirect_response("/dashboard")
                return html_response(
                    200,
                    render_auth_page(
                        title="Login",
                        heading="Masuk ke Akun",
                        form_html=LOGIN_FORM_HTML,
                        footer_html='Belum punya akun? <a href="/signup">Daftar di sini</a>',
                    ),
                )
            if method == "POST":
                authed, error = authenticate_user(read_payload(environ))
                if error or not authed:
                    return html_response(
                        401,
                        render_auth_page(
                            title="Login",
                            heading="Masuk ke Akun",
                            form_html=LOGIN_FORM_HTML,
                            error=error or "Login gagal.",
                            footer_html='Belum punya akun? <a href="/signup">Daftar di sini</a>',
                        ),
                    )
                return redirect_response("/dashboard", [session_header(str(authed["username"]))])
            return html_response(405, "Method Not Allowed")

        if path == "/dashboard" and method == "GET":
            if not user:
                return redirect_response("/login")
            total_members = len(store.list_users())
            info_html = f"""
            <div style="background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;padding:16px;margin-bottom:18px;line-height:1.7;">
              <div><strong>Nama:</strong> {html.escape(str(user.get("full_name", "")))}</div>
              <div><strong>Username:</strong> @{html.escape(str(user.get("username", "")))}</div>
              <div><strong>Email:</strong> {html.escape(str(user.get("email", "")))}</div>
              <div><strong>Terdaftar:</strong> {html.escape(str(user.get("created_at", "")))}</div>
              <div><strong>Total Member Tersimpan (YAML):</strong> {total_members}</div>
            </div>
            <div style="display:flex;gap:10px;">
              <a href="/" class="btn" style="text-align:center;text-decoration:none;background:#14532d;">Buka Beranda</a>
              <form method="post" action="/logout" style="flex:1;margin:0">
                <button type="submit" class="btn" style="background:#dc2626;">Logout</button>
              </form>
            </div>
            """
            return html_response(
                200,
                render_auth_page(title="Dashboard", heading="Profil Member", form_html=info_html),
            )

        if path == "/logout" and method in ("GET", "POST"):
            return redirect_response(
                "/?notice=Anda+telah+logout.",
                [_make_cookie_header(cookie_name, "", 0)],
            )

        if path == "/api/signup" and method == "POST":
            created, error = register_user(read_payload(environ))
            if error or not created:
                return json_response(400, {"ok": False, "error": error or "Pendaftaran gagal."})
            return json_response(
                201,
                {"ok": True, "user": public_user(created)},
                [session_header(str(created["username"]))],
            )

        if path == "/api/login" and method == "POST":
            authed, error = authenticate_user(read_payload(environ))
            if error or not authed:
                return json_response(401, {"ok": False, "error": error or "Login gagal."})
            return json_response(
                200,
                {"ok": True, "user": public_user(authed)},
                [session_header(str(authed["username"]))],
            )

        if path == "/api/me" and method == "GET":
            if not user:
                return json_response(401, {"ok": False, "error": "Belum login."})
            return json_response(200, {"ok": True, "user": public_user(user)})

        return html_response(404, "Not Found")

    def wsgi_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
        status, headers, body = handle_request(environ)
        start_response(STATUS_TEXT.get(status, f"{status} OK"), headers)
        return [body]

    return wsgi_app


if __name__ == "__main__":
    config = load_config()
    server_cfg = config.get("server") or config.get("app") or {}
    host = str(server_cfg.get("host", "127.0.0.1"))
    port = int(os.environ.get("PORT", server_cfg.get("port", 5000)))
    application = create_app()
    print(f"AgribizNetwork Auth running at http://{host}:{port}")
    with make_server(host, port, application, server_class=_ThreadingWSGIServer) as httpd:
        httpd.serve_forever()
