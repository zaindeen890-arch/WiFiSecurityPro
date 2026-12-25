"""
WiFi Security Pro — Windows Desktop Edition
Real Windows Wi-Fi scanner, authorized password verification, router admin helper,
connected-device LAN scanner, approximate IP geolocation, and encrypted local user accounts.

Uses Python standard library only (no extra packages required to run).
To compile into a standalone .exe on Windows, run build_exe.bat.
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
import xml.sax.saxutils as xml_escape
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants & Storage
# ---------------------------------------------------------------------------
APP_NAME = "WiFi Security Pro"
APP_VERSION = "2.0.0-win"
DATA_DIR = Path.home() / ".wifi_security_pro"
USERS_FILE = DATA_DIR / "users.json"
SETTINGS_FILE = DATA_DIR / "settings.json"
HISTORY_FILE = DATA_DIR / "history.json"

OUI_MAP = {
    "14:CC:20": "TP-Link", "50:C7:BF": "TP-Link", "60:E3:27": "TP-Link",
    "B0:BE:76": "TP-Link", "C0:25:E9": "TP-Link", "D8:0D:17": "TP-Link",
    "F4:F2:6D": "TP-Link", "98:DA:C4": "TP-Link", "AC:84:C6": "TP-Link",
    "00:E0:FC": "Huawei", "04:FE:8D": "Huawei", "28:6E:D4": "Huawei",
    "48:46:FB": "Huawei", "70:7B:E8": "Huawei", "88:28:B3": "Huawei",
    "AC:CF:85": "Huawei", "D4:6A:A8": "Huawei", "E0:24:7F": "Huawei",
    "00:1E:73": "ZTE", "20:08:ED": "ZTE", "34:E0:CF": "ZTE",
    "4C:16:F1": "ZTE", "74:A7:8E": "ZTE", "B4:B3:62": "ZTE",
    "00:1B:11": "D-Link", "1C:7E:E5": "D-Link", "28:10:7B": "D-Link",
    "00:19:9D": "Nokia", "24:7F:20": "Nokia", "40:65:A3": "Nokia",
    "C8:3A:35": "Tenda", "D8:32:14": "Tenda", "04:95:E6": "Tenda",
    "00:14:6C": "Netgear", "20:4E:7F": "Netgear", "A0:21:B7": "Netgear",
    "28:6C:07": "Xiaomi", "34:CE:00": "Xiaomi", "64:09:80": "Xiaomi",
}

DEFAULT_CRED_REFS = [
    ("TP-Link", "192.168.0.1, 192.168.1.1", "admin", "admin (or label PIN)"),
    ("Huawei", "192.168.100.1, 192.168.1.1", "admin / root / telecomadmin", "admin / sticker password"),
    ("ZTE", "192.168.1.1, 192.168.0.1", "admin / user", "admin / sticker password"),
    ("D-Link", "192.168.0.1, 192.168.1.1", "admin", "(blank) or sticker password"),
    ("Nokia", "192.168.1.254, 192.168.1.1", "AdminGPON / admin", "Printed on router label"),
    ("Tenda", "192.168.0.1", "admin", "(none) or admin"),
]


def _ensure_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def guess_vendor(bssid: str | None) -> str:
    if not bssid:
        return "Unknown"
    return OUI_MAP.get(bssid.upper()[:8], "Unknown")


def run_cmd(args: list[str], timeout: int = 8) -> str:
    try:
        kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "timeout": timeout,
            "errors": "replace",
        }
        if platform.system() == "Windows":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        res = subprocess.run(args, **kwargs)
        return res.stdout or ""
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Encrypted Local Auth Manager (PBKDF2-HMAC-SHA256, zero plain-text passwords)
# ---------------------------------------------------------------------------
class AuthManager:
    def __init__(self, users_file: Path = USERS_FILE, settings_file: Path = SETTINGS_FILE) -> None:
        self.users_file = users_file
        self.settings_file = settings_file
        self._reset_codes: dict[str, tuple[str, float]] = {}

    def _hash_pw(self, password: str, salt: bytes) -> str:
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000, dklen=32)
        return base64.b64encode(dk).decode("ascii")

    def _load_users(self) -> list[dict[str, Any]]:
        try:
            if self.users_file.exists():
                return json.loads(self.users_file.read_text(encoding="utf-8"))
        except Exception:
            pass
        return []

    def _save_users(self, users: list[dict[str, Any]]) -> None:
        self.users_file.parent.mkdir(parents=True, exist_ok=True)
        self.users_file.write_text(json.dumps(users, indent=2), encoding="utf-8")

    def load_settings(self) -> dict[str, Any]:
        defaults = {
            "dark_mode": True,
            "history_consent": True,
            "remember_email": "",
            "active_user_id": "",
        }
        try:
            if self.settings_file.exists():
                data = json.loads(self.settings_file.read_text(encoding="utf-8"))
                defaults.update(data)
        except Exception:
            pass
        return defaults

    def save_settings(self, settings: dict[str, Any]) -> None:
        self.settings_file.parent.mkdir(parents=True, exist_ok=True)
        self.settings_file.write_text(json.dumps(settings, indent=2), encoding="utf-8")

    def sign_up(self, full_name: str, username: str, email: str, password: str) -> tuple[bool, str | dict[str, Any]]:
        clean_name = full_name.strip()
        clean_user = username.strip()
        clean_email = email.strip().lower()
        if not clean_name or not clean_user or "@" not in clean_email:
            return False, "Please enter a valid full name, username, and email."
        if len(password) < 8:
            return False, "Password must be at least 8 characters."
        users = self._load_users()
        for u in users:
            if u["email"].lower() == clean_email:
                return False, "An account with this email already exists."
            if u["username"].lower() == clean_user.lower():
                return False, "Username is already taken."
        salt = secrets.token_bytes(16)
        user = {
            "id": secrets.token_hex(8),
            "full_name": clean_name,
            "username": clean_user,
            "email": clean_email,
            "salt": base64.b64encode(salt).decode("ascii"),
            "password_hash": self._hash_pw(password, salt),
            "created_at": time.strftime("%Y-%m-%d %H:%M"),
        }
        users.append(user)
        self._save_users(users)
        settings = self.load_settings()
        settings["active_user_id"] = user["id"]
        settings["remember_email"] = clean_email
        self.save_settings(settings)
        return True, user

    def login(self, email: str, password: str, remember: bool = True) -> tuple[bool, str | dict[str, Any]]:
        clean_email = email.strip().lower()
        for u in self._load_users():
            if u["email"].lower() == clean_email:
                salt = base64.b64decode(u["salt"])
                candidate = self._hash_pw(password, salt)
                if hmac.compare_digest(candidate, u["password_hash"]):
                    settings = self.load_settings()
                    settings["active_user_id"] = u["id"] if remember else ""
                    settings["remember_email"] = clean_email if remember else ""
                    self.save_settings(settings)
                    return True, u
                return False, "Incorrect email or password."
        return False, "No account found for this email."

    def get_remembered_user(self) -> dict[str, Any] | None:
        uid = self.load_settings().get("active_user_id", "")
        if not uid:
            return None
        for u in self._load_users():
            if u["id"] == uid:
                return u
        return None

    def update_profile(self, user_id: str, full_name: str, username: str, email: str) -> tuple[bool, str | dict[str, Any]]:
        clean_email = email.strip().lower()
        if not full_name.strip() or not username.strip() or "@" not in clean_email:
            return False, "Valid name, username, and email are required."
        users = self._load_users()
        target = None
        for u in users:
            if u["id"] == user_id:
                target = u
            elif u["email"].lower() == clean_email:
                return False, "Another account already uses this email."
        if target is None:
            return False, "Account not found."
        target["full_name"] = full_name.strip()
        target["username"] = username.strip()
        target["email"] = clean_email
        self._save_users(users)
        return True, target

    def change_password(self, user_id: str, current_pw: str, new_pw: str) -> tuple[bool, str]:
        if len(new_pw) < 8:
            return False, "New password must be at least 8 characters."
        users = self._load_users()
        for u in users:
            if u["id"] == user_id:
                salt = base64.b64decode(u["salt"])
                if not hmac.compare_digest(self._hash_pw(current_pw, salt), u["password_hash"]):
                    return False, "Current password is incorrect."
                new_salt = secrets.token_bytes(16)
                u["salt"] = base64.b64encode(new_salt).decode("ascii")
                u["password_hash"] = self._hash_pw(new_pw, new_salt)
                self._save_users(users)
                return True, "Account password updated securely."
        return False, "Account not found."

    def generate_reset_code(self, email: str) -> tuple[bool, str]:
        clean_email = email.strip().lower()
        for u in self._load_users():
            if u["email"].lower() == clean_email:
                code = f"{secrets.randbelow(900000) + 100000}"
                self._reset_codes[clean_email] = (code, time.time() + 600)
                return True, code
        return False, "No account found for this email."

    def reset_password(self, email: str, code: str, new_pw: str) -> tuple[bool, str]:
        clean_email = email.strip().lower()
        if len(new_pw) < 8:
            return False, "New password must be at least 8 characters."
        entry = self._reset_codes.get(clean_email)
        if not entry or entry[0] != code.strip() or time.time() > entry[1]:
            return False, "Invalid or expired recovery code."
        users = self._load_users()
        for u in users:
            if u["email"].lower() == clean_email:
                new_salt = secrets.token_bytes(16)
                u["salt"] = base64.b64encode(new_salt).decode("ascii")
                u["password_hash"] = self._hash_pw(new_pw, new_salt)
                self._save_users(users)
                self._reset_codes.pop(clean_email, None)
                return True, "Password reset successfully."
        return False, "Account not found."

    def delete_account(self, user_id: str, current_pw: str) -> tuple[bool, str]:
        users = self._load_users()
        kept = []
        found = False
        for u in users:
            if u["id"] == user_id:
                salt = base64.b64decode(u["salt"])
                if not hmac.compare_digest(self._hash_pw(current_pw, salt), u["password_hash"]):
                    return False, "Current password is incorrect."
                found = True
            else:
                kept.append(u)
        if not found:
            return False, "Account not found."
        self._save_users(kept)
        self.logout()
        return True, "Account deleted."

    def logout(self) -> None:
        settings = self.load_settings()
        settings["active_user_id"] = ""
        self.save_settings(settings)


# ---------------------------------------------------------------------------
# History Store (never stores Wi-Fi or router passwords)
# ---------------------------------------------------------------------------
class HistoryStore:
    def __init__(self, path: Path = HISTORY_FILE) -> None:
        self.path = path

    def load(self) -> list[dict[str, str]]:
        try:
            if self.path.exists():
                return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            pass
        return []

    def add(self, ssid: str, status: str, message: str, enabled: bool) -> None:
        if not enabled:
            return
        items = self.load()
        items.insert(0, {
            "ssid": ssid,
            "status": status,
            "message": message,
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        })
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(items[:60], indent=2), encoding="utf-8")

    def clear(self) -> None:
        if self.path.exists():
            self.path.unlink()


# ---------------------------------------------------------------------------
# Real Windows Wi-Fi, Network, Router & LAN Helpers
# ---------------------------------------------------------------------------
def parse_netsh_networks(output: str, connected_ssid: str = "") -> list[dict[str, Any]]:
    networks: dict[str, dict[str, Any]] = {}
    current_ssid = ""
    current_auth = "Unknown"
    current_enc = "Unknown"
    last_bssid = ""

    for raw_line in output.splitlines():
        line = raw_line.strip()
        m_ssid = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line, re.I)
        if m_ssid:
            current_ssid = m_ssid.group(1).strip()
            current_auth = "Unknown"
            current_enc = "Unknown"
            last_bssid = ""
            continue
        if not current_ssid:
            continue
        m_auth = re.match(r"^Authentication\s*:\s*(.+)$", line, re.I)
        if m_auth:
            current_auth = m_auth.group(1).strip()
            continue
        m_enc = re.match(r"^Encryption\s*:\s*(.+)$", line, re.I)
        if m_enc:
            current_enc = m_enc.group(1).strip()
            continue
        m_bssid = re.match(r"^BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})", line, re.I)
        if m_bssid:
            last_bssid = m_bssid.group(1).upper()
            continue
        m_sig = re.match(r"^Signal\s*:\s*(\d+)%", line, re.I)
        if m_sig:
            pct = int(m_sig.group(1))
            existing = networks.get(current_ssid)
            if not existing or pct > existing["signal"]:
                networks[current_ssid] = {
                    "ssid": current_ssid,
                    "bssid": last_bssid or "—",
                    "signal": pct,
                    "security": current_auth,
                    "encryption": current_enc,
                    "band": "—",
                    "vendor": guess_vendor(last_bssid),
                    "connected": bool(connected_ssid and current_ssid == connected_ssid),
                }
            continue
        m_band = re.match(r"^Radio type\s*:\s*(.+)$", line, re.I)
        if m_band and current_ssid in networks:
            rt = m_band.group(1).strip().lower()
            if "ax" in rt or "ac" in rt or "a" in rt:
                networks[current_ssid]["band"] = "5 GHz / Wi-Fi 6" if "ax" in rt else "5 GHz"
            elif "n" in rt or "g" in rt or "b" in rt:
                networks[current_ssid]["band"] = "2.4 GHz"

    result = list(networks.values())
    result.sort(key=lambda x: (not x["connected"], -x["signal"]))
    return result


def get_connected_ssid() -> str:
    if platform.system() != "Windows":
        return ""
    out = run_cmd(["netsh", "wlan", "show", "interfaces"])
    m = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.M)
    if m:
        val = m.group(1).strip()
        return val if val and val.lower() != "none" else ""
    return ""


def scan_real_wifi() -> tuple[list[dict[str, Any]], str]:
    if platform.system() != "Windows":
        return [], "Live netsh Wi-Fi scanning works on Windows PCs. Run this app on Windows for real Wi-Fi results."
    connected = get_connected_ssid()
    out = run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=10)
    if "There is no wireless interface" in out:
        return [], "No Wi-Fi adapter detected on this PC."
    if "location" in out.lower() and "permission" in out.lower():
        return [], "Windows blocked Wi-Fi scan. Enable Settings → Privacy & Security → Location."
    nets = parse_netsh_networks(out, connected)
    if nets:
        return nets, f"Found {len(nets)} real nearby Wi-Fi network(s)."
    return [], "No nearby Wi-Fi networks found. Make sure Wi-Fi and Location are turned ON."


def get_local_network_info() -> dict[str, Any]:
    info: dict[str, Any] = {
        "ssid": get_connected_ssid() or "Not detected",
        "local_ip": "Unavailable",
        "gateway_ip": "",
        "dns": [],
        "subnet": "",
    }
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        info["local_ip"] = s.getsockname()[0]
        s.close()
    except Exception:
        pass

    if platform.system() == "Windows":
        ip_out = run_cmd(["ipconfig", "/all"])
        gw_match = re.search(r"Default Gateway[\.\s]*:\s*(\d+\.\d+\.\d+\.\d+)", ip_out)
        if gw_match:
            info["gateway_ip"] = gw_match.group(1)
        dns_matches = re.findall(r"DNS Servers[\.\s]*:\s*(\d+\.\d+\.\d+\.\d+)", ip_out)
        if dns_matches:
            info["dns"] = list(dict.fromkeys(dns_matches))

    if info["local_ip"] != "Unavailable" and info["local_ip"].count(".") == 3:
        parts = info["local_ip"].split(".")
        info["subnet"] = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return info


def verify_wifi_password_windows(ssid: str, password: str, security: str) -> tuple[bool, str]:
    """Verifies a user-entered Wi-Fi password via Windows' official netsh WLAN profile flow."""
    if platform.system() != "Windows":
        return False, "Real Wi-Fi password verification runs on Windows PCs via netsh wlan."
    is_open = "open" in security.lower()
    if not is_open and len(password) < 8:
        return False, "WPA/WPA2/WPA3 passwords must be at least 8 characters."

    auth_xml = "open" if is_open else ("WPA3SAE" if "wpa3" in security.lower() else "WPA2PSK")
    enc_xml = "none" if is_open else "AES"
    key_block = "" if is_open else f"""
      <sharedKey>
        <keyType>passPhrase</keyType>
        <protected>false</protected>
        <keyMaterial>{xml_escape.escape(password)}</keyMaterial>
      </sharedKey>"""

    profile_xml = f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{xml_escape.escape(ssid)}</name>
  <SSIDConfig>
    <SSID>
      <name>{xml_escape.escape(ssid)}</name>
    </SSID>
  </SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM>
    <security>
      <authEncryption>
        <authentication>{auth_xml}</authentication>
        <encryption>{enc_xml}</encryption>
        <useOneX>false</useOneX>
      </authEncryption>{key_block}
    </security>
  </MSM>
</WLANProfile>"""

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-8") as f:
            f.write(profile_xml)
            tmp_path = Path(f.name)
        add_out = run_cmd(["netsh", "wlan", "add", "profile", f"filename={tmp_path}", "user=current"])
        if "added on interface" not in add_out.lower():
            return False, f"Could not create temporary WLAN profile: {add_out.strip() or 'Unknown error'}"
        run_cmd(["netsh", "wlan", "connect", f"name={ssid}"])
        time.sleep(5)
        now_ssid = get_connected_ssid()
        if now_ssid == ssid:
            return True, f"Successfully connected to '{ssid}'! The entered password was accepted."
        return False, "Authentication failed or network unavailable. Check your Wi-Fi password and try again."
    except Exception as e:
        return False, f"Connection error: {e}"
    finally:
        if tmp_path and tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass


def probe_router_protocols(gateway_ip: str) -> tuple[bool, bool, str]:
    if not gateway_ip:
        return False, False, ""

    def check(url: str, allow_self_signed: bool) -> bool:
        try:
            ctx = None
            if allow_self_signed:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=2.5, context=ctx) as resp:
                return 200 <= resp.status < 500
        except urllib.error.HTTPError:
            return True
        except Exception:
            return False

    https_ok = check(f"https://{gateway_ip}", True)
    http_ok = check(f"http://{gateway_ip}", False)
    url = f"https://{gateway_ip}" if https_ok else f"http://{gateway_ip}"
    return https_ok, http_ok, url


def scan_lan_devices(subnet: str) -> list[dict[str, str]]:
    """Concurrent ping sweep + ARP table reader for the local /24 subnet."""
    if not subnet:
        return []
    try:
        net = ipaddress.ip_network(subnet, strict=False)
    except Exception:
        return []
    hosts = [str(ip) for ip in list(net.hosts())[:254]]

    def ping_one(ip: str) -> None:
        if platform.system() == "Windows":
            run_cmd(["ping", "-n", "1", "-w", "250", ip], timeout=2)
        else:
            run_cmd(["ping", "-c", "1", "-W", "1", ip], timeout=2)

    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
        list(ex.map(ping_one, hosts))

    arp_out = run_cmd(["arp", "-a"])
    devices: list[dict[str, str]] = []
    seen = set()
    for line in arp_out.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{11,17})", line)
        if m:
            ip, mac = m.group(1), m.group(2).replace("-", ":").upper()
            if ip in seen or ip.endswith(".255") or ip.startswith("224.") or ip.startswith("239."):
                continue
            if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                continue
            seen.add(ip)
            devices.append({"ip": ip, "mac": mac, "vendor": guess_vendor(mac)})
    devices.sort(key=lambda d: tuple(int(p) for p in d["ip"].split(".")))
    return devices


def fetch_ip_location() -> dict[str, str]:
    try:
        req = urllib.request.Request("https://ipwho.is/", headers={"User-Agent": APP_NAME})
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if not data.get("success", True):
            return {"error": data.get("message", "Lookup unavailable.")}
        conn = data.get("connection") or {}
        tz = data.get("timezone") or {}
        return {
            "ip": data.get("ip", "Unavailable"),
            "country": data.get("country", "Unavailable"),
            "region": data.get("region", "Unavailable"),
            "city": data.get("city", "Unavailable"),
            "isp": conn.get("isp", "Unavailable"),
            "timezone": tz.get("id", "Unavailable"),
        }
    except Exception as e:
        return {"error": f"Offline or blocked: {e}"}


def compute_security_score(sec_label: str, signal_pct: int, https_ok: bool) -> tuple[int, str, list[tuple[bool, str, str]]]:
    score = 100
    checks: list[tuple[bool, str, str]] = []
    s = sec_label.lower()
    if "wpa3" in s:
        checks.append((True, "Encryption: WPA3", "Strong modern protection."))
    elif "wpa2" in s:
        score -= 10
        checks.append((True, "Encryption: WPA2", "Good with a 12+ character passphrase. Enable WPA3 if supported."))
    elif "wpa" in s:
        score -= 35
        checks.append((False, "Encryption: WPA (Legacy)", "Upgrade router security to WPA2-AES or WPA3."))
    elif "open" in s:
        score -= 65
        checks.append((False, "Encryption: Open (Unencrypted)", "Enable WPA2/WPA3 on your router immediately."))
    else:
        score -= 15
        checks.append((False, "Encryption: Unknown", "Run Step 1 Wi-Fi scan to detect encryption."))

    if signal_pct >= 55:
        checks.append((True, f"Signal: {signal_pct}%", "Healthy signal for stable encrypted traffic."))
    else:
        score -= 10
        checks.append((False, f"Signal: {signal_pct}%", "Weak signal; move closer to your router."))

    if https_ok:
        checks.append((True, "Router Admin: HTTPS", "Prefer HTTPS when signing into your router."))
    else:
        score -= 15
        checks.append((False, "Router Admin: HTTP Only", "Only open the admin page on your trusted home LAN."))

    checks.append((False, "Default Router Password", "Change factory default login & disable WPS."))
    score = max(0, min(100, score))
    grade = "Strong" if score >= 85 else "Good" if score >= 65 else "Fair" if score >= 45 else "Weak"
    return score, grade, checks


# ---------------------------------------------------------------------------
# GUI (Tkinter — imported lazily so CLI/unit tests run headless)
# ---------------------------------------------------------------------------
def launch_gui() -> None:
    import tkinter as tk
    from tkinter import messagebox, ttk

    auth = AuthManager()
    history = HistoryStore()
    settings = auth.load_settings()

    class WiFiProApp(tk.Tk):
        def __init__(self) -> None:
            super().__init__()
            self.title(f"{APP_NAME} v{APP_VERSION}")
            self.geometry("980x680")
            self.minsize(820, 560)
            self.dark = bool(settings.get("dark_mode", True))
            self.user: dict[str, Any] | None = auth.get_remembered_user()
            self.networks: list[dict[str, Any]] = []
            self.selected_net: dict[str, Any] | None = None
            self.local_info: dict[str, Any] = get_local_network_info()
            self.router_https = False
            self.router_http = False
            self.router_url = ""
            self.location_data: dict[str, str] = {}
            self.lan_devices: list[dict[str, str]] = []

            self._apply_colors()
            if self.user:
                self._build_main_ui()
                self._refresh_all_async()
            else:
                self._build_auth_ui()

        def _apply_colors(self) -> None:
            if self.dark:
                self.c_bg = "#0B1120"
                self.c_card = "#131C31"
                self.c_text = "#E2E8F0"
                self.c_muted = "#94A3B8"
                self.c_accent = "#06B6D4"
                self.c_green = "#10B981"
                self.c_amber = "#F59E0B"
                self.c_red = "#EF4444"
                self.c_border = "#334155"
            else:
                self.c_bg = "#F4F7FB"
                self.c_card = "#FFFFFF"
                self.c_text = "#0F172A"
                self.c_muted = "#475569"
                self.c_accent = "#0284C7"
                self.c_green = "#059669"
                self.c_amber = "#D97706"
                self.c_red = "#DC2626"
                self.c_border = "#CBD5E1"
            self.configure(bg=self.c_bg)

        def _clear(self) -> None:
            for w in self.winfo_children():
                w.destroy()

        # ---------------- AUTH UI ----------------
        def _build_auth_ui(self, mode: str = "login") -> None:
            self._clear()
            wrap = tk.Frame(self, bg=self.c_bg)
            wrap.pack(expand=True, fill="both")

            card = tk.Frame(wrap, bg=self.c_card, padx=32, pady=28, highlightbackground=self.c_border, highlightthickness=1)
            card.place(relx=0.5, rely=0.5, anchor="center", width=420)

            tk.Label(card, text=APP_NAME, font=("Segoe UI", 18, "bold"), bg=self.c_card, fg=self.c_text).pack(anchor="w")
            tk.Label(card, text="Encrypted local account • PBKDF2-SHA256", font=("Segoe UI", 9), bg=self.c_card, fg=self.c_muted).pack(anchor="w", pady=(0, 14))

            tabs = tk.Frame(card, bg=self.c_card)
            tabs.pack(fill="x", pady=(0, 12))
            for key, lbl in (("login", "Login"), ("signup", "Sign Up"), ("reset", "Reset")):
                b = tk.Button(
                    tabs, text=lbl, relief="flat", padx=12, pady=5,
                    bg=self.c_accent if mode == key else self.c_bg,
                    fg="#062028" if mode == key and self.dark else ("#FFFFFF" if mode == key else self.c_text),
                    font=("Segoe UI", 9, "bold"),
                    command=lambda k=key: self._build_auth_ui(k),
                )
                b.pack(side="left", padx=(0, 6))

            fields: dict[str, tk.Entry] = {}

            def add_field(key: str, label: str, show: str = "") -> None:
                tk.Label(card, text=label, font=("Segoe UI", 9), bg=self.c_card, fg=self.c_muted).pack(anchor="w", pady=(6, 2))
                e = tk.Entry(card, show=show, font=("Segoe UI", 10), bg=self.c_bg, fg=self.c_text, insertbackground=self.c_text, relief="flat")
                e.pack(fill="x", ipady=6)
                fields[key] = e

            if mode == "signup":
                add_field("name", "Full Name")
                add_field("user", "Username")
            add_field("email", "Email Address")
            if mode == "reset":
                add_field("code", "6-digit Reset Code (leave blank first to generate)")
            add_field("pass", "New Password (8+ chars)" if mode == "reset" else "Password", show="*")
            if mode == "signup":
                add_field("confirm", "Confirm Password", show="*")

            remember_var = tk.BooleanVar(value=True)
            if mode == "login":
                tk.Checkbutton(card, text="Remember Me", variable=remember_var, bg=self.c_card, fg=self.c_text, selectcolor=self.c_bg, activebackground=self.c_card).pack(anchor="w", pady=(8, 0))

            status = tk.Label(card, text="", font=("Segoe UI", 9), bg=self.c_card, fg=self.c_red, wraplength=350, justify="left")
            status.pack(anchor="w", pady=(8, 6))

            def submit() -> None:
                if mode == "login":
                    ok, res = auth.login(fields["email"].get(), fields["pass"].get(), remember_var.get())
                    if ok:
                        self.user = res  # type: ignore[assignment]
                        self._build_main_ui()
                        self._refresh_all_async()
                    else:
                        status.config(text=str(res), fg=self.c_red)
                elif mode == "signup":
                    if fields["pass"].get() != fields["confirm"].get():
                        status.config(text="Passwords do not match.", fg=self.c_red)
                        return
                    ok, res = auth.sign_up(fields["name"].get(), fields["user"].get(), fields["email"].get(), fields["pass"].get())
                    if ok:
                        self.user = res  # type: ignore[assignment]
                        self._build_main_ui()
                        self._refresh_all_async()
                    else:
                        status.config(text=str(res), fg=self.c_red)
                else:
                    code = fields["code"].get().strip()
                    email = fields["email"].get()
                    if not code:
                        ok, msg = auth.generate_reset_code(email)
                        status.config(text=(f"Recovery code (offline mode): {msg}" if ok else msg), fg=self.c_green if ok else self.c_red)
                    else:
                        ok, msg = auth.reset_password(email, code, fields["pass"].get())
                        status.config(text=msg, fg=self.c_green if ok else self.c_red)

            tk.Button(card, text={"login": "Log In", "signup": "Create Account", "reset": "Submit"}[mode],
                      bg=self.c_accent, fg="#062028" if self.dark else "#FFFFFF",
                      font=("Segoe UI", 10, "bold"), relief="flat", pady=8, command=submit).pack(fill="x", pady=(6, 0))

        # ---------------- MAIN APP UI ----------------
        def _build_main_ui(self) -> None:
            self._clear()
            sidebar = tk.Frame(self, bg=self.c_card, width=210, highlightbackground=self.c_border, highlightthickness=1)
            sidebar.pack(side="left", fill="y")
            sidebar.pack_propagate(False)

            tk.Label(sidebar, text=APP_NAME, font=("Segoe UI", 13, "bold"), bg=self.c_card, fg=self.c_text).pack(anchor="w", padx=16, pady=(18, 2))
            uname = self.user["full_name"] if self.user else "User"
            tk.Label(sidebar, text=f"Signed in: {uname}", font=("Segoe UI", 8), bg=self.c_card, fg=self.c_muted).pack(anchor="w", padx=16, pady=(0, 14))

            self.content = tk.Frame(self, bg=self.c_bg)
            self.content.pack(side="right", expand=True, fill="both", padx=18, pady=16)

            nav = [
                ("Dashboard", self._show_dashboard),
                ("1. Scan Wi-Fi", self._show_scanner),
                ("2. Verify Password", self._show_verify),
                ("3. Router Admin", self._show_router),
                ("Connected Devices", self._show_lan),
                ("IP Location", self._show_location),
                ("Security Score", self._show_security),
                ("Profile & Settings", self._show_settings),
            ]
            for lbl, fn in nav:
                tk.Button(sidebar, text=lbl, anchor="w", relief="flat", padx=16, pady=9,
                          bg=self.c_card, fg=self.c_text, activebackground=self.c_bg, activeforeground=self.c_accent,
                          font=("Segoe UI", 9, "bold"), command=fn).pack(fill="x")

            tk.Button(sidebar, text="Logout", anchor="w", relief="flat", padx=16, pady=9,
                      bg=self.c_card, fg=self.c_red, font=("Segoe UI", 9, "bold"),
                      command=self._do_logout).pack(side="bottom", fill="x", pady=10)

            self._show_dashboard()

        def _do_logout(self) -> None:
            auth.logout()
            self.user = None
            self._build_auth_ui("login")

        def _refresh_all_async(self) -> None:
            def worker() -> None:
                self.local_info = get_local_network_info()
                gw = self.local_info.get("gateway_ip", "")
                if gw:
                    self.router_https, self.router_http, self.router_url = probe_router_protocols(gw)
                self.location_data = fetch_ip_location()
                self.after(0, self._show_dashboard)
            threading.Thread(target=worker, daemon=True).start()

        def _clear_content(self) -> None:
            for w in self.content.winfo_children():
                w.destroy()

        def _header(self, title: str, sub: str) -> None:
            tk.Label(self.content, text=title, font=("Segoe UI", 16, "bold"), bg=self.c_bg, fg=self.c_text).pack(anchor="w")
            tk.Label(self.content, text=sub, font=("Segoe UI", 9), bg=self.c_bg, fg=self.c_muted).pack(anchor="w", pady=(0, 12))

        def _card(self) -> tk.Frame:
            f = tk.Frame(self.content, bg=self.c_card, padx=16, pady=14, highlightbackground=self.c_border, highlightthickness=1)
            f.pack(fill="x", pady=6)
            return f

        def _show_dashboard(self) -> None:
            self._clear_content()
            self._header("Connected Wi-Fi Dashboard", "Real-time system & network information from this PC.")
            c = self._card()
            rows = [
                ("Connected SSID", self.local_info.get("ssid", "—")),
                ("Local IPv4", self.local_info.get("local_ip", "—")),
                ("Subnet", self.local_info.get("subnet", "—")),
                ("Gateway IP", self.local_info.get("gateway_ip") or "—"),
                ("DNS Servers", ", ".join(self.local_info.get("dns", [])) or "—"),
                ("Public IP", self.location_data.get("ip", "Fetching...")),
                ("Approx. Location", f"{self.location_data.get('city', '—')}, {self.location_data.get('country', '—')}"),
            ]
            for k, v in rows:
                r = tk.Frame(c, bg=self.c_card)
                r.pack(fill="x", pady=2)
                tk.Label(r, text=k, width=20, anchor="w", font=("Segoe UI", 9), bg=self.c_card, fg=self.c_muted).pack(side="left")
                tk.Label(r, text=v, anchor="w", font=("Segoe UI", 9, "bold"), bg=self.c_card, fg=self.c_text).pack(side="left")
            tk.Button(self.content, text="Refresh Network Data", bg=self.c_accent, fg="#062028" if self.dark else "#FFFFFF",
                      font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=8, command=self._refresh_all_async).pack(anchor="w", pady=8)

        def _show_scanner(self) -> None:
            self._clear_content()
            self._header("Step 1 — Scan & Select Your Wi-Fi", "Uses real Windows netsh wlan show networks mode=bssid.")
            status_lbl = tk.Label(self.content, text="Click Scan Now to load real nearby Wi-Fi networks.", font=("Segoe UI", 9), bg=self.c_bg, fg=self.c_muted)
            status_lbl.pack(anchor="w", pady=(0, 6))

            cols = ("ssid", "signal", "security", "band", "vendor", "connected")
            tree = ttk.Treeview(self.content, columns=cols, show="headings", height=13)
            for col, title, w in (("ssid", "Wi-Fi Name (SSID)", 220), ("signal", "Signal %", 75), ("security", "Security", 130), ("band", "Band", 95), ("vendor", "Vendor", 95), ("connected", "Status", 90)):
                tree.heading(col, text=title)
                tree.column(col, width=w, anchor="w")
            tree.pack(fill="both", expand=True, pady=6)

            def populate() -> None:
                for row in tree.get_children():
                    tree.delete(row)
                for n in self.networks:
                    tree.insert("", "end", values=(n["ssid"], f"{n['signal']}%", n["security"], n["band"], n["vendor"], "Connected" if n["connected"] else ""))

            def do_scan() -> None:
                status_lbl.config(text="Scanning real nearby Wi-Fi networks...")
                def work() -> None:
                    nets, msg = scan_real_wifi()
                    self.networks = nets
                    self.after(0, lambda: (populate(), status_lbl.config(text=msg)))
                threading.Thread(target=work, daemon=True).start()

            def use_selected() -> None:
                sel = tree.selection()
                if not sel:
                    messagebox.showinfo(APP_NAME, "Please select a Wi-Fi network from the list first.")
                    return
                ssid = tree.item(sel[0], "values")[0]
                self.selected_net = next((n for n in self.networks if n["ssid"] == ssid), None)
                self._show_verify()

            populate()
            btns = tk.Frame(self.content, bg=self.c_bg)
            btns.pack(fill="x", pady=6)
            tk.Button(btns, text="Scan Now", bg=self.c_accent, fg="#062028" if self.dark else "#FFFFFF", font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=7, command=do_scan).pack(side="left", padx=(0, 8))
            tk.Button(btns, text="Select & Go to Step 2 →", bg=self.c_green, fg="#05241A", font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=7, command=use_selected).pack(side="left")

        def _show_verify(self) -> None:
            self._clear_content()
            self._header("Step 2 — Verify Your Wi-Fi Password", "Verifies via Windows official WLAN profile connection API. Passwords are never saved or uploaded.")
            c = self._card()
            if not self.selected_net:
                tk.Label(c, text="No Wi-Fi selected yet. Go to Step 1 to scan and pick your Wi-Fi.", bg=self.c_card, fg=self.c_muted).pack(anchor="w")
                return
            net = self.selected_net
            tk.Label(c, text=f"Selected Wi-Fi: {net['ssid']}  ({net['security']} • {net['signal']}%)", font=("Segoe UI", 11, "bold"), bg=self.c_card, fg=self.c_text).pack(anchor="w", pady=(0, 8))
            pw_var = tk.StringVar()
            show_var = tk.BooleanVar(value=False)
            e = tk.Entry(c, textvariable=pw_var, show="*", font=("Segoe UI", 11), bg=self.c_bg, fg=self.c_text, insertbackground=self.c_text, relief="flat")
            e.pack(fill="x", ipady=6, pady=4)
            tk.Checkbutton(c, text="Show Password", variable=show_var, bg=self.c_card, fg=self.c_text, selectcolor=self.c_bg,
                           command=lambda: e.config(show="" if show_var.get() else "*")).pack(anchor="w")
            res_lbl = tk.Label(c, text="", font=("Segoe UI", 9, "bold"), bg=self.c_card, fg=self.c_muted, wraplength=600, justify="left")
            res_lbl.pack(anchor="w", pady=8)

            def do_verify() -> None:
                res_lbl.config(text="Testing connection via Windows WLAN...", fg=self.c_accent)
                def work() -> None:
                    ok, msg = verify_wifi_password_windows(net["ssid"], pw_var.get(), net["security"])
                    history.add(net["ssid"], "Accepted" if ok else "Failed", msg, bool(settings.get("history_consent", True)))
                    self.after(0, lambda: res_lbl.config(text=msg, fg=self.c_green if ok else self.c_red))
                threading.Thread(target=work, daemon=True).start()

            tk.Button(c, text="Connect & Verify Password", bg=self.c_accent, fg="#062028" if self.dark else "#FFFFFF",
                      font=("Segoe UI", 10, "bold"), relief="flat", padx=14, pady=8, command=do_verify).pack(anchor="w")

        def _show_router(self) -> None:
            self._clear_content()
            self._header("Step 3 — Router Admin Panel", "Opens your real router's official local login page so you can sign in and change your Wi-Fi password.")
            c = self._card()
            gw = self.local_info.get("gateway_ip") or "Not detected"
            tk.Label(c, text=f"Gateway IP: {gw}", font=("Segoe UI", 11, "bold"), bg=self.c_card, fg=self.c_text).pack(anchor="w")
            tk.Label(c, text=f"HTTPS Reachable: {'Yes' if self.router_https else 'No'}   |   HTTP Reachable: {'Yes' if self.router_http else 'No'}",
                     font=("Segoe UI", 9), bg=self.c_card, fg=self.c_muted).pack(anchor="w", pady=(2, 10))
            url = self.router_url or (f"http://{gw}" if gw != "Not detected" else "")
            tk.Button(c, text=f"Open Official Router Admin Panel ({url or 'Unavailable'})",
                      bg=self.c_accent, fg="#062028" if self.dark else "#FFFFFF", font=("Segoe UI", 10, "bold"),
                      relief="flat", padx=14, pady=8,
                      command=lambda: webbrowser.open(url) if url else messagebox.showinfo(APP_NAME, "No gateway detected yet.")).pack(anchor="w")

            ref = self._card()
            tk.Label(ref, text="Factory Default Reference (UNVERIFIED — check your router sticker)", font=("Segoe UI", 9, "bold"), bg=self.c_card, fg=self.c_amber).pack(anchor="w", pady=(0, 6))
            for brand, gws, u, p in DEFAULT_CRED_REFS:
                tk.Label(ref, text=f"{brand}: User={u}  |  Pass={p}  |  Gateways={gws}", font=("Segoe UI", 9), bg=self.c_card, fg=self.c_text).pack(anchor="w", pady=1)

        def _show_lan(self) -> None:
            self._clear_content()
            self._header("Connected Devices (LAN Ping Scan)", "Detects active devices on your local /24 Wi-Fi subnet. For the 100% exact list, check your Router Admin Panel.")
            status_lbl = tk.Label(self.content, text=f"Subnet: {self.local_info.get('subnet') or 'Unavailable'}", font=("Segoe UI", 9), bg=self.c_bg, fg=self.c_muted)
            status_lbl.pack(anchor="w")
            tree = ttk.Treeview(self.content, columns=("ip", "mac", "vendor"), show="headings", height=13)
            for col, title, w in (("ip", "IP Address", 160), ("mac", "MAC Address", 200), ("vendor", "Vendor (OUI)", 180)):
                tree.heading(col, text=title)
                tree.column(col, width=w, anchor="w")
            tree.pack(fill="both", expand=True, pady=8)

            def do_lan_scan() -> None:
                subnet = self.local_info.get("subnet", "")
                if not subnet:
                    status_lbl.config(text="No active Wi-Fi subnet detected.")
                    return
                status_lbl.config(text=f"Scanning {subnet} (takes ~5–10 seconds)...")
                def work() -> None:
                    devs = scan_lan_devices(subnet)
                    self.lan_devices = devs
                    def update() -> None:
                        for row in tree.get_children():
                            tree.delete(row)
                        for d in devs:
                            tree.insert("", "end", values=(d["ip"], d["mac"], d["vendor"]))
                        status_lbl.config(text=f"Found {len(devs)} active device(s) responding on {subnet}.")
                    self.after(0, update)
                threading.Thread(target=work, daemon=True).start()

            tk.Button(self.content, text="Scan Connected Devices", bg=self.c_accent, fg="#062028" if self.dark else "#FFFFFF",
                      font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=8, command=do_lan_scan).pack(anchor="w")

        def _show_location(self) -> None:
            self._clear_content()
            self._header("Approximate IP Location", "Retrieved live via HTTPS (ipwho.is). Never reveals the exact physical router address.")
            c = self._card()
            if "error" in self.location_data:
                tk.Label(c, text=self.location_data["error"], bg=self.c_card, fg=self.c_amber).pack(anchor="w")
            for k in ("ip", "country", "region", "city", "isp", "timezone"):
                tk.Label(c, text=f"{k.title()}: {self.location_data.get(k, 'Unavailable')}", font=("Segoe UI", 10), bg=self.c_card, fg=self.c_text).pack(anchor="w", pady=2)

        def _show_security(self) -> None:
            self._clear_content()
            net = self.selected_net or {"security": "Unknown", "signal": 0}
            score, grade, checks = compute_security_score(net["security"], int(net["signal"]), self.router_https)
            self._header("Security Analysis", f"Overall Score: {score} / 100 ({grade})")
            for ok, title, rec in checks:
                c = self._card()
                tk.Label(c, text=("✓ " if ok else "⚠ ") + title, font=("Segoe UI", 10, "bold"), bg=self.c_card, fg=self.c_green if ok else self.c_amber).pack(anchor="w")
                tk.Label(c, text=rec, font=("Segoe UI", 9), bg=self.c_card, fg=self.c_muted).pack(anchor="w")

        def _show_settings(self) -> None:
            self._clear_content()
            self._header("Profile & Settings", "Manage your account, theme, privacy, and history.")
            if not self.user:
                return
            c = self._card()
            name_e = tk.Entry(c, font=("Segoe UI", 10), bg=self.c_bg, fg=self.c_text, relief="flat")
            name_e.insert(0, self.user["full_name"])
            tk.Label(c, text="Full Name", bg=self.c_card, fg=self.c_muted, font=("Segoe UI", 8)).pack(anchor="w")
            name_e.pack(fill="x", ipady=4, pady=(0, 6))

            user_e = tk.Entry(c, font=("Segoe UI", 10), bg=self.c_bg, fg=self.c_text, relief="flat")
            user_e.insert(0, self.user["username"])
            tk.Label(c, text="Username", bg=self.c_card, fg=self.c_muted, font=("Segoe UI", 8)).pack(anchor="w")
            user_e.pack(fill="x", ipady=4, pady=(0, 6))

            email_e = tk.Entry(c, font=("Segoe UI", 10), bg=self.c_bg, fg=self.c_text, relief="flat")
            email_e.insert(0, self.user["email"])
            tk.Label(c, text="Email", bg=self.c_card, fg=self.c_muted, font=("Segoe UI", 8)).pack(anchor="w")
            email_e.pack(fill="x", ipady=4, pady=(0, 6))

            msg_lbl = tk.Label(c, text="", bg=self.c_card, fg=self.c_green, font=("Segoe UI", 9))
            msg_lbl.pack(anchor="w")

            def save_prof() -> None:
                ok, res = auth.update_profile(self.user["id"], name_e.get(), user_e.get(), email_e.get())
                if ok:
                    self.user = res  # type: ignore[assignment]
                    msg_lbl.config(text="Profile updated!", fg=self.c_green)
                else:
                    msg_lbl.config(text=str(res), fg=self.c_red)

            tk.Button(c, text="Save Profile Changes", bg=self.c_accent, fg="#062028" if self.dark else "#FFFFFF", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=6, command=save_prof).pack(anchor="w", pady=4)

            tcard = self._card()
            def toggle_dark() -> None:
                self.dark = not self.dark
                settings["dark_mode"] = self.dark
                auth.save_settings(settings)
                self._apply_colors()
                self._build_main_ui()
                self._show_settings()

            tk.Button(tcard, text=f"Switch to {'Light' if self.dark else 'Dark'} Mode", bg=self.c_bg, fg=self.c_text, relief="flat", padx=12, pady=6, command=toggle_dark).pack(side="left", padx=(0, 8))
            tk.Button(tcard, text="Clear History", bg=self.c_bg, fg=self.c_red, relief="flat", padx=12, pady=6, command=lambda: (history.clear(), msg_lbl.config(text="History cleared."))).pack(side="left")

    app = WiFiProApp()
    app.mainloop()


if __name__ == "__main__":
    launch_gui()
