#!/usr/bin/env python3
"""Provision an Android phone for VIP VPN (VLESS + REALITY + gRPC).

Safety design:
- Default mode is --dry-run (strictly read-only against VPS, phone, and local files).
- --provision runs ONLY when explicitly requested by the user after approval.
- Remote provisioning Python script is piped over SSH stdin; no secrets are placed
  in SSH command arguments, shell history, VPS logs, or local stdout.
- Secrets (privateKey, pbk, shortId, client UUID, full vless:// URI) are never printed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]


def _default_apk_path() -> Path:
    gradle_file = REPO_ROOT / "android" / "app" / "build.gradle.kts"
    if gradle_file.is_file():
        text = gradle_file.read_text(encoding="utf-8")
        match = re.search(r'versionName\s*=\s*"([^"]+)"', text)
        if match:
            ver = match.group(1)
            return REPO_ROOT / "dist" / f"release-{ver}" / f"VIP-VPN-Android-{ver}.apk"
    return REPO_ROOT / "dist" / "VIP-VPN-Android.apk"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_apk_sha256(apk_path: Path) -> str:
    checksum_path = Path(f"{apk_path}.sha256")
    if not checksum_path.is_file():
        raise RuntimeError(f"APK checksum file not found: {checksum_path}")
    first_line = checksum_path.read_text(encoding="utf-8").strip().splitlines()[0].strip()
    parts = first_line.split(None, 1)
    if not parts or not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
        raise RuntimeError(f"Invalid SHA-256 format in {checksum_path}")
    expected = parts[0].lower()
    if len(parts) == 2 and parts[1].strip() != apk_path.name:
        raise RuntimeError(
            f"Checksum filename mismatch in {checksum_path}: expected {apk_path.name}, got {parts[1].strip()}"
        )
    actual = sha256_file(apk_path)
    if actual != expected:
        raise RuntimeError(f"APK SHA-256 mismatch for {apk_path.name}: expected {expected}, got {actual}")
    return actual


DEFAULT_SSH_HOST = os.environ.get("VIP_VPN_SSH_HOST") or None
DEFAULT_APK_PATH = _default_apk_path()
DEFAULT_PACKAGE = "com.mistmanager.vipvpn"
DEFAULT_ACTIVITY = "com.mistmanager.vipvpn/.MainActivity"
DEFAULT_CLIENT_EMAIL = "android-phone"
DEFAULT_PROFILE_NAME = "VIP VPN • Phone"
REMOTE_CONFIG_PATH = "/etc/xray-reality/config.json"
REMOTE_BACKUP_DIR = "/root/vpn-backups"
REMOTE_XRAY_BIN = "/usr/local/bin/xray"
REMOTE_SERVICE = "xray-reality.service"
REMOTE_IMPORT_DIR_TMPL = "/sdcard/Android/data/{package}/files/import"
REMOTE_BUNDLE_NAME = "setup-bundle.json"

# Embedded read-only inspection script for --dry-run.
REMOTE_DRY_RUN_SCRIPT = r"""
import json, os, pwd, grp, stat, subprocess, sys

params = json.loads(sys.stdin.read())
cfg_path = params["config_path"]
backup_dir = params["backup_dir"]
xray_bin = params["xray_bin"]
service = params["service"]
target_email = params["email"]

def mask_kv(text):
    out = []
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out.append(f"{k.strip()}: <len={len(v.strip())}>")
        elif line.strip():
            out.append(line.strip())
    return out

def check_pubkey_label(lines):
    for line in lines:
        if ":" not in line:
            continue
        k = line.split(":", 1)[0].strip()
        if k in ("Password (PublicKey)", "PublicKey", "Public key", "Password"):
            return k
    return None

result = {
    "ok": False,
    "config_exists": os.path.isfile(cfg_path),
    "backup_dir_exists": os.path.isdir(backup_dir),
    "xray_bin_exists": os.path.isfile(xray_bin) and os.access(xray_bin, os.X_OK),
}

if result["backup_dir_exists"]:
    bs = os.stat(backup_dir)
    result["backup_dir_mode"] = oct(stat.S_IMODE(bs.st_mode))
    result["backup_dir_writable"] = os.access(backup_dir, os.W_OK)

if result["config_exists"]:
    st_f = os.stat(cfg_path)
    try:
        owner = pwd.getpwuid(st_f.st_uid).pw_name
    except KeyError:
        owner = str(st_f.st_uid)
    try:
        group = grp.getgrgid(st_f.st_gid).gr_name
    except KeyError:
        group = str(st_f.st_gid)
    result["config_owner"] = f"{owner}:{group}"
    result["config_mode"] = oct(stat.S_IMODE(st_f.st_mode))

    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    inbs = cfg.get("inbounds") or []
    if not inbs:
        result["error"] = "no_inbounds"
    else:
        inb = inbs[0]
        settings = inb.get("settings") or {}
        clients = settings.get("clients") or []
        ss = inb.get("streamSettings") or {}
        gs = ss.get("grpcSettings") or {}
        rs = ss.get("realitySettings") or {}
        emails = [c.get("email") for c in clients]
        result["schema"] = {
            "tag": inb.get("tag"),
            "protocol": inb.get("protocol"),
            "port": inb.get("port"),
            "network": ss.get("network"),
            "security": ss.get("security"),
            "grpc_service_name": gs.get("serviceName"),
            "grpc_keys": sorted(gs.keys()),
            "reality_dest": rs.get("dest") or rs.get("target"),
            "reality_server_names": rs.get("serverNames") or [],
            "reality_has_private_key": bool(rs.get("privateKey")),
            "reality_short_ids_count": len(rs.get("shortIds") or []),
            "reality_short_id_lengths": [len(str(x)) for x in (rs.get("shortIds") or [])],
            "clients_count": len(clients),
            "client_emails": emails,
            "client_key_sets": [sorted(c.keys()) for c in clients],
            "target_email_exists": target_email in emails,
        }
        result["ok"] = (
            inb.get("protocol") == "vless"
            and ss.get("network") == "grpc"
            and ss.get("security") == "reality"
            and bool(gs.get("serviceName"))
            and bool(rs.get("privateKey"))
            and bool(rs.get("serverNames"))
            and bool(rs.get("shortIds"))
            and result["backup_dir_exists"]
            and result["xray_bin_exists"]
        )

if result["xray_bin_exists"]:
    xv = subprocess.run([xray_bin, "version"], capture_output=True, text=True)
    result["xray_version"] = (xv.stdout or xv.stderr).strip().splitlines()[0] if (xv.stdout or xv.stderr).strip() else "unknown"
    # Throwaway keypair check ONLY — never reads server privateKey.
    xg = subprocess.run([xray_bin, "x25519"], capture_output=True, text=True)
    labels = mask_kv(xg.stdout)
    result["x25519_labels"] = labels
    result["x25519_pubkey_label"] = check_pubkey_label(labels)

sa = subprocess.run(["systemctl", "is-active", service], capture_output=True, text=True)
result["service_active"] = sa.stdout.strip()
result["ok"] = bool(result["ok"] and result["service_active"] == "active" and result.get("x25519_pubkey_label"))

print(json.dumps(result, ensure_ascii=False))
"""

# Embedded provisioning script for --provision (runs ONLY when explicitly invoked).
REMOTE_PROVISION_SCRIPT = r"""
import base64, datetime, json, os, shutil, stat, subprocess, sys, tempfile, uuid

params = json.loads(sys.stdin.read())
cfg_path = params["config_path"]
backup_dir = params["backup_dir"]
xray_bin = params["xray_bin"]
service = params["service"]
target_email = params["email"]
replace_existing = bool(params["replace_existing"])

def fail(code, message, **extra):
    payload = {"ok": False, "error": code, "message": message}
    payload.update(extra)
    print(json.dumps(payload, ensure_ascii=False))
    sys.exit(2)

def atomic_write_json(path, data, uid, gid, mode):
    parent = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".xray-cfg-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chown(tmp_path, uid, gid)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

def restore_backup(backup_path, path, uid, gid, mode):
    parent = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".xray-restore-", suffix=".tmp", dir=parent)
    try:
        with open(backup_path, "rb") as src, os.fdopen(fd, "wb") as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        os.chown(tmp_path, uid, gid)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

def parse_public_key(output_text):
    # Xray 26.12.22 emits:
    #   PrivateKey: ...
    #   Password (PublicKey): ...
    #   Hash32: ...
    preferred = ("Password (PublicKey)", "PublicKey", "Public key", "Password")
    found = {}
    for line in output_text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        found[k.strip()] = v.strip()
    for label in preferred:
        val = found.get(label)
        if val:
            return val, label
    return None, None

def is_valid_pubkey(value):
    padded = value + "=" * (-len(value) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            if len(decoder(padded)) == 32:
                return True
        except Exception:
            pass
    return False

if not os.path.isfile(cfg_path):
    fail("missing_config", "Remote xray config not found.")
if not os.path.isdir(backup_dir):
    fail("missing_backup_dir", "Remote backup directory /root/vpn-backups not found.")
if not (os.path.isfile(xray_bin) and os.access(xray_bin, os.X_OK)):
    fail("missing_xray", "Remote xray binary not found or not executable.")

st_orig = os.stat(cfg_path)
orig_uid, orig_gid, orig_mode = st_orig.st_uid, st_orig.st_gid, stat.S_IMODE(st_orig.st_mode)

with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

inbs = cfg.get("inbounds") or []
if not inbs:
    fail("no_inbounds", "Config has no inbounds.")
inb = inbs[0]
if inb.get("protocol") != "vless":
    fail("unexpected_protocol", "inbounds[0].protocol is not vless.")

ss = inb.get("streamSettings") or {}
if ss.get("network") != "grpc" or ss.get("security") != "reality":
    fail("unexpected_transport", "inbounds[0] is not grpc+reality.")

gs = ss.get("grpcSettings") or {}
rs = ss.get("realitySettings") or {}
service_name = gs.get("serviceName")
server_names = rs.get("serverNames") or []
short_ids = rs.get("shortIds") or []
private_key = rs.get("privateKey")
port = int(inb.get("port") or 0)

if not service_name or not server_names or not short_ids or not private_key or not (1 <= port <= 65535):
    fail("incomplete_reality_schema", "Missing required REALITY/gRPC fields in config.")

settings = inb.setdefault("settings", {})
clients = settings.setdefault("clients", [])
existing_idx = next((i for i, c in enumerate(clients) if c.get("email") == target_email), None)

if existing_idx is not None and not replace_existing:
    fail(
        "client_exists",
        f"Client '{target_email}' already exists. Refusing to overwrite without --replace-existing.",
    )

# Derive public key in memory BEFORE modifying anything on disk.
xk = subprocess.run([xray_bin, "x25519", "-i", private_key], capture_output=True, text=True)
if xk.returncode != 0:
    fail("x25519_failed", "Failed to derive REALITY public key with xray x25519 -i.")
pbk, pbk_label = parse_public_key(xk.stdout)
if not pbk or not is_valid_pubkey(pbk):
    fail("pbk_parse_failed", "Could not parse a valid 32-byte public key from xray x25519 output.")

new_uuid = str(uuid.uuid4())
replaced = False
if existing_idx is not None:
    new_client = dict(clients[existing_idx])
    new_client["id"] = new_uuid
    new_client["email"] = target_email
    clients[existing_idx] = new_client
    replaced = True
else:
    new_client = {"id": new_uuid, "email": target_email}
    # Match existing clients' flow field only if all existing clients define a non-empty flow.
    existing_flows = [c.get("flow") for c in clients]
    if existing_flows and all(existing_flows) and len(set(existing_flows)) == 1:
        new_client["flow"] = existing_flows[0]
    clients.append(new_client)

# Create restrictive backup before replacing config.
ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
backup_path = os.path.join(backup_dir, f"config.json.pre-android-{ts}")
suffix = 0
while os.path.exists(backup_path):
    suffix += 1
    backup_path = os.path.join(backup_dir, f"config.json.pre-android-{ts}-{suffix}")

bfd = os.open(backup_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with open(cfg_path, "rb") as src, os.fdopen(bfd, "wb") as dst:
    shutil.copyfileobj(src, dst)
    dst.flush()
    os.fsync(dst.fileno())
os.chmod(backup_path, 0o600)

# Atomically replace config preserving original uid:gid:mode.
atomic_write_json(cfg_path, cfg, orig_uid, orig_gid, orig_mode)

# Validate config before restarting service.
vt = subprocess.run([xray_bin, "run", "-test", "-config", cfg_path], capture_output=True, text=True)
if vt.returncode != 0:
    restore_backup(backup_path, cfg_path, orig_uid, orig_gid, orig_mode)
    fail("xray_test_failed", "xray run -test failed; backup restored.", backup_path=backup_path)

# Restart service and verify active state; roll back on failure.
rs_cmd = subprocess.run(["systemctl", "restart", service], capture_output=True, text=True)
sa_cmd = subprocess.run(["systemctl", "is-active", service], capture_output=True, text=True)
service_status = sa_cmd.stdout.strip()
if rs_cmd.returncode != 0 or service_status != "active":
    restore_backup(backup_path, cfg_path, orig_uid, orig_gid, orig_mode)
    subprocess.run(["systemctl", "restart", service], capture_output=True, text=True)
    sa_rollback = subprocess.run(["systemctl", "is-active", service], capture_output=True, text=True)
    fail(
        "service_restart_failed",
        "xray-reality.service failed to stay active; backup restored.",
        backup_path=backup_path,
        rollback_status=sa_rollback.stdout.strip(),
    )

print(json.dumps({
    "ok": True,
    "uuid": new_uuid,
    "pbk": pbk,
    "pbk_label": pbk_label,
    "sid": str(short_ids[0]),
    "sni": str(server_names[0]),
    "port": port,
    "service_name": str(service_name).lstrip("/"),
    "backup_path": backup_path,
    "replaced": replaced,
    "client_count": len(clients),
    "service_status": service_status,
}, ensure_ascii=False))
"""


def find_adb() -> str | None:
    adb = shutil.which("adb")
    if adb:
        return adb
    candidates = [
        Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk" / "platform-tools" / "adb.exe",
        Path(os.environ.get("ANDROID_HOME", "")) / "platform-tools" / "adb.exe",
        Path(os.environ.get("ANDROID_SDK_ROOT", "")) / "platform-tools" / "adb.exe",
        Path(r"C:\platform-tools\adb.exe"),
    ]
    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def list_adb_devices(adb_path: str) -> tuple[list[str], list[str]]:
    res = subprocess.run([adb_path, "devices"], capture_output=True, text=True, timeout=15)
    if res.returncode != 0:
        raise RuntimeError(f"adb devices failed (exit {res.returncode})")
    authorized: list[str] = []
    other: list[str] = []
    for line in res.stdout.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            authorized.append(parts[0])
        else:
            other.append(line)
    return authorized, other


def resolve_ssh_hostname(host_alias: str) -> str:
    res = subprocess.run(["ssh", "-G", host_alias], capture_output=True, text=True, timeout=10)
    if res.returncode != 0:
        raise RuntimeError(f"ssh -G {host_alias} failed (exit {res.returncode})")
    for line in res.stdout.splitlines():
        if line.lower().startswith("hostname "):
            return line.split(None, 1)[1].strip()
    raise RuntimeError(f"Could not resolve hostname for SSH alias '{host_alias}'")


def run_remote_python(host_alias: str, script: str, params: dict[str, Any], timeout: int = 45) -> dict[str, Any]:
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host_alias, "python3 -"]
    injected = script.replace("sys.stdin.read()", repr(json.dumps(params, ensure_ascii=False)), 1)
    res = subprocess.run(
        cmd,
        input=injected,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    raw = res.stdout.strip()
    if not raw:
        err = res.stderr.strip().splitlines()[:3]
        raise RuntimeError(f"Remote script produced no output (exit {res.returncode}): {' | '.join(err)}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Remote script returned invalid JSON (exit {res.returncode})") from exc


def build_vless_uri(
    client_uuid: str,
    server_host: str,
    port: int,
    service_name: str,
    sni: str,
    pbk: str,
    sid: str,
    profile_name: str,
) -> str:
    host_part = f"[{server_host}]" if ":" in server_host else server_host
    query = urllib.parse.urlencode(
        [
            ("encryption", "none"),
            ("security", "reality"),
            ("type", "grpc"),
            ("serviceName", service_name.lstrip("/")),
            ("sni", sni),
            ("fp", "chrome"),
            ("pbk", pbk),
            ("sid", sid),
        ],
        quote_via=urllib.parse.quote,
    )
    fragment = urllib.parse.quote(profile_name, safe="")
    return f"vless://{client_uuid}@{host_part}:{port}?{query}#{fragment}"


def build_bundle(profile_name: str, vless_uri: str) -> dict[str, Any]:
    # Schema matches d:\VIP VPN\src\store.rs Bundle (vip-vpn-config v1).
    # Initial mobile route policy keeps default=Vpn with empty rules; Windows .exe
    # rules from PC are intentionally omitted, while private/LAN ranges are
    # handled directly by sing-box.
    return {
        "format": "vip-vpn-config",
        "version": 1,
        "settings": {
            "mode": "Tun",
            "port": 20808,
            "mtu": 1400,
            "dns": "9.9.9.9",
            "probe": "https://www.gstatic.com/generate_204",
            "secure_dns": True,
            "strict": True,
            "tls_retry": True,
            "retry": True,
            "auto": False,
            "network_lock": False,
            "routes": {
                "default": "Vpn",
                "rules": [],
            },
        },
        "profiles": [
            {
                "name": profile_name,
                "key": vless_uri,
            }
        ],
    }


def secure_delete(path: Path) -> None:
    if not path.exists():
        return
    try:
        size = path.stat().st_size
        if size > 0:
            with path.open("r+b") as f:
                f.write(b"\x00" * size)
                f.flush()
                os.fsync(f.fileno())
    except OSError:
        pass
    try:
        path.unlink()
    except OSError:
        pass


def cmd_check_syntax() -> int:
    for label, src in (
        ("REMOTE_DRY_RUN_SCRIPT", REMOTE_DRY_RUN_SCRIPT),
        ("REMOTE_PROVISION_SCRIPT", REMOTE_PROVISION_SCRIPT),
    ):
        compile(src, label, "exec")
        print(f"OK: {label} compiles cleanly")
    # Sanity-check bundle builder uses expected schema without leaking any fake URI.
    sample = build_bundle("test-phone", "vless://REDACTED")
    assert sample["format"] == "vip-vpn-config" and sample["version"] == 1
    assert sample["settings"]["routes"] == {"default": "Vpn", "rules": []}
    print("OK: bundle schema check passed")
    return 0


def cmd_dry_run(args: argparse.Namespace) -> int:
    print("=== VIP VPN Android Provisioning DRY-RUN (READ-ONLY) ===")

    # 1. APK check
    apk_exists = args.apk.is_file()
    apk_size = args.apk.stat().st_size if apk_exists else 0
    apk_sha_ok = False
    print(f"APK: {args.apk} -> {'FOUND' if apk_exists else 'MISSING'}" + (f" ({apk_size} bytes)" if apk_exists else ""))
    if apk_exists:
        try:
            verify_apk_sha256(args.apk)
            apk_sha_ok = True
            print("APK SHA-256: OK")
        except Exception as exc:
            print(f"APK SHA-256: FAILED ({exc})")

    # 2. ADB check
    adb_path = find_adb()
    authorized_devices: list[str] = []
    other_devices: list[str] = []
    if adb_path:
        print(f"ADB: FOUND ({adb_path})")
        try:
            authorized_devices, other_devices = list_adb_devices(adb_path)
            print(f"ADB devices: {len(authorized_devices)} authorized, {len(other_devices)} other")
        except Exception as exc:
            print(f"ADB devices error: {exc}")
    else:
        print("ADB: NOT_FOUND (install Android Platform Tools before --provision)")

    if not args.host:
        print("ERROR: SSH host not provided. Pass --host <alias> or set VIP_VPN_SSH_HOST.")
        return 1

    # 3. SSH & non-secret VPS schema check
    try:
        server_host = args.server_host or resolve_ssh_hostname(args.host)
        print(f"SSH alias: {args.host} -> {server_host}")
    except Exception as exc:
        print(f"SSH alias resolve error: {exc}")
        return 1

    params = {
        "config_path": REMOTE_CONFIG_PATH,
        "backup_dir": REMOTE_BACKUP_DIR,
        "xray_bin": REMOTE_XRAY_BIN,
        "service": REMOTE_SERVICE,
        "email": args.email,
    }
    try:
        remote = run_remote_python(args.host, REMOTE_DRY_RUN_SCRIPT, params)
    except Exception as exc:
        print(f"VPS check failed: {exc}")
        return 1

    print(json.dumps(remote, indent=2, ensure_ascii=False))

    ready_for_provision = (
        apk_exists
        and apk_sha_ok
        and bool(adb_path)
        and len(authorized_devices) == 1
        and bool(remote.get("ok"))
    )
    print(f"Ready to --provision right now: {'YES' if ready_for_provision else 'NO'}")
    if not remote.get("ok"):
        return 1
    return 0


def cmd_provision(args: argparse.Namespace) -> int:
    print("=== VIP VPN Android Provisioning ===")

    if not args.host:
        print("ERROR: SSH host not provided. Pass --host <alias> or set VIP_VPN_SSH_HOST.")
        return 1

    if not args.apk.is_file():
        print(f"ERROR: APK not found: {args.apk}")
        return 1

    try:
        verify_apk_sha256(args.apk)
    except Exception as exc:
        print(f"ERROR: APK verification failed: {exc}")
        return 1

    adb_path = find_adb()
    if not adb_path:
        print("ERROR: adb not found on PATH or standard Android SDK locations.")
        return 1

    authorized, other = list_adb_devices(adb_path)
    if len(authorized) != 1:
        print(
            f"ERROR: Expected exactly 1 authorized Android device, found {len(authorized)} "
            f"(other entries: {len(other)})."
        )
        return 1

    server_host = args.server_host or resolve_ssh_hostname(args.host)
    if not re.match(r"^[A-Za-z0-9._:\-]+$", server_host):
        print("ERROR: Resolved server host has unexpected characters.")
        return 1

    params = {
        "config_path": REMOTE_CONFIG_PATH,
        "backup_dir": REMOTE_BACKUP_DIR,
        "xray_bin": REMOTE_XRAY_BIN,
        "service": REMOTE_SERVICE,
        "email": args.email,
        "replace_existing": bool(args.replace_existing),
    }

    # Provision client over SSH stdin; secrets return ONLY in memory on stdout.
    remote = run_remote_python(args.host, REMOTE_PROVISION_SCRIPT, params, timeout=60)
    if not remote.get("ok"):
        print(f"ERROR: Remote provisioning failed: {remote.get('error')} - {remote.get('message')}")
        if remote.get("backup_path"):
            print(f"Backup path: {remote['backup_path']}")
        return 1

    # Hold secrets only inside local variables; never print them.
    vless_uri = build_vless_uri(
        client_uuid=remote["uuid"],
        server_host=server_host,
        port=int(remote["port"]),
        service_name=remote["service_name"],
        sni=remote["sni"],
        pbk=remote["pbk"],
        sid=remote["sid"],
        profile_name=args.profile_name,
    )
    bundle = build_bundle(args.profile_name, vless_uri)
    remote_import_dir = REMOTE_IMPORT_DIR_TMPL.format(package=args.package)
    remote_bundle_path = f"{remote_import_dir}/{REMOTE_BUNDLE_NAME}"

    fd, tmp_name = tempfile.mkstemp(prefix="vip-vpn-bundle-", suffix=".json")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(bundle, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass

        inst = subprocess.run(
            [adb_path, "install", "-r", "-g", str(args.apk)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if inst.returncode != 0:
            raise RuntimeError(f"adb install failed (exit {inst.returncode})")

        mk = subprocess.run(
            [adb_path, "shell", "mkdir", "-p", remote_import_dir],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if mk.returncode != 0:
            raise RuntimeError(f"adb mkdir failed (exit {mk.returncode})")

        push = subprocess.run(
            [adb_path, "push", str(tmp_path), remote_bundle_path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if push.returncode != 0:
            raise RuntimeError(f"adb push failed (exit {push.returncode})")

        launch = subprocess.run(
            [adb_path, "shell", "am", "start", "-n", args.activity],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if launch.returncode != 0:
            raise RuntimeError(f"adb launch failed (exit {launch.returncode})")
    finally:
        secure_delete(tmp_path)
        del vless_uri
        del bundle

    summary = {
        "status": "PROVISIONED",
        "server_host": server_host,
        "port": int(remote["port"]),
        "sni": remote["sni"],
        "service_name": remote["service_name"],
        "pbk_label_used": remote.get("pbk_label"),
        "client_email": args.email,
        "replaced_existing": bool(remote.get("replaced")),
        "client_count": int(remote.get("client_count", 0)),
        "service_status": remote.get("service_status"),
        "backup_path": remote.get("backup_path"),
        "profile_name": args.profile_name,
        "bundle_format": "vip-vpn-config/v1",
        "bundle_defaults": "Tun, port=20808, mtu=1400, dns=9.9.9.9, secure_dns=true, strict=true, tls_retry=true, retry=true, auto=false, network_lock=false, routes.default=Vpn",
        "apk_installed": str(args.apk),
        "remote_bundle_pushed": remote_bundle_path,
        "app_launched": args.activity,
        "secrets_printed": False,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="VIP VPN Android phone provisioning helper (defaults to read-only --dry-run)."
    )
    mode = p.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Read-only check of APK, ADB devices, SSH, and non-secret VPS schema (default).",
    )
    mode.add_argument(
        "--provision",
        action="store_true",
        help="Add/replace client on VPS, reload xray-reality.service, install APK, push setup bundle, launch app.",
    )
    mode.add_argument(
        "--check-syntax",
        action="store_true",
        help="Compile-check embedded remote Python scripts and verify bundle schema.",
    )
    p.add_argument("--replace-existing", action="store_true", help="Allow replacing UUID if email already exists.")
    p.add_argument("--host", default=DEFAULT_SSH_HOST, help="SSH host alias (or set VIP_VPN_SSH_HOST env var).")
    p.add_argument("--server-host", default=None, help="Override public server IP/host in vless:// URI.")
    p.add_argument("--email", default=DEFAULT_CLIENT_EMAIL, help=f"Client email on VPS (default: {DEFAULT_CLIENT_EMAIL}).")
    p.add_argument("--profile-name", default=DEFAULT_PROFILE_NAME, help="Profile label inside Android app.")
    p.add_argument("--apk", type=Path, default=DEFAULT_APK_PATH, help="Path to Android APK.")
    p.add_argument("--package", default=DEFAULT_PACKAGE, help=f"Android package name (default: {DEFAULT_PACKAGE}).")
    p.add_argument("--activity", default=DEFAULT_ACTIVITY, help=f"Launch component (default: {DEFAULT_ACTIVITY}).")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.check_syntax:
        return cmd_check_syntax()
    if args.provision:
        return cmd_provision(args)
    return cmd_dry_run(args)


if __name__ == "__main__":
    raise SystemExit(main())
