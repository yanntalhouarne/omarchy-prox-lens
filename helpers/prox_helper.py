#!/usr/bin/env python3
"""
ProxLens helper for Omarchy.

Pure Python 3 stdlib only. Communicates exclusively with Proxmox VE API v2 over
HTTPS with strict TLS verification (system CA, optional ~/.config/omarchy/prox-lens/ca.pem,
or explicit user-approved TOFU SHA-256 certificate pinning).

API credentials are read over stdin and stored at 0600 inside
~/.config/omarchy/prox-lens/credentials.json — never stored in shell.json and
never passed via command-line arguments.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import sys
import time
import urllib.parse
from typing import Any

CONFIG_DIR = os.path.expanduser("~/.config/omarchy/prox-lens")
CREDS_PATH = os.path.join(CONFIG_DIR, "credentials.json")
CA_PATH = os.path.join(CONFIG_DIR, "ca.pem")

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_GUESTS = 200
MAX_TASKS = 40

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SNAP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,39}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
# Proxmox API token format: user@realm!tokenid=secret
PVE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._@-]+![A-Za-z0-9._-]+=[A-Za-z0-9._-]{8,128}$")

TASK_LABELS = {
    "vzdump": "Backup",
    "qmstart": "Start VM",
    "qmstop": "Stop VM",
    "qmshutdown": "Shutdown VM",
    "qmreboot": "Reboot VM",
    "qmreset": "Reset VM",
    "qmsnapshot": "VM Snapshot",
    "qmrollback": "VM Rollback",
    "qmdelsnapshot": "Delete VM Snapshot",
    "qmmigrate": "Migrate VM",
    "qmclone": "Clone VM",
    "vzstart": "Start LXC",
    "vzstop": "Stop LXC",
    "vzshutdown": "Shutdown LXC",
    "vzreboot": "Reboot LXC",
    "vzsnapshot": "LXC Snapshot",
    "vzrollback": "LXC Rollback",
    "vzdelsnapshot": "Delete LXC Snapshot",
    "vzmigrate": "Migrate LXC",
    "vzclone": "Clone LXC",
    "aptupdate": "Package Index Update",
    "startall": "Start All Guests",
    "stopall": "Stop All Guests",
    "hamigrate": "HA Migrate",
    "srvreload": "Service Reload",
}


def clean_text(raw: Any, max_len: int = 120) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw or "")).strip()
    s = re.sub(r"\s+", " ", s)
    return s[:max_len]


def normalize_fingerprint(raw: str) -> str:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", str(raw or "")).lower()
    return cleaned if HEX64_RE.match(cleaned) else ""


def format_fingerprint(hex64: str) -> str:
    h = normalize_fingerprint(hex64).upper()
    if not h:
        return ""
    return ":".join(h[i : i + 2] for i in range(0, len(h), 2))


def parse_host_input(raw: str) -> tuple[str, int, str]:
    """
    Parse user-supplied Proxmox host/URL into (host, port, error).
    Refuses plaintext http:// so API tokens never travel unencrypted.
    """
    s = str(raw or "").strip()
    if not s:
        return "", 8006, "Enter a Proxmox host or IP address."
    if s.lower().startswith("http://"):
        return "", 8006, "Plaintext http:// is refused; Proxmox VE uses HTTPS (port 8006)."
    if "://" not in s:
        s = "https://" + s
    try:
        parsed = urllib.parse.urlparse(s)
    except ValueError:
        return "", 8006, "Invalid host address."
    if parsed.scheme.lower() != "https":
        return "", 8006, "Only https:// is supported."
    host = (parsed.hostname or "").strip()
    if not host or host.startswith("-") or not HOST_RE.match(host):
        return "", 8006, "Invalid hostname or IP address."
    try:
        port = parsed.port or 8006
    except ValueError:
        return "", 8006, "Invalid port number."
    if not (1 <= port <= 65535):
        return "", 8006, "Port must be between 1 and 65535."
    return host, port, ""


def is_valid_pve_token(raw: str) -> bool:
    s = str(raw or "").strip()
    if s.lower().startswith("pveapitoken="):
        s = s[len("pveapitoken=") :].strip()
    return bool(PVE_TOKEN_RE.match(s))


def normalize_pve_token(raw: str) -> str:
    s = str(raw or "").strip()
    if s.lower().startswith("pveapitoken="):
        s = s[len("pveapitoken=") :].strip()
    return s


def token_public_id(token: str) -> str:
    if "=" in token:
        return clean_text(token.split("=", 1)[0], 80)
    return ""


def _read_creds(creds_path: str = CREDS_PATH) -> dict[str, Any]:
    try:
        st = os.lstat(creds_path)
        if not os.path.isfile(creds_path) or os.path.islink(creds_path) or st.st_size > 8192:
            return {}
        with open(creds_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_creds(data: dict[str, Any], creds_path: str = CREDS_PATH) -> None:
    parent = os.path.dirname(creds_path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    tmp = f"{creds_path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, creds_path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def inspect_peer_certificate(host: str, port: int = 8006, timeout: float = 4.0) -> dict[str, Any]:
    """
    Perform a TLS handshake without sending any HTTP request or credentials,
    returning the server's leaf certificate SHA-256 fingerprint for TOFU pinning.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
                if not der:
                    return {"ok": False, "error": "Server did not present a TLS certificate."}
                fp = hashlib.sha256(der).hexdigest().lower()
                return {
                    "ok": True,
                    "host": host,
                    "port": port,
                    "fingerprintHex": fp,
                    "fingerprint": format_fingerprint(fp),
                }
    except OSError as exc:
        return {"ok": False, "error": clean_text(str(exc), 140)}


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that verifies peer leaf certificate SHA-256 before any HTTP bytes are sent."""

    def __init__(self, host: str, port: int, pinned_hex: str, timeout: float = 5.0) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(host, port=port, timeout=timeout, context=ctx)
        self._pinned_hex = normalize_fingerprint(pinned_hex)

    def connect(self) -> None:
        super().connect()
        assert self.sock is not None
        der = self.sock.getpeercert(binary_form=True)
        if not der:
            self.close()
            raise ssl.SSLCertVerificationError("Peer presented no certificate.")
        actual = hashlib.sha256(der).hexdigest().lower()
        if not self._pinned_hex or not hmac.compare_digest(actual, self._pinned_hex):
            self.close()
            raise ssl.SSLCertVerificationError(
                f"Certificate fingerprint mismatch (got {format_fingerprint(actual)[:23]}…)."
            )


def _tls_mode(pinned_hex: str, ca_path: str = CA_PATH) -> str:
    if os.path.isfile(ca_path) and not os.path.islink(ca_path):
        return "ca-file"
    if normalize_fingerprint(pinned_hex):
        return "pinned"
    return "system-ca"


def pve_request(
    host: str,
    port: int,
    token: str,
    method: str,
    api_path: str,
    params: dict[str, Any] | None = None,
    pinned_hex: str = "",
    ca_path: str = CA_PATH,
    timeout: float = 5.5,
) -> tuple[int, Any, str, bool]:
    """
    Execute an authenticated HTTPS request against Proxmox VE API v2.
    Returns (http_status, data_payload, error_msg, tls_untrusted).
    """
    mode = _tls_mode(pinned_hex, ca_path)
    conn: http.client.HTTPSConnection | None = None
    try:
        if mode == "ca-file":
            ctx = ssl.create_default_context(cafile=ca_path)
            conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)
        elif mode == "pinned":
            conn = _PinnedHTTPSConnection(host, port=port, pinned_hex=pinned_hex, timeout=timeout)
        else:
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)

        headers = {
            "Authorization": f"PVEAPIToken={token}",
            "Accept": "application/json",
            "User-Agent": "ProxLens/1.0",
        }
        body: bytes | None = None
        req_path = api_path
        if params:
            encoded = urllib.parse.urlencode({k: str(v) for k, v in params.items() if v is not None})
            if method in ("GET", "DELETE"):
                sep = "&" if "?" in req_path else "?"
                req_path = f"{req_path}{sep}{encoded}"
            else:
                body = encoded.encode("utf-8")
                headers["Content-Type"] = "application/x-www-form-urlencoded"

        conn.request(method, req_path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            return resp.status, None, "Proxmox API response exceeded safety size limit.", False
        status = resp.status
        text = raw.decode("utf-8", "replace")
        try:
            parsed = json.loads(text) if text.strip() else {}
        except ValueError:
            parsed = {}

        if status == 401:
            return status, None, "Authentication failed (401) — verify API token and realm.", False
        if status == 403:
            return status, None, "Permission denied (403) — token lacks required Proxmox privilege.", False
        if status < 200 or status >= 300:
            msg = ""
            if isinstance(parsed, dict):
                msg = clean_text(parsed.get("message") or parsed.get("errors") or resp.reason, 140)
            return status, None, f"Proxmox API error ({status}): {msg or resp.reason}", False

        data = parsed.get("data") if isinstance(parsed, dict) else parsed
        return status, data, "", False
    except ssl.SSLCertVerificationError as exc:
        return 0, None, clean_text(str(exc), 140), True
    except ssl.SSLError as exc:
        msg = clean_text(str(exc), 140)
        untrusted = "certificate verify failed" in msg.lower() or "self-signed" in msg.lower()
        return 0, None, msg, untrusted
    except socket.timeout:
        return 0, None, f"Connection to {host}:{port} timed out.", False
    except OSError as exc:
        return 0, None, clean_text(str(exc), 140), False
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def detect_tools() -> dict[str, bool]:
    return {
        "ssh": bool(shutil.which("ssh")),
        "terminal": bool(shutil.which("xdg-terminal-exec")),
        "wlCopy": bool(shutil.which("wl-copy")),
        "wlPaste": bool(shutil.which("wl-paste")),
    }


def parse_tags(raw: Any) -> list[str]:
    if not raw:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for tok in re.split(r"[;,\s]+", str(raw)):
        t = clean_text(tok, 24)
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
        if len(out) >= 4:
            break
    return out


def parse_cluster_resources(
    resources: Any,
    cluster_status: Any = None,
    node_details: dict[str, dict[str, Any]] | None = None,
    tasks_raw: Any = None,
    storage_warn_pct: int = 85,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """
    Pure transformation turning raw Proxmox VE API payloads into ProxLens's
    normalized dashboard model. Directly unit-testable without a live cluster.
    """
    now = time.time() if now_ts is None else now_ts
    res_list = resources if isinstance(resources, list) else []
    status_list = cluster_status if isinstance(cluster_status, list) else []
    details_map = node_details or {}

    cluster_name = ""
    quorate = True
    node_ips: dict[str, str] = {}
    for item in status_list:
        if not isinstance(item, dict):
            continue
        itype = str(item.get("type", ""))
        if itype == "cluster":
            cluster_name = clean_text(item.get("name", ""), 48)
            quorate = bool(item.get("quorate", 1))
        elif itype == "node":
            nname = clean_text(item.get("name", ""), 64)
            nip = clean_text(item.get("ip", ""), 64)
            if nname and nip:
                node_ips[nname] = nip

    nodes_map: dict[str, dict[str, Any]] = {}
    guests: list[dict[str, Any]] = []
    storage_by_key: dict[str, dict[str, Any]] = {}

    for r in res_list:
        if not isinstance(r, dict):
            continue
        rtype = str(r.get("type", ""))

        if rtype == "node":
            nname = clean_text(r.get("node", ""), 64)
            if not nname:
                continue
            status = clean_text(r.get("status", "unknown"), 16).lower()
            maxcpu = int(r.get("maxcpu") or 0)
            cpu_pct = round(max(0.0, min(100.0, float(r.get("cpu") or 0.0) * 100.0)), 1)
            mem_used = int(r.get("mem") or 0)
            mem_total = int(r.get("maxmem") or 0)
            mem_pct = round((mem_used / mem_total) * 100.0, 1) if mem_total > 0 else 0.0
            disk_used = int(r.get("disk") or 0)
            disk_total = int(r.get("maxdisk") or 0)
            disk_pct = round((disk_used / disk_total) * 100.0, 1) if disk_total > 0 else 0.0
            det = details_map.get(nname) or {}
            loadavg_raw = det.get("loadavg")
            load_avg = ""
            if isinstance(loadavg_raw, list) and loadavg_raw:
                load_avg = " ".join(clean_text(x, 8) for x in loadavg_raw[:3])
            pve_ver = clean_text(det.get("pveversion", ""), 48)
            if "/" in pve_ver:
                # e.g. pve-manager/8.3.2/3e76eec21c4a14a7 -> 8.3.2
                parts = pve_ver.split("/")
                if len(parts) >= 2:
                    pve_ver = f"PVE {parts[1]}"
            nodes_map[nname] = {
                "name": nname,
                "status": status,
                "online": status == "online",
                "ip": node_ips.get(nname, ""),
                "cpuPct": cpu_pct,
                "maxCpu": maxcpu,
                "memUsed": mem_used,
                "memTotal": mem_total,
                "memPct": mem_pct,
                "diskUsed": disk_used,
                "diskTotal": disk_total,
                "diskPct": disk_pct,
                "uptime": int(r.get("uptime") or 0),
                "loadAvg": load_avg,
                "pveVersion": pve_ver,
                "runningGuests": 0,
                "stoppedGuests": 0,
            }

        elif rtype in ("qemu", "lxc"):
            if r.get("template"):
                continue
            vmid = int(r.get("vmid") or 0)
            if vmid <= 0:
                continue
            node = clean_text(r.get("node", ""), 64)
            status = clean_text(r.get("status", "stopped"), 16).lower()
            name = clean_text(r.get("name") or f"{rtype}-{vmid}", 64)
            cpu_pct = round(max(0.0, min(100.0, float(r.get("cpu") or 0.0) * 100.0)), 1)
            mem_used = int(r.get("mem") or 0)
            mem_total = int(r.get("maxmem") or 0)
            mem_pct = round((mem_used / mem_total) * 100.0, 1) if mem_total > 0 else 0.0
            disk_used = int(r.get("disk") or 0)
            disk_total = int(r.get("maxdisk") or 0)
            guests.append({
                "id": f"{node}:{rtype}:{vmid}",
                "vmid": vmid,
                "name": name,
                "type": rtype,
                "node": node,
                "status": status,
                "running": status == "running",
                "cpuPct": cpu_pct,
                "maxCpu": int(r.get("maxcpu") or 0),
                "memUsed": mem_used,
                "memTotal": mem_total,
                "memPct": mem_pct,
                "diskUsed": disk_used,
                "diskTotal": disk_total,
                "uptime": int(r.get("uptime") or 0),
                "tags": parse_tags(r.get("tags")),
                "lock": clean_text(r.get("lock", ""), 24),
            })

        elif rtype == "storage":
            sname = clean_text(r.get("storage", ""), 64)
            node = clean_text(r.get("node", ""), 64)
            if not sname:
                continue
            shared = bool(r.get("shared", 0))
            dedup_key = f"shared:{sname}" if shared else f"{node}:{sname}"
            used = int(r.get("disk") or 0)
            total = int(r.get("maxdisk") or 0)
            avail = max(0, total - used) if total > 0 else 0
            pct = round((used / total) * 100.0, 1) if total > 0 else 0.0
            status = clean_text(r.get("status", "available"), 16).lower()
            rec = {
                "id": dedup_key,
                "storage": sname,
                "node": "Cluster" if shared else node,
                "pluginType": clean_text(r.get("plugintype", ""), 24),
                "content": clean_text(r.get("content", ""), 64),
                "status": status,
                "available": status == "available",
                "shared": shared,
                "used": used,
                "total": total,
                "avail": avail,
                "pct": pct,
                "highUsage": status == "available" and total > 0 and pct >= storage_warn_pct,
            }
            existing = storage_by_key.get(dedup_key)
            if existing is None or (not existing["available"] and rec["available"]):
                storage_by_key[dedup_key] = rec

    # Tally guest counts per node
    for g in guests:
        n = nodes_map.get(g["node"])
        if n:
            if g["running"]:
                n["runningGuests"] += 1
            else:
                n["stoppedGuests"] += 1

    guests.sort(key=lambda g: (0 if g["running"] else 1, g["vmid"]))
    guests = guests[:MAX_GUESTS]

    nodes = sorted(nodes_map.values(), key=lambda n: (0 if n["online"] else 1, n["name"].lower()))
    storage = sorted(storage_by_key.values(), key=lambda s: (-s["pct"], s["storage"].lower()))

    # Parse recent cluster tasks & backup health
    tasks: list[dict[str, Any]] = []
    failed_tasks_24h = 0
    failed_backups_24h = 0
    cutoff_24h = now - 86400
    if isinstance(tasks_raw, list):
        sorted_raw = sorted(
            [t for t in tasks_raw if isinstance(t, dict)],
            key=lambda t: int(t.get("starttime") or 0),
            reverse=True,
        )
        for t in sorted_raw[:MAX_TASKS]:
            ttype = clean_text(t.get("type", ""), 32)
            raw_status = clean_text(t.get("status", ""), 80)
            endtime = int(t.get("endtime") or 0)
            starttime = int(t.get("starttime") or 0)
            is_running = endtime == 0 and raw_status == ""
            is_ok = is_running or raw_status == "OK" or raw_status.startswith("WARNINGS:")
            is_backup = ttype == "vzdump"
            duration = max(0, (endtime if endtime > 0 else int(now)) - starttime) if starttime > 0 else 0
            vmid_str = clean_text(t.get("id", ""), 24)
            if not is_running and not is_ok and starttime >= cutoff_24h:
                failed_tasks_24h += 1
                if is_backup:
                    failed_backups_24h += 1
            tasks.append({
                "upid": clean_text(t.get("upid", ""), 140),
                "node": clean_text(t.get("node", ""), 64),
                "type": ttype,
                "label": TASK_LABELS.get(ttype, ttype or "Task"),
                "vmid": vmid_str,
                "user": clean_text(t.get("user", ""), 48),
                "status": "Running" if is_running else (raw_status or "OK"),
                "running": is_running,
                "ok": is_ok,
                "isBackup": is_backup,
                "startTime": starttime,
                "endTime": endtime,
                "durationSec": duration,
            })

    online_nodes = sum(1 for n in nodes if n["online"])
    offline_nodes = len(nodes) - online_nodes
    running_guests = sum(1 for g in guests if g["running"])
    high_storage = sum(1 for s in storage if s["highUsage"])

    return {
        "cluster": {
            "name": cluster_name or (nodes[0]["name"] if nodes else "Proxmox VE"),
            "quorate": quorate,
            "nodesTotal": len(nodes),
            "nodesOnline": online_nodes,
            "guestsTotal": len(guests),
            "guestsRunning": running_guests,
        },
        "nodes": nodes,
        "guests": guests,
        "storage": storage,
        "tasks": tasks,
        "alerts": {
            "offlineNodes": offline_nodes,
            "failedTasks24h": failed_tasks_24h,
            "failedBackups24h": failed_backups_24h,
            "highStorageCount": high_storage,
        },
    }


def cmd_config_status(creds_path: str = CREDS_PATH, ca_path: str = CA_PATH) -> dict[str, Any]:
    creds = _read_creds(creds_path)
    host = str(creds.get("host", "")).strip()
    port = int(creds.get("port") or 8006)
    token = str(creds.get("token", "")).strip()
    pin = normalize_fingerprint(creds.get("pinnedFingerprint", ""))
    configured = bool(host and token)
    return {
        "ok": True,
        "configured": configured,
        "host": host,
        "port": port,
        "baseUrl": f"https://{host}:{port}" if host else "",
        "tokenId": token_public_id(token) if configured else "",
        "tlsMode": _tls_mode(pin, ca_path) if configured else "system-ca",
        "pinnedFingerprint": format_fingerprint(pin),
        "hasCustomCa": os.path.isfile(ca_path) and not os.path.islink(ca_path),
        "tools": detect_tools(),
    }


def cmd_save_config(creds_path: str = CREDS_PATH, ca_path: str = CA_PATH) -> dict[str, Any]:
    raw = sys.stdin.read(16384)
    try:
        payload = json.loads(raw or "{}")
    except ValueError:
        return {"ok": False, "error": "Invalid JSON configuration payload."}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Invalid configuration payload."}

    existing = _read_creds(creds_path)
    host_raw = str(payload.get("host") or existing.get("host") or "").strip()
    host, port, herr = parse_host_input(host_raw)
    if herr:
        return {"ok": False, "error": herr}

    tok_raw = normalize_pve_token(payload.get("token") or "")
    if not tok_raw:
        tok_raw = str(existing.get("token") or "").strip()
    if not is_valid_pve_token(tok_raw):
        return {
            "ok": False,
            "error": "Token must look like user@pam!tokenid=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
        }

    pin_in = normalize_fingerprint(payload.get("pinFingerprint") or "")
    if not pin_in and existing.get("host") == host and int(existing.get("port") or 8006) == port:
        pin_in = normalize_fingerprint(existing.get("pinnedFingerprint") or "")
    if payload.get("clearPin"):
        pin_in = ""

    status, ver_data, err, tls_untrusted = pve_request(
        host, port, tok_raw, "GET", "/api2/json/version", pinned_hex=pin_in, ca_path=ca_path, timeout=5.5
    )
    if tls_untrusted:
        cert_info = inspect_peer_certificate(host, port, timeout=4.0)
        return {
            "ok": False,
            "tlsUntrusted": True,
            "host": host,
            "port": port,
            "fingerprintHex": cert_info.get("fingerprintHex", ""),
            "fingerprint": cert_info.get("fingerprint", ""),
            "error": "Self-signed TLS certificate detected. Verify the SHA-256 fingerprint below and click Trust & Pin.",
        }
    if err or status != 200:
        return {"ok": False, "error": err or f"Could not reach Proxmox API ({status})."}

    _write_creds(
        {
            "host": host,
            "port": port,
            "token": tok_raw,
            "pinnedFingerprint": pin_in,
        },
        creds_path=creds_path,
    )
    ver_str = ""
    if isinstance(ver_data, dict):
        ver_str = clean_text(ver_data.get("version", ""), 24)
    return {
        "ok": True,
        "configured": True,
        "host": host,
        "port": port,
        "baseUrl": f"https://{host}:{port}",
        "tokenId": token_public_id(tok_raw),
        "tlsMode": _tls_mode(pin_in, ca_path),
        "pinnedFingerprint": format_fingerprint(pin_in),
        "pveVersion": ver_str,
    }


def cmd_clear_config(creds_path: str = CREDS_PATH) -> dict[str, Any]:
    try:
        if os.path.exists(creds_path):
            os.unlink(creds_path)
    except OSError as exc:
        return {"ok": False, "error": clean_text(str(exc), 120)}
    return {"ok": True, "configured": False}


def cmd_snapshot(full: bool, storage_warn_pct: int, creds_path: str = CREDS_PATH, ca_path: str = CA_PATH) -> dict[str, Any]:
    creds = _read_creds(creds_path)
    host = str(creds.get("host", "")).strip()
    port = int(creds.get("port") or 8006)
    token = str(creds.get("token", "")).strip()
    pin = normalize_fingerprint(creds.get("pinnedFingerprint", ""))
    tools = detect_tools()

    if not host or not token:
        return {
            "ok": True,
            "configured": False,
            "host": "",
            "port": 8006,
            "baseUrl": "",
            "tokenId": "",
            "tlsMode": "system-ca",
            "pinnedFingerprint": "",
            "tools": tools,
            "cluster": {"name": "Proxmox VE", "quorate": True, "nodesTotal": 0, "nodesOnline": 0, "guestsTotal": 0, "guestsRunning": 0},
            "nodes": [],
            "guests": [],
            "storage": [],
            "tasks": [],
            "alerts": {"offlineNodes": 0, "failedTasks24h": 0, "failedBackups24h": 0, "highStorageCount": 0},
        }

    # Fetch core cluster resources, cluster status, and recent tasks concurrently
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        f_res = ex.submit(pve_request, host, port, token, "GET", "/api2/json/cluster/resources", None, pin, ca_path, 5.5)
        f_stat = ex.submit(pve_request, host, port, token, "GET", "/api2/json/cluster/status", None, pin, ca_path, 4.5)
        f_tasks = ex.submit(pve_request, host, port, token, "GET", "/api2/json/cluster/tasks", None, pin, ca_path, 4.5)

        r_code, res_data, r_err, r_untrusted = f_res.result()
        _, stat_data, _, _ = f_stat.result()
        _, tasks_data, _, _ = f_tasks.result()

    if r_untrusted:
        cert_info = inspect_peer_certificate(host, port, timeout=4.0)
        return {
            "ok": False,
            "configured": True,
            "tlsUntrusted": True,
            "host": host,
            "port": port,
            "baseUrl": f"https://{host}:{port}",
            "tokenId": token_public_id(token),
            "fingerprintHex": cert_info.get("fingerprintHex", ""),
            "fingerprint": cert_info.get("fingerprint", ""),
            "error": r_err or "TLS certificate changed or untrusted.",
            "tools": tools,
        }

    if r_err or r_code != 200:
        return {
            "ok": False,
            "configured": True,
            "host": host,
            "port": port,
            "baseUrl": f"https://{host}:{port}",
            "tokenId": token_public_id(token),
            "tlsMode": _tls_mode(pin, ca_path),
            "pinnedFingerprint": format_fingerprint(pin),
            "error": r_err or f"Proxmox API returned HTTP {r_code}.",
            "tools": tools,
        }

    # Optional per-node details (loadavg, PVE version) when popup is open
    node_details: dict[str, dict[str, Any]] = {}
    if full and isinstance(res_data, list):
        online_node_names = [
            clean_text(r.get("node", ""), 64)
            for r in res_data
            if isinstance(r, dict) and r.get("type") == "node" and r.get("status") == "online" and NODE_RE.match(str(r.get("node", "")))
        ][:8]
        if online_node_names:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                futs = {
                    ex.submit(pve_request, host, port, token, "GET", f"/api2/json/nodes/{n}/status", None, pin, ca_path, 3.5): n
                    for n in online_node_names
                }
                for fut in concurrent.futures.as_completed(futs):
                    n = futs[fut]
                    try:
                        sc, nd, _, _ = fut.result()
                        if sc == 200 and isinstance(nd, dict):
                            node_details[n] = nd
                    except Exception:
                        pass

    parsed = parse_cluster_resources(
        res_data,
        cluster_status=stat_data,
        node_details=node_details,
        tasks_raw=tasks_data,
        storage_warn_pct=storage_warn_pct,
    )
    parsed["ok"] = True
    parsed["configured"] = True
    parsed["host"] = host
    parsed["port"] = port
    parsed["baseUrl"] = f"https://{host}:{port}"
    parsed["tokenId"] = token_public_id(token)
    parsed["tlsMode"] = _tls_mode(pin, ca_path)
    parsed["pinnedFingerprint"] = format_fingerprint(pin)
    parsed["tools"] = tools
    return parsed


def _require_guest_args(node: str, gtype: str, vmid: int) -> str:
    if not NODE_RE.match(node or ""):
        return "Invalid Proxmox node name."
    if gtype not in ("qemu", "lxc"):
        return "Guest type must be qemu or lxc."
    if not (1 <= vmid <= 999999999):
        return "Invalid VMID."
    return ""


def cmd_guest_action(node: str, gtype: str, vmid: int, action: str, creds_path: str = CREDS_PATH, ca_path: str = CA_PATH) -> dict[str, Any]:
    err = _require_guest_args(node, gtype, vmid)
    if err:
        return {"ok": False, "error": err}
    if action not in ("start", "shutdown", "reboot", "stop"):
        return {"ok": False, "error": "Unsupported power action."}
    creds = _read_creds(creds_path)
    host, port, token = str(creds.get("host", "")), int(creds.get("port") or 8006), str(creds.get("token", ""))
    pin = normalize_fingerprint(creds.get("pinnedFingerprint", ""))
    if not host or not token:
        return {"ok": False, "error": "Proxmox API is not configured."}
    path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/status/{action}"
    code, data, req_err, _ = pve_request(host, port, token, "POST", path, None, pin, ca_path, 8.0)
    if req_err or code != 200:
        return {
            "ok": False,
            "readOnly": code == 403,
            "error": "Token is read-only (needs VM.PowerMgmt privilege)." if code == 403 else (req_err or f"Action failed ({code})."),
        }
    return {"ok": True, "upid": clean_text(data, 140), "action": action, "vmid": vmid}


def cmd_guest_snapshots(node: str, gtype: str, vmid: int, creds_path: str = CREDS_PATH, ca_path: str = CA_PATH) -> dict[str, Any]:
    err = _require_guest_args(node, gtype, vmid)
    if err:
        return {"ok": False, "error": err}
    creds = _read_creds(creds_path)
    host, port, token = str(creds.get("host", "")), int(creds.get("port") or 8006), str(creds.get("token", ""))
    pin = normalize_fingerprint(creds.get("pinnedFingerprint", ""))
    if not host or not token:
        return {"ok": False, "error": "Proxmox API is not configured."}
    path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/snapshot"
    code, data, req_err, _ = pve_request(host, port, token, "GET", path, None, pin, ca_path, 6.0)
    if req_err or code != 200:
        return {"ok": False, "error": req_err or f"Could not list snapshots ({code})."}
    snaps: list[dict[str, Any]] = []
    if isinstance(data, list):
        for s in data:
            if not isinstance(s, dict):
                continue
            sname = clean_text(s.get("name", ""), 48)
            if not sname or sname == "current":
                continue
            snaps.append({
                "name": sname,
                "description": clean_text(s.get("description", ""), 120),
                "snaptime": int(s.get("snaptime") or 0),
                "vmstate": bool(s.get("vmstate", 0)),
                "parent": clean_text(s.get("parent", ""), 48),
            })
    snaps.sort(key=lambda x: x["snaptime"], reverse=True)
    return {"ok": True, "node": node, "type": gtype, "vmid": vmid, "snapshots": snaps[:30]}


def cmd_snapshot_op(
    op: str,
    node: str,
    gtype: str,
    vmid: int,
    snap_name: str,
    description: str = "",
    creds_path: str = CREDS_PATH,
    ca_path: str = CA_PATH,
) -> dict[str, Any]:
    err = _require_guest_args(node, gtype, vmid)
    if err:
        return {"ok": False, "error": err}
    if not SNAP_RE.match(snap_name or ""):
        return {"ok": False, "error": "Snapshot name must start with a letter and use only letters, digits, _ or - (max 40)."}
    creds = _read_creds(creds_path)
    host, port, token = str(creds.get("host", "")), int(creds.get("port") or 8006), str(creds.get("token", ""))
    pin = normalize_fingerprint(creds.get("pinnedFingerprint", ""))
    if not host or not token:
        return {"ok": False, "error": "Proxmox API is not configured."}

    if op == "create":
        path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/snapshot"
        params = {"snapname": snap_name, "description": clean_text(description, 120)}
        code, data, req_err, _ = pve_request(host, port, token, "POST", path, params, pin, ca_path, 8.0)
    elif op == "rollback":
        path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/snapshot/{snap_name}/rollback"
        code, data, req_err, _ = pve_request(host, port, token, "POST", path, None, pin, ca_path, 8.0)
    elif op == "delete":
        path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/snapshot/{snap_name}"
        code, data, req_err, _ = pve_request(host, port, token, "DELETE", path, None, pin, ca_path, 8.0)
    else:
        return {"ok": False, "error": "Unknown snapshot operation."}

    if req_err or code != 200:
        return {
            "ok": False,
            "readOnly": code == 403,
            "error": "Token lacks VM.Snapshot privilege (403)." if code == 403 else (req_err or f"Snapshot {op} failed ({code})."),
        }
    return {"ok": True, "op": op, "name": snap_name, "upid": clean_text(data, 140)}


def emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    sys.stdout.write("\n")
    sys.stdout.flush()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="prox_helper.py", add_help=False)
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("config-status")
    sub.add_parser("save-config")
    sub.add_parser("clear-config")

    p_cert = sub.add_parser("inspect-cert")
    p_cert.add_argument("--host", required=True)
    p_cert.add_argument("--port", type=int, default=8006)

    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("--full", action="store_true")
    p_snap.add_argument("--storage-warn-pct", type=int, default=85)

    p_act = sub.add_parser("guest-action")
    p_act.add_argument("--node", required=True)
    p_act.add_argument("--type", required=True, dest="gtype")
    p_act.add_argument("--vmid", type=int, required=True)
    p_act.add_argument("--action", required=True)

    p_gs = sub.add_parser("guest-snapshots")
    p_gs.add_argument("--node", required=True)
    p_gs.add_argument("--type", required=True, dest="gtype")
    p_gs.add_argument("--vmid", type=int, required=True)

    for op_name in ("snapshot-create", "snapshot-rollback", "snapshot-delete"):
        p_op = sub.add_parser(op_name)
        p_op.add_argument("--node", required=True)
        p_op.add_argument("--type", required=True, dest="gtype")
        p_op.add_argument("--vmid", type=int, required=True)
        p_op.add_argument("--name", required=True)
        if op_name == "snapshot-create":
            p_op.add_argument("--description", default="")

    try:
        args = parser.parse_args(argv)
    except SystemExit:
        emit({"ok": False, "error": "Invalid arguments."})
        return 2

    if args.cmd == "config-status":
        emit(cmd_config_status())
        return 0
    if args.cmd == "save-config":
        emit(cmd_save_config())
        return 0
    if args.cmd == "clear-config":
        emit(cmd_clear_config())
        return 0
    if args.cmd == "inspect-cert":
        host, port, err = parse_host_input(f"{args.host}:{args.port}" if ":" not in args.host else args.host)
        if err:
            emit({"ok": False, "error": err})
            return 0
        emit(inspect_peer_certificate(host, port))
        return 0
    if args.cmd == "snapshot":
        emit(cmd_snapshot(args.full, args.storage_warn_pct))
        return 0
    if args.cmd == "guest-action":
        emit(cmd_guest_action(args.node, args.gtype, args.vmid, args.action))
        return 0
    if args.cmd == "guest-snapshots":
        emit(cmd_guest_snapshots(args.node, args.gtype, args.vmid))
        return 0
    if args.cmd == "snapshot-create":
        emit(cmd_snapshot_op("create", args.node, args.gtype, args.vmid, args.name, args.description))
        return 0
    if args.cmd == "snapshot-rollback":
        emit(cmd_snapshot_op("rollback", args.node, args.gtype, args.vmid, args.name))
        return 0
    if args.cmd == "snapshot-delete":
        emit(cmd_snapshot_op("delete", args.node, args.gtype, args.vmid, args.name))
        return 0

    emit({"ok": False, "error": "Unknown subcommand."})
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
