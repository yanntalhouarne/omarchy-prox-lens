#!/usr/bin/env python3
"""
ProxLens helper for Omarchy.

Pure Python 3 stdlib only. Supports one or multiple independent Proxmox VE
servers/clusters concurrently over HTTPS with strict TLS verification (system CA,
optional ~/.config/omarchy/prox-lens/ca.pem, or explicit per-server TOFU SHA-256
certificate pinning).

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
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any

CONFIG_DIR = os.path.expanduser("~/.config/omarchy/prox-lens")
CREDS_PATH = os.path.join(CONFIG_DIR, "credentials.json")
CA_PATH = os.path.join(CONFIG_DIR, "ca.pem")

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
READ_CHUNK_BYTES = 16384
SERVER_POLL_DEADLINE_SEC = 10.0
MAX_SERVERS = 8
MAX_GUESTS = 240
MAX_TASKS = 50

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SERVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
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


def make_server_id(label: str, host: str, port: int) -> str:
    base = re.sub(r"[^a-z0-9._-]+", "-", f"{label or host}-{port}".lower()).strip("-._")
    if not base or not base[0].isalnum():
        base = "pve-" + hashlib.sha256(f"{host}:{port}".encode("utf-8")).hexdigest()[:8]
    return base[:56]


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


def normalize_pve_token(raw: str) -> str:
    s = str(raw or "").strip()
    if s.lower().startswith("pveapitoken="):
        s = s[len("pveapitoken=") :].strip()
    return s


def is_valid_pve_token(raw: str) -> bool:
    return bool(PVE_TOKEN_RE.match(normalize_pve_token(raw)))


def token_public_id(token: str) -> str:
    if "=" in token:
        return clean_text(token.split("=", 1)[0], 80)
    return ""


def _read_servers(creds_path: str = CREDS_PATH) -> list[dict[str, Any]]:
    """Read v2 multi-server credentials (or transparently upgrade v1 single-server JSON)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(creds_path, flags)
    except OSError:
        return []
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.getuid()
            or (st.st_mode & 0o077) != 0
            or st.st_size > 32768
        ):
            return []
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            data = json.load(fh)
        if not isinstance(data, dict):
            return []
    except (OSError, ValueError):
        return []
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    raw_list: list[Any] = []
    if isinstance(data.get("servers"), list):
        raw_list = data["servers"]
    elif data.get("host") and data.get("token"):
        # Seamless migration of v1 single-server credentials
        raw_list = [data]

    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in raw_list[:MAX_SERVERS]:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "").strip()
        token = normalize_pve_token(item.get("token") or "")
        if not host or not token:
            continue
        try:
            port = int(item.get("port") or 8006)
        except (TypeError, ValueError):
            port = 8006
        if not (1 <= port <= 65535):
            port = 8006
        label = clean_text(item.get("label") or host, 40)
        sid = str(item.get("id") or "").strip()
        if not sid or not SERVER_ID_RE.match(sid) or sid in seen_ids:
            sid = make_server_id(label, host, port)
            n = 2
            base_sid = sid
            while sid in seen_ids:
                sid = f"{base_sid[:50]}-{n}"
                n += 1
        seen_ids.add(sid)
        out.append({
            "id": sid,
            "label": label,
            "host": host,
            "port": port,
            "token": token,
            "pinnedFingerprint": normalize_fingerprint(item.get("pinnedFingerprint") or ""),
        })
    return out


def _write_servers(servers: list[dict[str, Any]], creds_path: str = CREDS_PATH) -> None:
    parent = os.path.dirname(creds_path) or "."
    if os.path.islink(parent):
        raise OSError("Refusing to write credentials into a symlinked directory.")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    pst = os.lstat(parent)
    if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.getuid():
        raise OSError("Refusing to write credentials into an untrusted directory.")
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=".creds-", suffix=".tmp", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            json.dump({"version": 2, "servers": servers[:MAX_SERVERS]}, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, creds_path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _find_server(servers: list[dict[str, Any]], server_id: str) -> dict[str, Any] | None:
    if not servers:
        return None
    if server_id:
        for s in servers:
            if s["id"] == server_id:
                return s
        return None
    return servers[0]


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


def _resolve_ca_file(server_id: str, ca_path: str = CA_PATH) -> str:
    if server_id and SERVER_ID_RE.match(server_id):
        per_srv = os.path.join(os.path.dirname(ca_path), f"ca-{server_id}.pem")
        if os.path.isfile(per_srv) and not os.path.islink(per_srv):
            return per_srv
    if os.path.isfile(ca_path) and not os.path.islink(ca_path):
        return ca_path
    return ""


def _tls_mode(pinned_hex: str, server_id: str = "", ca_path: str = CA_PATH) -> str:
    if _resolve_ca_file(server_id, ca_path):
        return "ca-file"
    if normalize_fingerprint(pinned_hex):
        return "pinned"
    return "system-ca"


def _remaining_deadline(deadline: float) -> float:
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TimeoutError("Request exceeded total deadline.")
    return rem


def _read_response_with_deadline(
    resp: http.client.HTTPResponse,
    conn: http.client.HTTPSConnection,
    max_bytes: int,
    deadline: float,
) -> tuple[bytes, bool]:
    """Read an HTTP response body bounded by both total byte cap and total wall-clock deadline."""
    chunks: list[bytes] = []
    total = 0
    while True:
        rem = _remaining_deadline(deadline)
        if conn.sock is not None:
            conn.sock.settimeout(max(0.05, rem))
        want = min(READ_CHUNK_BYTES, max_bytes + 1 - total)
        if want <= 0:
            return b"".join(chunks), True
        part = resp.read(want)
        if not part:
            break
        total += len(part)
        if total > max_bytes:
            return b"", True
        chunks.append(part)
        if time.monotonic() >= deadline:
            raise TimeoutError("Request exceeded total deadline.")
    return b"".join(chunks), False


def pve_request(
    host: str,
    port: int,
    token: str,
    method: str,
    api_path: str,
    params: dict[str, Any] | None = None,
    pinned_hex: str = "",
    server_id: str = "",
    ca_path: str = CA_PATH,
    timeout: float = 5.5,
    total_deadline: float | None = None,
) -> tuple[int, Any, str, bool]:
    """
    Execute an authenticated HTTPS request against Proxmox VE API v2 with both
    socket inactivity timeout and a strict total wall-clock deadline.
    Returns (http_status, data_payload, error_msg, tls_untrusted).
    """
    budget = max(0.2, float(total_deadline if total_deadline is not None else timeout))
    deadline = time.monotonic() + budget
    ca_file = _resolve_ca_file(server_id, ca_path)
    mode = "ca-file" if ca_file else ("pinned" if normalize_fingerprint(pinned_hex) else "system-ca")
    conn: http.client.HTTPSConnection | None = None
    try:
        sock_timeout = min(max(0.2, float(timeout)), _remaining_deadline(deadline))
        if mode == "ca-file":
            ctx = ssl.create_default_context(cafile=ca_file)
            conn = http.client.HTTPSConnection(host, port=port, timeout=sock_timeout, context=ctx)
        elif mode == "pinned":
            conn = _PinnedHTTPSConnection(host, port=port, pinned_hex=pinned_hex, timeout=sock_timeout)
        else:
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, port=port, timeout=sock_timeout, context=ctx)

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

        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(max(0.05, _remaining_deadline(deadline)))
        conn.request(method, req_path, body=body, headers=headers)
        if conn.sock is not None:
            conn.sock.settimeout(max(0.05, _remaining_deadline(deadline)))
        resp = conn.getresponse()
        raw, exceeded = _read_response_with_deadline(resp, conn, MAX_RESPONSE_BYTES, deadline)
        if exceeded:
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
    except (socket.timeout, TimeoutError):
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
    server_id: str = "default",
    server_label: str = "",
    server_base_url: str = "",
    server_host: str = "",
) -> dict[str, Any]:
    """
    Pure transformation turning raw Proxmox VE API payloads from one server/cluster
    into ProxLens's normalized multi-server model. Directly unit-testable without a live server.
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

    s_label = clean_text(server_label or cluster_name or server_host or server_id, 40)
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
                parts = pve_ver.split("/")
                if len(parts) >= 2:
                    pve_ver = f"PVE {parts[1]}"
            nodes_map[nname] = {
                "id": f"{server_id}:{nname}",
                "serverId": server_id,
                "serverLabel": s_label,
                "serverBaseUrl": server_base_url,
                "serverHost": server_host,
                "name": nname,
                "status": status,
                "online": status == "online",
                "ip": node_ips.get(nname, "") or server_host,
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
                "id": f"{server_id}:{node}:{rtype}:{vmid}",
                "serverId": server_id,
                "serverLabel": s_label,
                "serverBaseUrl": server_base_url,
                "serverHost": server_host,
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
            dedup_key = f"{server_id}:shared:{sname}" if shared else f"{server_id}:{node}:{sname}"
            used = int(r.get("disk") or 0)
            total = int(r.get("maxdisk") or 0)
            avail = max(0, total - used) if total > 0 else 0
            pct = round((used / total) * 100.0, 1) if total > 0 else 0.0
            status = clean_text(r.get("status", "available"), 16).lower()
            rec = {
                "id": dedup_key,
                "serverId": server_id,
                "serverLabel": s_label,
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

    for g in guests:
        n = nodes_map.get(g["node"])
        if n:
            if g["running"]:
                n["runningGuests"] += 1
            else:
                n["stoppedGuests"] += 1

    guests.sort(key=lambda g: (0 if g["running"] else 1, g["vmid"]))
    nodes = sorted(nodes_map.values(), key=lambda n: (0 if n["online"] else 1, n["name"].lower()))
    storage = sorted(storage_by_key.values(), key=lambda s: (-s["pct"], s["storage"].lower()))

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
                "serverId": server_id,
                "serverLabel": s_label,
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
            "name": cluster_name or (nodes[0]["name"] if nodes else s_label),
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


def _extract_cert_cn_der(der: bytes) -> str:
    """
    Extract Subject CommonName (OID 2.5.4.3) from a DER-encoded X.509 certificate
    using pure Python stdlib. Picks the last non-CA CN (leaf subject comes after issuer).
    """
    if not der:
        return ""
    oid = b"\x06\x03\x55\x04\x03"
    pos = 0
    cns: list[str] = []
    while True:
        idx = der.find(oid, pos)
        if idx < 0:
            break
        pos = idx + len(oid)
        if pos + 2 > len(der):
            break
        tag = der[pos]
        length = der[pos + 1]
        # UTF8String (0x0c), PrintableString (0x13), IA5String (0x16), TeletexString (0x14)
        if tag in (0x0C, 0x13, 0x14, 0x16) and length < 128 and pos + 2 + length <= len(der):
            val = der[pos + 2 : pos + 2 + length].decode("utf-8", "replace").strip()
            if val:
                cns.append(val)
    for cn in reversed(cns):
        if "proxmox virtual environment" not in cn.lower() and "ca" not in cn.lower():
            return clean_text(cn, 64)
    return clean_text(cns[-1], 64) if cns else ""


def _probe_proxmox_endpoint(ip: str, port: int = 8006, timeout: float = 1.6) -> dict[str, Any] | None:
    """
    Probe TCP port 8006 over TLS and positively verify Proxmox VE (`pve-api-daemon`
    HTTP Server header or Proxmox VE certificate). Zero credentials sent.
    """
    t0 = time.monotonic()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with ctx.wrap_socket(raw_sock, server_hostname=ip) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
                if not der:
                    return None
                fp = hashlib.sha256(der).hexdigest().lower()
                is_pve_cert = b"Proxmox Virtual Environment" in der
                tls_sock.sendall(
                    f"HEAD / HTTP/1.1\r\nHost: {ip}:{port}\r\nConnection: close\r\n\r\n".encode("ascii", "ignore")
                )
                head = tls_sock.recv(1024).decode("latin1", "replace")
                server_hdr = ""
                for line in head.splitlines():
                    if line.lower().startswith("server:"):
                        server_hdr = clean_text(line.split(":", 1)[1], 64)
                        break
                if "pve-api-daemon" not in server_hdr.lower() and not is_pve_cert:
                    return None
                ms = max(1, int(round((time.monotonic() - t0) * 1000)))
                cn = _extract_cert_cn_der(der)
                return {
                    "ip": ip,
                    "port": port,
                    "cn": cn,
                    "serverHeader": server_hdr,
                    "latencyMs": ms,
                    "fingerprintHex": fp,
                    "fingerprint": format_fingerprint(fp),
                }
    except OSError:
        return None


def _get_self_ips_and_wg() -> tuple[set[str], list[str]]:
    self_ips: set[str] = {"127.0.0.1", "::1"}
    wg_ifaces: list[str] = []
    ip_bin = shutil.which("ip")
    if not ip_bin:
        return self_ips, wg_ifaces
    try:
        res = subprocess.run([ip_bin, "-j", "addr", "show"], capture_output=True, text=True, timeout=1.5, check=False)
        if res.returncode == 0:
            arr = json.loads(res.stdout or "[]")
            if isinstance(arr, list):
                for iface in arr:
                    if not isinstance(iface, dict):
                        continue
                    iname = str(iface.get("ifname") or "")
                    if iname.startswith("wg"):
                        wg_ifaces.append(iname)
                    for ai in iface.get("addr_info") or []:
                        if isinstance(ai, dict) and ai.get("local"):
                            self_ips.add(str(ai["local"]))
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return self_ips, wg_ifaces


def parse_discovery_candidates(
    neigh_json: str,
    ts_json: str,
    nb_json: str,
    wg_routes_json: str,
    self_ips: set[str],
    etc_hosts_text: str = "",
) -> list[dict[str, str]]:
    """
    Pure candidate collector combining Tailscale/Headscale, NetBird, WireGuard,
    ZeroTier (`zt*`), LAN neighbors, and `/etc/hosts` IPv4 targets.
    """
    by_ip: dict[str, dict[str, str]] = {}

    def add_cand(ip_raw: str, name: str, source: str, priority: int) -> None:
        ip_s = str(ip_raw or "").strip().split("/", 1)[0]
        if not ip_s or ip_s in self_ips:
            return
        try:
            addr = ipaddress.ip_address(ip_s)
            if addr.version != 4 or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_unspecified:
                return
        except ValueError:
            return
        clean_name = clean_text(name, 48)
        prev = by_ip.get(ip_s)
        if prev is None or priority < int(prev["_prio"]):
            by_ip[ip_s] = {
                "ip": ip_s,
                "name": clean_name or (prev["name"] if prev else ""),
                "source": source,
                "_prio": str(priority),
            }
        elif clean_name and not prev["name"]:
            prev["name"] = clean_name

    # 1. Tailscale / Headscale online peers
    try:
        ts_obj = json.loads(ts_json or "{}")
        if isinstance(ts_obj, dict):
            self_ts = set()
            self_obj = ts_obj.get("Self")
            if isinstance(self_obj, dict):
                for sip in self_obj.get("TailscaleIPs") or []:
                    self_ts.add(str(sip))
            peers = ts_obj.get("Peer") or {}
            if isinstance(peers, dict):
                for p in peers.values():
                    if not isinstance(p, dict) or not p.get("Online"):
                        continue
                    ips = [str(x) for x in (p.get("TailscaleIPs") or []) if ":" not in str(x)]
                    if not ips or ips[0] in self_ts:
                        continue
                    dns_short = str(p.get("DNSName") or "").strip(".").split(".", 1)[0]
                    add_cand(ips[0], dns_short or str(p.get("HostName") or ""), "tailscale", 1)
    except ValueError:
        pass

    # 2. NetBird connected peers
    try:
        nb_obj = json.loads(nb_json or "{}")
        if isinstance(nb_obj, dict):
            self_nb = str(nb_obj.get("netbirdIp") or "").split("/", 1)[0]
            details = (nb_obj.get("peers") or {}).get("details") or []
            if isinstance(details, list):
                for p in details:
                    if not isinstance(p, dict) or str(p.get("status", "")).lower() != "connected":
                        continue
                    nip = str(p.get("netbirdIp") or "").split("/", 1)[0]
                    if not nip or nip == self_nb:
                        continue
                    fqdn = str(p.get("fqdn") or "").strip(".").split(".", 1)[0]
                    add_cand(nip, fqdn, "netbird", 1)
    except ValueError:
        pass

    # 3. WireGuard /32 peer routes
    try:
        wgr = json.loads(wg_routes_json or "[]")
        if isinstance(wgr, list):
            for r in wgr:
                if not isinstance(r, dict):
                    continue
                if not str(r.get("dev") or "").startswith("wg"):
                    continue
                dst = str(r.get("dst") or "").strip()
                if "/" in dst:
                    host_p, pfx = dst.split("/", 1)
                    if pfx != "32":
                        continue
                    dst = host_p
                add_cand(dst, "", "wireguard", 2)
    except ValueError:
        pass

    # 4. ZeroTier (`zt*`) and LAN kernel neighbor table
    try:
        neigh = json.loads(neigh_json or "[]")
        if isinstance(neigh, list):
            for entry in neigh:
                if not isinstance(entry, dict):
                    continue
                dst = str(entry.get("dst") or "").strip()
                dev = str(entry.get("dev") or "").strip()
                states = {str(x).upper() for x in (entry.get("state") or [])}
                if "FAILED" in states or "INCOMPLETE" in states:
                    continue
                is_zt = dev.startswith("zt")
                add_cand(dst, "", "zerotier" if is_zt else "lan", 2 if is_zt else 3)
    except ValueError:
        pass

    # 5. Local /etc/hosts entries (named LAN/VPN hosts)
    for line in (etc_hosts_text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2:
            ip_s = parts[0]
            hname = parts[1]
            if not hname.lower().startswith("localhost"):
                add_cand(ip_s, hname, "lan", 4)

    out = []
    for rec in by_ip.values():
        rec.pop("_prio", None)
        out.append(rec)
    return out[:64]


def cmd_discover_servers(creds_path: str = CREDS_PATH) -> dict[str, Any]:
    """
    On-demand Proxmox VE auto-discovery across ZeroTier, Tailscale/Headscale,
    NetBird, WireGuard, Avahi/LAN, and /etc/hosts. Positively verifies port 8006
    serves `pve-api-daemon` without sending any credentials.
    """
    self_ips, wg_ifaces = _get_self_ips_and_wg()
    ip_bin = shutil.which("ip")
    neigh_raw = ""
    wg_raw = ""
    ts_raw = ""
    nb_raw = ""

    if ip_bin:
        try:
            r = subprocess.run([ip_bin, "-j", "neigh", "show"], capture_output=True, text=True, timeout=1.5, check=False)
            if r.returncode == 0:
                neigh_raw = r.stdout
        except (OSError, subprocess.SubprocessError):
            pass
        if wg_ifaces:
            try:
                r = subprocess.run([ip_bin, "-j", "route", "show"], capture_output=True, text=True, timeout=1.5, check=False)
                if r.returncode == 0:
                    wg_raw = r.stdout
            except (OSError, subprocess.SubprocessError):
                pass

    ts_bin = shutil.which("tailscale")
    if ts_bin:
        try:
            r = subprocess.run([ts_bin, "status", "--json"], capture_output=True, text=True, timeout=2.0, check=False)
            if r.returncode == 0:
                ts_raw = r.stdout
        except (OSError, subprocess.SubprocessError):
            pass

    nb_bin = shutil.which("netbird")
    if nb_bin:
        try:
            r = subprocess.run([nb_bin, "status", "--json"], capture_output=True, text=True, timeout=2.0, check=False)
            if r.returncode == 0:
                nb_raw = r.stdout
        except (OSError, subprocess.SubprocessError):
            pass

    etc_hosts = ""
    try:
        with open("/etc/hosts", "r", encoding="utf-8", errors="replace") as fh:
            etc_hosts = fh.read(32768)
    except OSError:
        pass

    candidates = parse_discovery_candidates(neigh_raw, ts_raw, nb_raw, wg_raw, self_ips, etc_hosts)

    # Also merge Avahi mDNS LAN hosts (`_ssh._tcp` / `_https._tcp`)
    avahi_bin = shutil.which("avahi-browse")
    if avahi_bin:
        seen_ips = {c["ip"] for c in candidates}
        for svc in ("_https._tcp", "_ssh._tcp"):
            try:
                r = subprocess.run([avahi_bin, "-tpr", svc], capture_output=True, text=True, timeout=1.4, check=False)
                if r.returncode == 0:
                    for line in r.stdout.splitlines():
                        parts = line.split(";")
                        if len(parts) >= 9 and parts[0] == "=" and parts[2] == "IPv4":
                            aip = parts[7].strip()
                            ahost = parts[6].strip().removesuffix(".local")
                            if aip and aip not in self_ips and aip not in seen_ips:
                                seen_ips.add(aip)
                                candidates.append({"ip": aip, "name": clean_text(ahost, 48), "source": "lan"})
            except (OSError, subprocess.SubprocessError):
                pass

    existing_servers = _read_servers(creds_path)
    configured_hosts = {(s["host"].lower(), int(s["port"])) for s in existing_servers}
    configured_pins = {s.get("pinnedFingerprint", "") for s in existing_servers if s.get("pinnedFingerprint")}
    found: list[dict[str, Any]] = []
    if candidates:
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
            futs = {
                ex.submit(
                    _probe_proxmox_endpoint,
                    c["ip"],
                    8006,
                    2.0 if c["source"] in ("zerotier", "tailscale", "netbird", "wireguard") else 1.0,
                ): c
                for c in candidates
            }
            for fut in concurrent.futures.as_completed(futs):
                c = futs[fut]
                try:
                    pr = fut.result()
                except Exception:
                    pr = None
                if not pr:
                    continue
                label = c["name"] or pr["cn"] or c["ip"]
                is_added = (
                    (pr["ip"].lower(), pr["port"]) in configured_hosts
                    or (bool(pr["fingerprintHex"]) and pr["fingerprintHex"] in configured_pins)
                )
                found.append({
                    "ip": pr["ip"],
                    "port": pr["port"],
                    "label": clean_text(label, 40),
                    "cn": pr["cn"],
                    "source": c["source"],
                    "latencyMs": pr["latencyMs"],
                    "fingerprintHex": pr["fingerprintHex"],
                    "fingerprint": pr["fingerprint"],
                    "alreadyConfigured": is_added,
                })

    src_rank = {"zerotier": 0, "tailscale": 1, "netbird": 2, "wireguard": 3, "lan": 4}
    found.sort(key=lambda x: (
        1 if x["alreadyConfigured"] else 0,
        src_rank.get(x["source"], 5),
        x["label"].lower(),
        x["ip"],
    ))
    return {"ok": True, "servers": found, "scanned": len(candidates)}


def _public_server_meta(srv: dict[str, Any], ca_path: str = CA_PATH) -> dict[str, Any]:
    pin = srv.get("pinnedFingerprint", "")
    return {
        "id": srv["id"],
        "label": srv["label"],
        "host": srv["host"],
        "port": srv["port"],
        "baseUrl": f"https://{srv['host']}:{srv['port']}",
        "tokenId": token_public_id(srv["token"]),
        "tlsMode": _tls_mode(pin, srv["id"], ca_path),
        "pinnedFingerprint": format_fingerprint(pin),
    }


def cmd_config_status(creds_path: str = CREDS_PATH, ca_path: str = CA_PATH) -> dict[str, Any]:
    servers = _read_servers(creds_path)
    pub = [_public_server_meta(s, ca_path) for s in servers]
    first = pub[0] if pub else {}
    return {
        "ok": True,
        "configured": len(pub) > 0,
        "servers": pub,
        "host": first.get("host", ""),
        "port": first.get("port", 8006),
        "baseUrl": first.get("baseUrl", ""),
        "tokenId": first.get("tokenId", ""),
        "tlsMode": first.get("tlsMode", "system-ca"),
        "pinnedFingerprint": first.get("pinnedFingerprint", ""),
        "tools": detect_tools(),
    }


def cmd_save_config(creds_path: str = CREDS_PATH, ca_path: str = CA_PATH) -> dict[str, Any]:
    """Add or update a Proxmox server entry via stdin JSON (never places token in argv)."""
    raw = sys.stdin.read(16384)
    try:
        payload = json.loads(raw or "{}")
    except ValueError:
        return {"ok": False, "error": "Invalid JSON configuration payload."}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Invalid configuration payload."}

    servers = _read_servers(creds_path)
    req_id = str(payload.get("id") or "").strip()
    existing = _find_server(servers, req_id) if req_id else None

    host_raw = str(payload.get("host") or (existing["host"] if existing else "") or "").strip()
    host, port, herr = parse_host_input(host_raw)
    if herr:
        return {"ok": False, "error": herr}

    # Match existing server by host:port if caller didn't pass an explicit id
    if existing is None:
        for s in servers:
            if s["host"].lower() == host.lower() and int(s["port"]) == port:
                existing = s
                break

    if existing is None and len(servers) >= MAX_SERVERS:
        return {"ok": False, "error": f"Maximum of {MAX_SERVERS} Proxmox servers reached."}

    tok_raw = normalize_pve_token(payload.get("token") or "")
    if not tok_raw and existing:
        tok_raw = existing["token"]
    if not is_valid_pve_token(tok_raw):
        return {
            "ok": False,
            "error": "Enter both Token ID (e.g. root@pam!proxlens) and Secret UUID.",
        }

    label_in = clean_text(payload.get("label") or (existing["label"] if existing else "") or "", 40)
    target_id = existing["id"] if existing else make_server_id(label_in, host, port)
    if existing is None:
        used_ids = {s["id"] for s in servers}
        n = 2
        base_id = target_id
        while target_id in used_ids:
            target_id = f"{base_id[:50]}-{n}"
            n += 1

    pin_in = normalize_fingerprint(payload.get("pinFingerprint") or "")
    if not pin_in and existing and existing["host"].lower() == host.lower() and int(existing["port"]) == port:
        pin_in = existing.get("pinnedFingerprint", "")
    if payload.get("clearPin"):
        pin_in = ""

    status, ver_data, err, tls_untrusted = pve_request(
        host, port, tok_raw, "GET", "/api2/json/version", pinned_hex=pin_in, server_id=target_id, ca_path=ca_path, timeout=5.5
    )
    if tls_untrusted:
        cert_info = inspect_peer_certificate(host, port, timeout=4.0)
        return {
            "ok": False,
            "tlsUntrusted": True,
            "id": target_id,
            "label": label_in or host,
            "host": host,
            "port": port,
            "fingerprintHex": cert_info.get("fingerprintHex", ""),
            "fingerprint": cert_info.get("fingerprint", ""),
            "error": "Self-signed TLS certificate detected. Verify the SHA-256 fingerprint below and click Trust & Pin.",
        }
    if err or status != 200:
        return {"ok": False, "error": err or f"Could not reach Proxmox API ({status})."}

    # Auto-detect friendly label from node/cluster name if user left label blank
    final_label = label_in
    if not final_label:
        sc, stat_data, _, _ = pve_request(
            host, port, tok_raw, "GET", "/api2/json/cluster/status", pinned_hex=pin_in, server_id=target_id, ca_path=ca_path, timeout=3.0
        )
        if sc == 200 and isinstance(stat_data, list):
            for item in stat_data:
                if isinstance(item, dict) and item.get("name"):
                    final_label = clean_text(item["name"], 40)
                    if item.get("type") == "cluster":
                        break
    if not final_label:
        final_label = host

    rec = {
        "id": target_id,
        "label": final_label,
        "host": host,
        "port": port,
        "token": tok_raw,
        "pinnedFingerprint": pin_in,
    }
    updated = [rec if s["id"] == target_id else s for s in servers]
    if existing is None:
        updated.append(rec)
    _write_servers(updated, creds_path=creds_path)

    ver_str = clean_text(ver_data.get("version", ""), 24) if isinstance(ver_data, dict) else ""
    pub = [_public_server_meta(s, ca_path) for s in updated]
    return {
        "ok": True,
        "configured": True,
        "server": _public_server_meta(rec, ca_path),
        "servers": pub,
        "pveVersion": ver_str,
    }


def cmd_remove_server(server_id: str, creds_path: str = CREDS_PATH, ca_path: str = CA_PATH) -> dict[str, Any]:
    servers = _read_servers(creds_path)
    kept = [s for s in servers if s["id"] != server_id]
    if len(kept) == len(servers):
        return {"ok": False, "error": "Server not found."}
    if kept:
        _write_servers(kept, creds_path=creds_path)
    else:
        try:
            if os.path.exists(creds_path):
                os.unlink(creds_path)
        except OSError:
            pass
    return {
        "ok": True,
        "configured": len(kept) > 0,
        "servers": [_public_server_meta(s, ca_path) for s in kept],
    }


def cmd_clear_config(creds_path: str = CREDS_PATH) -> dict[str, Any]:
    try:
        if os.path.exists(creds_path):
            os.unlink(creds_path)
    except OSError as exc:
        return {"ok": False, "error": clean_text(str(exc), 120)}
    return {"ok": True, "configured": False, "servers": []}


def _poll_one_server(
    srv: dict[str, Any],
    full: bool,
    storage_warn_pct: int,
    ca_path: str = CA_PATH,
) -> dict[str, Any]:
    sid = srv["id"]
    label = srv["label"]
    host = srv["host"]
    port = srv["port"]
    token = srv["token"]
    pin = srv.get("pinnedFingerprint", "")
    base_url = f"https://{host}:{port}"
    meta = _public_server_meta(srv, ca_path)

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        f_res = ex.submit(pve_request, host, port, token, "GET", "/api2/json/cluster/resources", None, pin, sid, ca_path, 5.5)
        f_stat = ex.submit(pve_request, host, port, token, "GET", "/api2/json/cluster/status", None, pin, sid, ca_path, 4.5)
        f_tasks = ex.submit(pve_request, host, port, token, "GET", "/api2/json/cluster/tasks", None, pin, sid, ca_path, 4.5)

        r_code, res_data, r_err, r_untrusted = f_res.result()
        _, stat_data, _, _ = f_stat.result()
        _, tasks_data, _, _ = f_tasks.result()

    if r_untrusted:
        cert_info = inspect_peer_certificate(host, port, timeout=4.0)
        meta.update({
            "connected": False,
            "tlsUntrusted": True,
            "fingerprintHex": cert_info.get("fingerprintHex", ""),
            "fingerprint": cert_info.get("fingerprint", ""),
            "error": r_err or "TLS certificate changed or untrusted.",
            "nodesOnline": 0,
            "nodesTotal": 0,
            "guestsRunning": 0,
            "guestsTotal": 0,
        })
        return {"meta": meta, "parsed": None}

    if r_err or r_code != 200:
        meta.update({
            "connected": False,
            "tlsUntrusted": False,
            "error": r_err or f"Proxmox API returned HTTP {r_code}.",
            "nodesOnline": 0,
            "nodesTotal": 0,
            "guestsRunning": 0,
            "guestsTotal": 0,
        })
        return {"meta": meta, "parsed": None}

    node_details: dict[str, dict[str, Any]] = {}
    if full and isinstance(res_data, list):
        online_node_names = [
            clean_text(r.get("node", ""), 64)
            for r in res_data
            if isinstance(r, dict) and r.get("type") == "node" and r.get("status") == "online" and NODE_RE.match(str(r.get("node", "")))
        ][:6]
        if online_node_names:
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                futs = {
                    ex.submit(pve_request, host, port, token, "GET", f"/api2/json/nodes/{n}/status", None, pin, sid, ca_path, 3.5): n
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
        server_id=sid,
        server_label=label,
        server_base_url=base_url,
        server_host=host,
    )
    # Detect connected-but-zero-permission API tokens (Privilege Separation enabled without ACL yet)
    missing_perms = False
    if (
        parsed["cluster"]["guestsTotal"] == 0
        and len(parsed["storage"]) == 0
        and all(n["maxCpu"] == 0 for n in parsed["nodes"])
    ):
        pc, pdata, _, _ = pve_request(
            host, port, token, "GET", "/api2/json/access/permissions", None, pin, sid, ca_path, 3.0
        )
        if pc == 200 and isinstance(pdata, dict):
            has_any_audit = any(
                isinstance(v, dict) and (v.get("Sys.Audit") or v.get("VM.Audit") or v.get("Datastore.Audit"))
                for v in pdata.values()
            )
            if not has_any_audit:
                missing_perms = True

    meta.update({
        "connected": True,
        "tlsUntrusted": False,
        "missingPermissions": missing_perms,
        "error": "",
        "nodesOnline": parsed["cluster"]["nodesOnline"],
        "nodesTotal": parsed["cluster"]["nodesTotal"],
        "guestsRunning": parsed["cluster"]["guestsRunning"],
        "guestsTotal": parsed["cluster"]["guestsTotal"],
    })
    return {"meta": meta, "parsed": parsed}


def merge_server_snapshots(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge polled results from 1..N Proxmox servers into one unified dashboard payload."""
    servers_meta: list[dict[str, Any]] = []
    all_nodes: list[dict[str, Any]] = []
    all_guests: list[dict[str, Any]] = []
    all_storage: list[dict[str, Any]] = []
    all_tasks: list[dict[str, Any]] = []

    offline_servers = 0
    offline_nodes = 0
    failed_tasks = 0
    failed_backups = 0
    high_storage = 0
    online_servers = 0
    first_untrusted: dict[str, Any] | None = None
    errors: list[str] = []

    for r in results:
        meta = r["meta"]
        parsed = r["parsed"]
        servers_meta.append(meta)
        if meta.get("connected") and parsed is not None:
            online_servers += 1
            all_nodes.extend(parsed["nodes"])
            all_guests.extend(parsed["guests"])
            all_storage.extend(parsed["storage"])
            all_tasks.extend(parsed["tasks"])
            offline_nodes += parsed["alerts"]["offlineNodes"]
            failed_tasks += parsed["alerts"]["failedTasks24h"]
            failed_backups += parsed["alerts"]["failedBackups24h"]
            high_storage += parsed["alerts"]["highStorageCount"]
        else:
            offline_servers += 1
            if meta.get("tlsUntrusted") and first_untrusted is None:
                first_untrusted = meta
            if meta.get("error"):
                errors.append(f"{meta['label']}: {meta['error']}")

    all_guests.sort(key=lambda g: (0 if g["running"] else 1, g["serverLabel"].lower(), g["vmid"]))
    all_nodes.sort(key=lambda n: (0 if n["online"] else 1, n["serverLabel"].lower(), n["name"].lower()))
    all_storage.sort(key=lambda s: (-s["pct"], s["serverLabel"].lower(), s["storage"].lower()))
    all_tasks.sort(key=lambda t: t["startTime"], reverse=True)

    nodes_online = sum(1 for n in all_nodes if n["online"])
    guests_running = sum(1 for g in all_guests if g["running"])
    primary = servers_meta[0] if servers_meta else {}
    cluster_name = (
        f"{len(servers_meta)} Proxmox servers"
        if len(servers_meta) > 1
        else (primary.get("label") or "Proxmox VE")
    )

    return {
        "ok": online_servers > 0,
        "configured": len(servers_meta) > 0,
        "connected": online_servers > 0,
        "servers": servers_meta,
        "host": primary.get("host", ""),
        "port": primary.get("port", 8006),
        "baseUrl": primary.get("baseUrl", ""),
        "tokenId": primary.get("tokenId", ""),
        "tlsMode": primary.get("tlsMode", "system-ca"),
        "pinnedFingerprint": primary.get("pinnedFingerprint", ""),
        "tlsUntrusted": first_untrusted is not None,
        "untrustedServerId": first_untrusted["id"] if first_untrusted else "",
        "untrustedServerHost": first_untrusted["host"] if first_untrusted else "",
        "untrustedServerPort": first_untrusted["port"] if first_untrusted else 8006,
        "untrustedServerLabel": first_untrusted["label"] if first_untrusted else "",
        "fingerprint": first_untrusted.get("fingerprint", "") if first_untrusted else "",
        "fingerprintHex": first_untrusted.get("fingerprintHex", "") if first_untrusted else "",
        "error": "; ".join(errors[:2]),
        "cluster": {
            "name": cluster_name,
            "quorate": offline_servers == 0 and offline_nodes == 0,
            "serversTotal": len(servers_meta),
            "serversOnline": online_servers,
            "nodesTotal": len(all_nodes),
            "nodesOnline": nodes_online,
            "guestsTotal": len(all_guests),
            "guestsRunning": guests_running,
        },
        "nodes": all_nodes,
        "guests": all_guests[:MAX_GUESTS],
        "storage": all_storage,
        "tasks": all_tasks[:MAX_TASKS],
        "alerts": {
            "offlineServers": offline_servers,
            "offlineNodes": offline_nodes,
            "failedTasks24h": failed_tasks,
            "failedBackups24h": failed_backups,
            "highStorageCount": high_storage,
            "missingPermServers": sum(1 for m in servers_meta if m.get("missingPermissions")),
        },
    }


def cmd_snapshot(full: bool, storage_warn_pct: int, creds_path: str = CREDS_PATH, ca_path: str = CA_PATH) -> dict[str, Any]:
    servers = _read_servers(creds_path)
    tools = detect_tools()

    if not servers:
        return {
            "ok": True,
            "configured": False,
            "connected": False,
            "servers": [],
            "host": "",
            "port": 8006,
            "baseUrl": "",
            "tokenId": "",
            "tlsMode": "system-ca",
            "pinnedFingerprint": "",
            "tlsUntrusted": False,
            "error": "",
            "tools": tools,
            "cluster": {"name": "Proxmox VE", "quorate": True, "serversTotal": 0, "serversOnline": 0, "nodesTotal": 0, "nodesOnline": 0, "guestsTotal": 0, "guestsRunning": 0},
            "nodes": [],
            "guests": [],
            "storage": [],
            "tasks": [],
            "alerts": {"offlineServers": 0, "offlineNodes": 0, "failedTasks24h": 0, "failedBackups24h": 0, "highStorageCount": 0},
        }

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(len(servers), 6))
    fut_map = {ex.submit(_poll_one_server, srv, full, storage_warn_pct, ca_path): srv for srv in servers}
    done, _pending = concurrent.futures.wait(fut_map.keys(), timeout=SERVER_POLL_DEADLINE_SEC)
    results: list[dict[str, Any]] = []
    for fut, srv in fut_map.items():
        if fut in done:
            try:
                results.append(fut.result())
                continue
            except Exception as exc:
                err_msg = clean_text(str(exc), 140) or "Server poll failed."
        else:
            fut.cancel()
            err_msg = f"Connection to {srv['host']}:{srv['port']} timed out."
        meta = _public_server_meta(srv, ca_path)
        meta.update({
            "connected": False,
            "tlsUntrusted": False,
            "error": err_msg,
            "nodesOnline": 0,
            "nodesTotal": 0,
            "guestsRunning": 0,
            "guestsTotal": 0,
        })
        results.append({"meta": meta, "parsed": None})
    ex.shutdown(wait=False, cancel_futures=True)

    merged = merge_server_snapshots(results)
    merged["tools"] = tools
    return merged


def _require_guest_args(node: str, gtype: str, vmid: int) -> str:
    if not NODE_RE.match(node or ""):
        return "Invalid Proxmox node name."
    if gtype not in ("qemu", "lxc"):
        return "Guest type must be qemu or lxc."
    if not (1 <= vmid <= 999999999):
        return "Invalid VMID."
    return ""


def cmd_guest_action(
    node: str,
    gtype: str,
    vmid: int,
    action: str,
    server_id: str = "",
    creds_path: str = CREDS_PATH,
    ca_path: str = CA_PATH,
) -> dict[str, Any]:
    err = _require_guest_args(node, gtype, vmid)
    if err:
        return {"ok": False, "error": err}
    if action not in ("start", "shutdown", "reboot", "stop"):
        return {"ok": False, "error": "Unsupported power action."}
    srv = _find_server(_read_servers(creds_path), server_id)
    if not srv:
        return {"ok": False, "error": "Proxmox server is not configured."}
    path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/status/{action}"
    code, data, req_err, _ = pve_request(
        srv["host"], srv["port"], srv["token"], "POST", path, None, srv.get("pinnedFingerprint", ""), srv["id"], ca_path, 8.0
    )
    if req_err or code != 200:
        return {
            "ok": False,
            "readOnly": code == 403,
            "error": "Token is read-only (needs VM.PowerMgmt privilege)." if code == 403 else (req_err or f"Action failed ({code})."),
        }
    return {"ok": True, "upid": clean_text(data, 140), "action": action, "vmid": vmid}


def cmd_guest_snapshots(
    node: str,
    gtype: str,
    vmid: int,
    server_id: str = "",
    creds_path: str = CREDS_PATH,
    ca_path: str = CA_PATH,
) -> dict[str, Any]:
    err = _require_guest_args(node, gtype, vmid)
    if err:
        return {"ok": False, "error": err}
    srv = _find_server(_read_servers(creds_path), server_id)
    if not srv:
        return {"ok": False, "error": "Proxmox server is not configured."}
    path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/snapshot"
    code, data, req_err, _ = pve_request(
        srv["host"], srv["port"], srv["token"], "GET", path, None, srv.get("pinnedFingerprint", ""), srv["id"], ca_path, 6.0
    )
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
    return {"ok": True, "serverId": srv["id"], "node": node, "type": gtype, "vmid": vmid, "snapshots": snaps[:30]}


def cmd_snapshot_op(
    op: str,
    node: str,
    gtype: str,
    vmid: int,
    snap_name: str,
    description: str = "",
    server_id: str = "",
    creds_path: str = CREDS_PATH,
    ca_path: str = CA_PATH,
) -> dict[str, Any]:
    err = _require_guest_args(node, gtype, vmid)
    if err:
        return {"ok": False, "error": err}
    if not SNAP_RE.match(snap_name or ""):
        return {"ok": False, "error": "Snapshot name must start with a letter and use only letters, digits, _ or - (max 40)."}
    srv = _find_server(_read_servers(creds_path), server_id)
    if not srv:
        return {"ok": False, "error": "Proxmox server is not configured."}
    pin = srv.get("pinnedFingerprint", "")

    if op == "create":
        path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/snapshot"
        params = {"snapname": snap_name, "description": clean_text(description, 120)}
        code, data, req_err, _ = pve_request(srv["host"], srv["port"], srv["token"], "POST", path, params, pin, srv["id"], ca_path, 8.0)
    elif op == "rollback":
        path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/snapshot/{snap_name}/rollback"
        code, data, req_err, _ = pve_request(srv["host"], srv["port"], srv["token"], "POST", path, None, pin, srv["id"], ca_path, 8.0)
    elif op == "delete":
        path = f"/api2/json/nodes/{node}/{gtype}/{vmid}/snapshot/{snap_name}"
        code, data, req_err, _ = pve_request(srv["host"], srv["port"], srv["token"], "DELETE", path, None, pin, srv["id"], ca_path, 8.0)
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
    sub.add_parser("discover-servers")

    p_rm = sub.add_parser("remove-server")
    p_rm.add_argument("--server-id", required=True)

    p_cert = sub.add_parser("inspect-cert")
    p_cert.add_argument("--host", required=True)
    p_cert.add_argument("--port", type=int, default=8006)

    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("--full", action="store_true")
    p_snap.add_argument("--storage-warn-pct", type=int, default=85)

    p_act = sub.add_parser("guest-action")
    p_act.add_argument("--server-id", default="")
    p_act.add_argument("--node", required=True)
    p_act.add_argument("--type", required=True, dest="gtype")
    p_act.add_argument("--vmid", type=int, required=True)
    p_act.add_argument("--action", required=True)

    p_gs = sub.add_parser("guest-snapshots")
    p_gs.add_argument("--server-id", default="")
    p_gs.add_argument("--node", required=True)
    p_gs.add_argument("--type", required=True, dest="gtype")
    p_gs.add_argument("--vmid", type=int, required=True)

    for op_name in ("snapshot-create", "snapshot-rollback", "snapshot-delete"):
        p_op = sub.add_parser(op_name)
        p_op.add_argument("--server-id", default="")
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
    if args.cmd == "remove-server":
        emit(cmd_remove_server(args.server_id))
        return 0
    if args.cmd == "clear-config":
        emit(cmd_clear_config())
        return 0
    if args.cmd == "discover-servers":
        emit(cmd_discover_servers())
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
        emit(cmd_guest_action(args.node, args.gtype, args.vmid, args.action, args.server_id))
        return 0
    if args.cmd == "guest-snapshots":
        emit(cmd_guest_snapshots(args.node, args.gtype, args.vmid, args.server_id))
        return 0
    if args.cmd == "snapshot-create":
        emit(cmd_snapshot_op("create", args.node, args.gtype, args.vmid, args.name, args.description, args.server_id))
        return 0
    if args.cmd == "snapshot-rollback":
        emit(cmd_snapshot_op("rollback", args.node, args.gtype, args.vmid, args.name, "", args.server_id))
        return 0
    if args.cmd == "snapshot-delete":
        emit(cmd_snapshot_op("delete", args.node, args.gtype, args.vmid, args.name, "", args.server_id))
        return 0

    emit({"ok": False, "error": "Unknown subcommand."})
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
