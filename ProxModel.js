.pragma library

var HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
var USER_RE = /^[A-Za-z0-9._-]{1,64}$/
var NODE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
var SNAP_RE = /^[A-Za-z][A-Za-z0-9_-]{0,39}$/

function isList(v) {
  return Array.isArray(v) || Boolean(v && typeof v === "object" && typeof v.length === "number")
}

function toArray(v) {
  if (!isList(v)) return []
  var out = []
  for (var i = 0; i < v.length; i++) out.push(v[i])
  return out
}

function truncateText(raw, maxLen) {
  var limit = maxLen > 0 ? maxLen : 120
  var s = String(raw === undefined || raw === null ? "" : raw)
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .trim()
  if (s.length <= limit) return s
  return s.slice(0, Math.max(1, limit - 1)) + "…"
}

function neutralizeMarkup(raw, maxLen) {
  var clean = truncateText(raw, maxLen || 160)
  return clean
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

function mergeInlineSettings(current, patch) {
  var out = {}
  if (current && typeof current === "object") {
    var keys = Object.keys(current)
    for (var i = 0; i < keys.length; i++) out[keys[i]] = current[keys[i]]
  }
  if (patch && typeof patch === "object") {
    var pkeys = Object.keys(patch)
    for (var j = 0; j < pkeys.length; j++) out[pkeys[j]] = patch[pkeys[j]]
  }
  return out
}

function sanitizeHost(raw) {
  var s = String(raw || "").trim()
  if (!s || s.charAt(0) === "-" || s.length > 128) return ""
  return HOST_RE.test(s) ? s : ""
}

function sanitizeUser(raw) {
  var s = String(raw || "").trim()
  if (!s || s.charAt(0) === "-") return ""
  return USER_RE.test(s) ? s : ""
}

function sanitizeNodeName(raw) {
  var s = String(raw || "").trim()
  if (!s || s.charAt(0) === "-") return ""
  return NODE_RE.test(s) ? s : ""
}

function sanitizeSnapName(raw) {
  var s = String(raw || "").trim()
  return SNAP_RE.test(s) ? s : ""
}

function sanitizeHttpsBase(raw) {
  var s = String(raw || "").trim().replace(/\/+$/, "")
  if (s.indexOf("https://") !== 0) return ""
  var rest = s.slice(8)
  if (!rest || rest.indexOf("/") !== -1 || rest.indexOf("?") !== -1 || rest.indexOf("#") !== -1) return ""
  return HOST_RE.test(rest) ? ("https://" + rest) : ""
}

function buildWebUiUrl(baseUrl, hashFragment) {
  var base = sanitizeHttpsBase(baseUrl)
  if (!base) return ""
  if (!hashFragment) return base + "/"
  return base + "/#" + String(hashFragment).replace(/^#/, "")
}

function buildApiTokensUrl(rawHostOrBase) {
  var s = String(rawHostOrBase || "").trim()
  if (!s) return ""
  if (s.toLowerCase().indexOf("http://") === 0) return ""
  if (s.indexOf("https://") !== 0) {
    s = "https://" + (s.indexOf(":") !== -1 ? s : (s + ":8006"))
  }
  return buildWebUiUrl(s, "v1:0:=cluster/apitoken")
}

function buildPermissionsUrl(rawHostOrBase) {
  var s = String(rawHostOrBase || "").trim()
  if (!s) return ""
  if (s.toLowerCase().indexOf("http://") === 0) return ""
  if (s.indexOf("https://") !== 0) {
    s = "https://" + (s.indexOf(":") !== -1 ? s : (s + ":8006"))
  }
  return buildWebUiUrl(s, "v1:0:=cluster/permissions")
}

function buildGuestConsoleUrl(baseUrl, guest) {
  var base = sanitizeHttpsBase(baseUrl)
  if (!base || !guest) return ""
  var node = sanitizeNodeName(guest.node)
  var vmid = Math.floor(Number(guest.vmid) || 0)
  if (!node || vmid <= 0) return ""
  if (guest.type === "lxc") {
    return base + "/?console=lxc&xtermjs=1&vmid=" + vmid + "&node=" + encodeURIComponent(node)
  }
  return base + "/?console=kvm&novnc=1&vmid=" + vmid + "&node=" + encodeURIComponent(node)
}

function buildNodeSshArgs(nodeHost, sshUser) {
  var h = sanitizeHost(nodeHost)
  if (!h) return null
  var u = sanitizeUser(sshUser) || "root"
  return ["xdg-terminal-exec", "ssh", "-l", u, "--", h]
}

function buildPctTerminalArgs(nodeHost, sshUser, vmid) {
  var h = sanitizeHost(nodeHost)
  var id = Math.floor(Number(vmid) || 0)
  if (!h || id <= 0) return null
  var u = sanitizeUser(sshUser) || "root"
  return ["xdg-terminal-exec", "ssh", "-t", "-l", u, "--", h, "pct", "enter", String(id)]
}

function formatBytes(bytes) {
  var b = Number(bytes) || 0
  if (b <= 0) return "0 B"
  var units = ["B", "KB", "MB", "GB", "TB", "PB"]
  var idx = 0
  var val = b
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return (val >= 100 || idx === 0 ? Math.round(val) : val.toFixed(1)) + " " + units[idx]
}

function formatBytesCompact(bytes) {
  var b = Number(bytes) || 0
  if (b <= 0) return "0B"
  var units = ["B", "K", "M", "G", "T", "P"]
  var idx = 0
  var val = b
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  var num = (val >= 100 || idx === 0) ? String(Math.round(val)) : val.toFixed(1).replace(/\.0$/, "")
  return num + units[idx]
}

function formatMemRatioCompact(usedBytes, totalBytes) {
  var u = formatBytesCompact(usedBytes)
  var t = formatBytesCompact(totalBytes)
  var uUnit = u.slice(-1)
  var tUnit = t.slice(-1)
  if (uUnit === tUnit) return u.slice(0, -1) + "/" + t
  return u + "/" + t
}

function formatUptime(sec) {
  var s = Math.max(0, Math.floor(Number(sec) || 0))
  if (s < 60) return s + "s"
  var mins = Math.floor(s / 60)
  var hrs = Math.floor(mins / 60)
  var days = Math.floor(hrs / 24)
  if (days >= 1) return days + "d " + (hrs % 24) + "h"
  if (hrs >= 1) return hrs + "h " + (mins % 60) + "m"
  return mins + "m"
}

function formatRelativeTime(unixSec, nowSec) {
  var ts = Math.floor(Number(unixSec) || 0)
  if (ts <= 0) return ""
  var now = nowSec !== undefined ? Math.floor(Number(nowSec)) : Math.floor(Date.now() / 1000)
  var diff = Math.max(0, now - ts)
  if (diff < 60) return diff + "s ago"
  if (diff < 3600) return Math.floor(diff / 60) + "m ago"
  if (diff < 86400) return Math.floor(diff / 3600) + "h ago"
  return Math.floor(diff / 86400) + "d ago"
}

function networkSourceLabel(source) {
  if (source === "zerotier") return "ZeroTier"
  if (source === "tailscale") return "Tailscale"
  if (source === "netbird") return "NetBird"
  if (source === "wireguard") return "WireGuard"
  return "LAN"
}

function summarizeNodesUsage(nodes) {
  var list = toArray(nodes)
  var onlineCount = 0
  var totalCpuWeight = 0
  var weightedCpuSum = 0
  var totalCores = 0
  var memUsed = 0
  var memTotal = 0
  for (var i = 0; i < list.length; i++) {
    var n = list[i]
    if (!n || !n.online) continue
    onlineCount++
    var cores = Math.max(1, Number(n.maxCpu) || 0)
    var cpu = Math.max(0, Math.min(100, Number(n.cpuPct) || 0))
    totalCores += Number(n.maxCpu) || 0
    totalCpuWeight += cores
    weightedCpuSum += cpu * cores
    memUsed += Number(n.memUsed) || 0
    memTotal += Number(n.memTotal) || 0
  }
  var cpuPct = totalCpuWeight > 0 ? (weightedCpuSum / totalCpuWeight) : 0
  var memPct = memTotal > 0 ? ((memUsed / memTotal) * 100.0) : 0
  return {
    nodeCount: list.length,
    onlineCount: onlineCount,
    totalCores: totalCores,
    cpuPct: Math.round(cpuPct * 10) / 10,
    memUsed: memUsed,
    memTotal: memTotal,
    memPct: Math.round(memPct * 10) / 10
  }
}

function filterByServer(items, serverFilter) {
  var list = toArray(items)
  var sf = String(serverFilter || "all")
  if (sf === "all") return list
  var out = []
  for (var i = 0; i < list.length; i++) {
    if (list[i] && String(list[i].serverId || "") === sf) out.push(list[i])
  }
  return out
}

function filterGuests(guests, query, statusFilter, nodeFilter, serverFilter) {
  var list = toArray(guests)
  var q = String(query || "").trim().toLowerCase()
  var sf = String(statusFilter || "all")
  var nf = String(nodeFilter || "all")
  var svf = String(serverFilter || "all")
  var out = []

  for (var i = 0; i < list.length; i++) {
    var g = list[i]
    if (!g) continue
    if (svf !== "all" && String(g.serverId || "") !== svf) continue
    if (sf === "running" && !g.running) continue
    if (sf === "stopped" && g.running) continue
    if (sf === "lxc" && g.type !== "lxc") continue
    if (sf === "qemu" && g.type !== "qemu") continue
    if (nf !== "all" && g.node !== nf) continue
    if (q) {
      var tagStr = toArray(g.tags).join(" ")
      var hay = (
        String(g.name || "") + " " +
        String(g.vmid || "") + " " +
        String(g.node || "") + " " +
        String(g.serverLabel || "") + " " +
        String(g.type || "") + " " +
        tagStr
      ).toLowerCase()
      if (hay.indexOf(q) === -1) continue
    }
    out.push(g)
  }
  return out
}

function filterTasks(tasks, filterMode, serverFilter) {
  var list = toArray(tasks)
  var fm = String(filterMode || "all")
  var svf = String(serverFilter || "all")
  var out = []
  for (var i = 0; i < list.length; i++) {
    var t = list[i]
    if (!t) continue
    if (svf !== "all" && String(t.serverId || "") !== svf) continue
    if (fm === "running" && !t.running) continue
    if (fm === "errors" && (t.running || t.ok)) continue
    if (fm === "backups" && !t.isBackup) continue
    out.push(t)
  }
  return out
}

function computeHealthState(configured, connected, alerts) {
  if (!configured) return "setup"
  if (!connected) return "error"
  var a = alerts || {}
  if ((Number(a.offlineNodes) || 0) > 0) return "error"
  if ((Number(a.offlineServers) || 0) > 0 || (Number(a.failedBackups24h) || 0) > 0 || (Number(a.failedTasks24h) || 0) > 0 || (Number(a.highStorageCount) || 0) > 0) {
    return "warn"
  }
  return "ok"
}

function buildBarTooltip(configured, connected, cluster, alerts, host, labels) {
  var l = labels || {}
  var lines = [neutralizeMarkup(l.title || "ProxLens", 48)]
  if (!configured) {
    lines.push(neutralizeMarkup(l.notConfigured || "Not configured — click to connect your Proxmox VE host", 120))
  } else if (!connected) {
    lines.push(neutralizeMarkup((l.unreachable || "Unreachable: %1").replace("%1", String(host || "Proxmox")), 120))
  } else {
    var c = cluster || {}
    var summary = String(c.name || host || "Proxmox VE") + " · " +
      (Number(c.guestsRunning) || 0) + "/" + (Number(c.guestsTotal) || 0) + " guests · " +
      (Number(c.nodesOnline) || 0) + "/" + (Number(c.nodesTotal) || 0) + " nodes"
    lines.push(neutralizeMarkup(summary, 140))
    var a = alerts || {}
    var warns = []
    if ((Number(a.offlineServers) || 0) > 0) warns.push(a.offlineServers + " server offline")
    if ((Number(a.offlineNodes) || 0) > 0) warns.push(a.offlineNodes + " node offline")
    if ((Number(a.failedBackups24h) || 0) > 0) warns.push(a.failedBackups24h + " backup failed")
    else if ((Number(a.failedTasks24h) || 0) > 0) warns.push(a.failedTasks24h + " task failed")
    if ((Number(a.highStorageCount) || 0) > 0) warns.push(a.highStorageCount + " storage > threshold")
    if (warns.length > 0) lines.push(neutralizeMarkup("Alerts: " + warns.join(" · "), 140))
  }
  if (l.hint) lines.push(neutralizeMarkup(l.hint, 140))
  return lines.join("\n")
}

function buildDemoState() {
  var now = Math.floor(Date.now() / 1000)
  return {
    ok: true,
    configured: true,
    connected: true,
    host: "10.243.10.2",
    port: 8006,
    baseUrl: "https://10.243.10.2:8006",
    tokenId: "proxlens@pve!bar",
    tlsMode: "pinned",
    pinnedFingerprint: "4A:9C:1F:8B:22:0E:7D:61:55:B3:9A:04:C8:11:FE:32:7A:44:9B:C0:18:2D:6F:E1:3C:54:8A:90:12:D7:EE:05",
    tools: { ssh: true, terminal: true, wlCopy: true, wlPaste: true },
    servers: [
      {
        id: "pve-home-8006", label: "pve-home", host: "10.243.10.2", port: 8006,
        baseUrl: "https://10.243.10.2:8006", tokenId: "proxlens@pve!bar", tlsMode: "pinned",
        connected: true, tlsUntrusted: false, error: "",
        nodesOnline: 1, nodesTotal: 1, guestsRunning: 3, guestsTotal: 4
      },
      {
        id: "pve-itx-8006", label: "pve-itx", host: "10.243.10.3", port: 8006,
        baseUrl: "https://10.243.10.3:8006", tokenId: "proxlens@pve!itx", tlsMode: "pinned",
        connected: true, tlsUntrusted: false, error: "",
        nodesOnline: 1, nodesTotal: 1, guestsRunning: 2, guestsTotal: 2
      }
    ],
    cluster: {
      name: "2 Proxmox servers",
      quorate: true,
      serversTotal: 2,
      serversOnline: 2,
      nodesTotal: 2,
      nodesOnline: 2,
      guestsTotal: 6,
      guestsRunning: 5
    },
    nodes: [
      {
        id: "pve-home-8006:pve-home", serverId: "pve-home-8006", serverLabel: "pve-home", serverBaseUrl: "https://10.243.10.2:8006", serverHost: "10.243.10.2",
        name: "pve-home", status: "online", online: true, ip: "10.243.10.2",
        cpuPct: 24.6, maxCpu: 16, memUsed: 41200000000, memTotal: 68719476736, memPct: 60.0,
        diskUsed: 38000000000, diskTotal: 107374182400, diskPct: 35.4,
        uptime: 1842300, loadAvg: "1.42 1.28 1.19", pveVersion: "PVE 8.3.2",
        runningGuests: 3, stoppedGuests: 1
      },
      {
        id: "pve-itx-8006:pve-itx", serverId: "pve-itx-8006", serverLabel: "pve-itx", serverBaseUrl: "https://10.243.10.3:8006", serverHost: "10.243.10.3",
        name: "pve-itx", status: "online", online: true, ip: "10.243.10.3",
        cpuPct: 11.2, maxCpu: 8, memUsed: 12400000000, memTotal: 34359738368, memPct: 36.1,
        diskUsed: 22000000000, diskTotal: 107374182400, diskPct: 20.5,
        uptime: 924100, loadAvg: "0.48 0.52 0.49", pveVersion: "PVE 8.3.2",
        runningGuests: 2, stoppedGuests: 0
      }
    ],
    guests: [
      {
        id: "pve-home-8006:pve-home:lxc:101", serverId: "pve-home-8006", serverLabel: "pve-home", serverBaseUrl: "https://10.243.10.2:8006", serverHost: "10.243.10.2",
        vmid: 101, name: "caddy-proxy", type: "lxc", node: "pve-home",
        status: "running", running: true, cpuPct: 1.8, maxCpu: 2,
        memUsed: 268435456, memTotal: 1073741824, memPct: 25.0,
        diskUsed: 1800000000, diskTotal: 8589934592, uptime: 1841200,
        tags: ["edge", "tls"], lock: ""
      },
      {
        id: "pve-home-8006:pve-home:qemu:104", serverId: "pve-home-8006", serverLabel: "pve-home", serverBaseUrl: "https://10.243.10.2:8006", serverHost: "10.243.10.2",
        vmid: 104, name: "docker-prod", type: "qemu", node: "pve-home",
        status: "running", running: true, cpuPct: 31.4, maxCpu: 8,
        memUsed: 13421772800, memTotal: 17179869184, memPct: 78.1,
        diskUsed: 64000000000, diskTotal: 128849018880, uptime: 1120400,
        tags: ["prod", "docker"], lock: ""
      },
      {
        id: "pve-itx-8006:pve-itx:lxc:112", serverId: "pve-itx-8006", serverLabel: "pve-itx", serverBaseUrl: "https://10.243.10.3:8006", serverHost: "10.243.10.3",
        vmid: 112, name: "hermes-lxc-itx", type: "lxc", node: "pve-itx",
        status: "running", running: true, cpuPct: 4.2, maxCpu: 4,
        memUsed: 1610612736, memTotal: 4294967296, memPct: 37.5,
        diskUsed: 4200000000, diskTotal: 34359738368, uptime: 912300,
        tags: ["zerotier", "ai"], lock: ""
      },
      {
        id: "pve-home-8006:pve-home:qemu:118", serverId: "pve-home-8006", serverLabel: "pve-home", serverBaseUrl: "https://10.243.10.2:8006", serverHost: "10.243.10.2",
        vmid: 118, name: "home-assistant", type: "qemu", node: "pve-home",
        status: "running", running: true, cpuPct: 6.5, maxCpu: 4,
        memUsed: 3221225472, memTotal: 6442450944, memPct: 50.0,
        diskUsed: 19000000000, diskTotal: 68719476736, uptime: 1839000,
        tags: ["iot", "coap"], lock: ""
      },
      {
        id: "pve-itx-8006:pve-itx:lxc:120", serverId: "pve-itx-8006", serverLabel: "pve-itx", serverBaseUrl: "https://10.243.10.3:8006", serverHost: "10.243.10.3",
        vmid: 120, name: "postgres-lab", type: "lxc", node: "pve-itx",
        status: "running", running: true, cpuPct: 3.1, maxCpu: 4,
        memUsed: 2415919104, memTotal: 8589934592, memPct: 28.1,
        diskUsed: 12000000000, diskTotal: 53687091200, uptime: 452000,
        tags: ["db"], lock: ""
      },
      {
        id: "pve-home-8006:pve-home:qemu:130", serverId: "pve-home-8006", serverLabel: "pve-home", serverBaseUrl: "https://10.243.10.2:8006", serverHost: "10.243.10.2",
        vmid: 130, name: "win11-sandbox", type: "qemu", node: "pve-home",
        status: "stopped", running: false, cpuPct: 0.0, maxCpu: 8,
        memUsed: 0, memTotal: 17179869184, memPct: 0.0,
        diskUsed: 48000000000, diskTotal: 128849018880, uptime: 0,
        tags: ["test"], lock: ""
      }
    ],
    storage: [
      { id: "pve-home-8006:pve-home:nvme-zfs", serverId: "pve-home-8006", serverLabel: "pve-home", storage: "nvme-zfs", node: "pve-home", pluginType: "zfspool", content: "images,rootdir", status: "available", available: true, shared: false, used: 882000000000, total: 1000000000000, avail: 118000000000, pct: 88.2, highUsage: true },
      { id: "pve-home-8006:shared:pbs-backups", serverId: "pve-home-8006", serverLabel: "pve-home", storage: "pbs-backups", node: "Cluster", pluginType: "pbs", content: "backup", status: "available", available: true, shared: true, used: 2410000000000, total: 4000000000000, avail: 1590000000000, pct: 60.3, highUsage: false },
      { id: "pve-itx-8006:pve-itx:local-lvm", serverId: "pve-itx-8006", serverLabel: "pve-itx", storage: "local-lvm", node: "pve-itx", pluginType: "lvmthin", content: "images,rootdir", status: "available", available: true, shared: false, used: 214000000000, total: 500000000000, avail: 286000000000, pct: 42.8, highUsage: false },
      { id: "pve-itx-8006:shared:nas-isos", serverId: "pve-itx-8006", serverLabel: "pve-itx", storage: "nas-isos", node: "Cluster", pluginType: "nfs", content: "iso,vztmpl", status: "available", available: true, shared: true, used: 145000000000, total: 1000000000000, avail: 855000000000, pct: 14.5, highUsage: false }
    ],
    tasks: [
      { upid: "UPID:pve-home:01", serverId: "pve-home-8006", serverLabel: "pve-home", node: "pve-home", type: "vzdump", label: "Backup", vmid: "104", user: "root@pam", status: "OK", running: false, ok: true, isBackup: true, startTime: now - 3600, endTime: now - 3420, durationSec: 180 },
      { upid: "UPID:pve-home:02", serverId: "pve-home-8006", serverLabel: "pve-home", node: "pve-home", type: "vzdump", label: "Backup", vmid: "130", user: "root@pam", status: "ERROR: storage 'nvme-zfs' low space", running: false, ok: false, isBackup: true, startTime: now - 7200, endTime: now - 7165, durationSec: 35 },
      { upid: "UPID:pve-itx:03", serverId: "pve-itx-8006", serverLabel: "pve-itx", node: "pve-itx", type: "vzsnapshot", label: "LXC Snapshot", vmid: "112", user: "proxlens@pve!itx", status: "OK", running: false, ok: true, isBackup: false, startTime: now - 14400, endTime: now - 14392, durationSec: 8 },
      { upid: "UPID:pve-home:04", serverId: "pve-home-8006", serverLabel: "pve-home", node: "pve-home", type: "qmstart", label: "Start VM", vmid: "118", user: "proxlens@pve!bar", status: "OK", running: false, ok: true, isBackup: false, startTime: now - 28800, endTime: now - 28790, durationSec: 10 }
    ],
    snapshots: [
      { name: "pre-docker-upgrade", description: "Before Compose v2.32 update", snaptime: now - 14400, vmstate: false, parent: "clean-base" },
      { name: "clean-base", description: "Fresh Debian 12 + Docker setup", snaptime: now - 604800, vmstate: false, parent: "" }
    ],
    alerts: {
      offlineServers: 0,
      offlineNodes: 0,
      failedTasks24h: 1,
      failedBackups24h: 1,
      highStorageCount: 1
    }
  }
}
