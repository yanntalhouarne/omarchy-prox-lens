import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "ProxModel.js" as Model

// ProxLens: Proxmox VE cockpit for the Omarchy bar — live VMs/LXCs, cluster nodes,
// storage & backup alerts, inline snapshots, guarded power actions, and 1-click consoles.
BarWidget {
  id: root
  moduleName: "io.github.yanntalhouarne.prox-lens"

  // Public / previewable properties (`omarchy agent look plugin --set ...`)
  property bool popupOpen: false
  property string activeTab: "guests" // "guests" | "nodes" | "storage" | "tasks"
  property bool demoMode: false

  // Live persisted settings from ~/.config/omarchy/shell.json
  property string previewBarDisplay: ""
  readonly property string barDisplayMode: previewBarDisplay || String(setting("barDisplay", "icon") || "icon")
  readonly property int refreshIntervalSec: Math.max(10, Math.min(120, Math.round(Number(setting("refreshIntervalSec", 20)) || 20)))
  readonly property bool readOnlyMode: setting("readOnlyMode", false) === true
  readonly property string sshUser: Model.sanitizeUser(setting("sshUser", "root")) || "root"
  readonly property int storageWarnPct: Math.max(50, Math.min(98, Math.round(Number(setting("storageWarnPct", 85)) || 85)))

  // Live helper state
  property bool configured: false
  property bool connected: false
  property string host: ""
  property int port: 8006
  property string baseUrl: ""
  property string tokenId: ""
  property string tlsMode: "system-ca"
  property string pinnedFingerprint: ""
  property bool tlsUntrusted: false
  property string pendingServerId: ""
  property string pendingServerLabel: ""
  property string pendingServerHost: ""
  property string pendingFingerprint: ""
  property string pendingFingerprintHex: ""
  property string lastError: ""

  property var toolsInfo: ({ ssh: true, terminal: true, wlCopy: true, wlPaste: true })
  property var serversList: []
  property var clusterInfo: ({ name: "Proxmox VE", quorate: true, serversTotal: 0, serversOnline: 0, nodesTotal: 0, nodesOnline: 0, guestsTotal: 0, guestsRunning: 0 })
  property var nodesList: []
  property var guestsList: []
  property var storageList: []
  property var tasksList: []
  property var alertsInfo: ({ offlineServers: 0, offlineNodes: 0, failedTasks24h: 0, failedBackups24h: 0, highStorageCount: 0 })

  property bool loadingSnapshot: false
  property bool savingConfig: false
  property bool scanningServers: false
  property bool scanDone: false
  property var discoveredServers: []
  property bool busyAction: false
  property string pastedToken: ""

  // Inline Snapshots drawer state
  property var snapshotGuest: null
  property bool loadingSnapshots: false
  property bool busySnapshot: false
  property var guestSnapshots: []

  property string toastText: ""
  property bool toastIsError: false

  readonly property var _demoBundle: demoMode ? Model.buildDemoState() : null
  readonly property bool effectiveConfigured: demoMode ? true : configured
  readonly property bool effectiveConnected: demoMode ? true : connected
  readonly property string effectiveHost: (demoMode && _demoBundle) ? _demoBundle.host : host
  readonly property int effectivePort: (demoMode && _demoBundle) ? _demoBundle.port : port
  readonly property string effectiveBaseUrl: (demoMode && _demoBundle) ? _demoBundle.baseUrl : baseUrl
  readonly property string effectiveTokenId: (demoMode && _demoBundle) ? _demoBundle.tokenId : tokenId
  readonly property string effectiveTlsMode: (demoMode && _demoBundle) ? _demoBundle.tlsMode : tlsMode
  readonly property string effectivePinnedFingerprint: (demoMode && _demoBundle) ? _demoBundle.pinnedFingerprint : pinnedFingerprint
  readonly property var effectiveTools: (demoMode && _demoBundle) ? _demoBundle.tools : toolsInfo
  readonly property var effectiveServers: (demoMode && _demoBundle) ? (_demoBundle.servers || []) : serversList
  readonly property var effectiveCluster: (demoMode && _demoBundle) ? _demoBundle.cluster : clusterInfo
  readonly property var effectiveNodes: (demoMode && _demoBundle) ? _demoBundle.nodes : nodesList
  readonly property var effectiveGuests: (demoMode && _demoBundle) ? _demoBundle.guests : guestsList
  readonly property var effectiveStorage: (demoMode && _demoBundle) ? _demoBundle.storage : storageList
  readonly property var effectiveTasks: (demoMode && _demoBundle) ? _demoBundle.tasks : tasksList
  readonly property var effectiveAlerts: (demoMode && _demoBundle) ? _demoBundle.alerts : alertsInfo
  readonly property var effectiveSnapshots: (demoMode && _demoBundle) ? _demoBundle.snapshots : guestSnapshots

  readonly property string healthState: Model.computeHealthState(effectiveConfigured, effectiveConnected, effectiveAlerts)
  readonly property int runningCount: (effectiveCluster && Number(effectiveCluster.guestsRunning)) ? Number(effectiveCluster.guestsRunning) : 0
  readonly property int totalCount: (effectiveCluster && Number(effectiveCluster.guestsTotal)) ? Number(effectiveCluster.guestsTotal) : 0
  readonly property bool showPill: barDisplayMode === "pill" && !vertical && effectiveConfigured && effectiveConnected && totalCount > 0

  readonly property string pluginDir: {
    var u = String(Qt.resolvedUrl("."))
    if (u.indexOf("file://") === 0) u = u.slice(7)
    return u.replace(/\/+$/, "")
  }
  readonly property string helperPath: pluginDir + "/helpers/prox_helper.py"

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  function close() {
    popupOpen = false
  }

  function _showToast(msg, isErr) {
    toastText = Model.truncateText(msg, 150)
    toastIsError = Boolean(isErr)
    toastTimer.restart()
  }

  function _persistPatch(patch) {
    var next = Model.mergeInlineSettings(root.settings, patch)
    next.id = root.moduleName
    root.settings = next
    if (root.bar && root.bar.shell && typeof root.bar.shell.updateEntryInline === "function") {
      root.bar.shell.updateEntryInline(root.moduleName, next)
    }
  }

  function setBarDisplay(mode) {
    var next = mode === "pill" ? "pill" : "icon"
    if (demoMode) {
      previewBarDisplay = next
      return
    }
    _persistPatch({ barDisplay: next })
  }

  function _nodeAddress(serverId, nodeName, fallbackHost) {
    var ns = Model.toArray(effectiveNodes)
    var sameServerNodes = 0
    var matchedIp = ""
    for (var i = 0; i < ns.length; i++) {
      if (!ns[i]) continue
      if (serverId && ns[i].serverId === serverId) sameServerNodes++
      if (ns[i].name === nodeName && (!serverId || ns[i].serverId === serverId) && ns[i].ip) {
        matchedIp = String(ns[i].ip)
      }
    }
    // On single-node servers (e.g. remote ZeroTier/Tailscale host), always prefer the configured
    // serverHost over the node's internal LAN IP reported by Proxmox.
    if (sameServerNodes <= 1 && fallbackHost) return String(fallbackHost)
    return matchedIp || fallbackHost || effectiveHost
  }

  function refreshSnapshot(full) {
    if (demoMode || snapshotProc.running) return
    loadingSnapshot = true
    snapshotProc.buf = ""
    var cmd = ["python3", "-B", helperPath, "snapshot", "--storage-warn-pct", String(storageWarnPct)]
    if (full) cmd.push("--full")
    snapshotProc.command = cmd
    snapshotProc.running = true
    snapshotWatchdog.restart()
  }

  function saveConfig(serverId, labelVal, hostVal, tokenVal, pinHex) {
    if (demoMode) {
      _showToast(strings.t("toast.connected").arg("demo"), false)
      return
    }
    if (saveProc.running) saveProc.running = false
    savingConfig = true
    lastError = ""
    saveProc.buf = ""
    saveProc.payload = JSON.stringify({
      id: String(serverId || "").trim(),
      label: String(labelVal || "").trim(),
      host: String(hostVal || "").trim(),
      token: String(tokenVal || "").trim(),
      pinFingerprint: String(pinHex || "").trim()
    }) + "\n"
    saveProc.stdinEnabled = true
    saveProc.command = ["python3", "-B", helperPath, "save-config"]
    saveProc.running = true
  }

  function removeServer(serverId) {
    var sid = String(serverId || "").trim()
    if (!sid) return
    if (demoMode) {
      _showToast(strings.t("toast.serverRemoved"), false)
      return
    }
    if (removeProc.running) return
    removeProc.buf = ""
    removeProc.command = ["python3", "-B", helperPath, "remove-server", "--server-id", sid]
    removeProc.running = true
  }

  function clearConfig() {
    if (demoMode) {
      _showToast(strings.t("toast.disconnected"), false)
      return
    }
    if (clearProc.running) return
    clearProc.buf = ""
    clearProc.command = ["python3", "-B", helperPath, "clear-config"]
    clearProc.running = true
  }

  function discoverServers() {
    if (demoMode || discoverProc.running) return
    scanningServers = true
    discoverProc.buf = ""
    discoverProc.command = ["python3", "-B", helperPath, "discover-servers"]
    discoverProc.running = true
  }

  function pasteTokenFromClipboard() {
    if (demoMode || pasteProc.running) return
    pasteProc.buf = ""
    pasteProc.command = ["wl-paste", "--no-newline"]
    pasteProc.running = true
  }

  function openWebUi(baseOverride, hashPath) {
    var url = Model.buildWebUiUrl(baseOverride || effectiveBaseUrl, hashPath || "")
    if (!url) return
    if (demoMode) {
      _showToast(url, false)
      return
    }
    Quickshell.execDetached(["xdg-open", url])
  }

  function openTokensPage(rawHostInput) {
    var url = Model.buildApiTokensUrl(rawHostInput || effectiveBaseUrl || effectiveHost)
    if (!url) return
    if (demoMode) {
      _showToast(url, false)
      return
    }
    Quickshell.execDetached(["xdg-open", url])
  }

  function openPermissionsPage(rawHostInput) {
    var url = Model.buildPermissionsUrl(rawHostInput || effectiveBaseUrl || effectiveHost)
    if (!url) return
    if (demoMode) {
      _showToast(url, false)
      return
    }
    Quickshell.execDetached(["xdg-open", url])
  }

  function openGuestConsole(guest, preferWeb) {
    if (!guest) return
    if (guest.type === "lxc" && !preferWeb) {
      var addr = _nodeAddress(guest.serverId, guest.node, guest.serverHost)
      var argv = Model.buildPctTerminalArgs(addr, sshUser, guest.vmid)
      if (argv) {
        if (demoMode) {
          _showToast(strings.t("toast.consoleOpened").arg(guest.name), false)
          return
        }
        Quickshell.execDetached(argv)
        _showToast(strings.t("toast.consoleOpened").arg(guest.name), false)
        close()
        return
      }
    }
    var url = Model.buildGuestConsoleUrl(guest.serverBaseUrl || effectiveBaseUrl, guest)
    if (!url) return
    if (demoMode) {
      _showToast(strings.t("toast.consoleOpened").arg(guest.name), false)
      return
    }
    Quickshell.execDetached(["xdg-open", url])
    _showToast(strings.t("toast.consoleOpened").arg(guest.name), false)
    close()
  }

  function openNodeSsh(node) {
    if (!node) return
    var addr = _nodeAddress(node.serverId, node.name, node.serverHost || node.ip)
    var argv = Model.buildNodeSshArgs(addr, sshUser)
    if (!argv) return
    if (demoMode) {
      _showToast(strings.t("toast.sshOpened").arg(node.name), false)
      return
    }
    Quickshell.execDetached(argv)
    _showToast(strings.t("toast.sshOpened").arg(node.name), false)
    close()
  }

  function runGuestAction(guest, action) {
    if (!guest || readOnlyMode) return
    if (demoMode) {
      _showToast(strings.t("toast.actionSent").arg(action).arg(guest.name), false)
      return
    }
    if (actionProc.running) return
    busyAction = true
    actionProc.buf = ""
    actionProc.guestName = guest.name || ("#" + guest.vmid)
    actionProc.actionName = action
    var cmd = [
      "python3", "-B", helperPath, "guest-action",
      "--node", String(guest.node),
      "--type", String(guest.type),
      "--vmid", String(guest.vmid),
      "--action", String(action)
    ]
    if (guest.serverId) cmd.push("--server-id", String(guest.serverId))
    actionProc.command = cmd
    actionProc.running = true
  }

  function openSnapshotsForGuest(guest) {
    if (!guest) return
    snapshotGuest = guest
    if (demoMode) return
    if (snapListProc.running) snapListProc.running = false
    loadingSnapshots = true
    guestSnapshots = []
    snapListProc.buf = ""
    var cmd = [
      "python3", "-B", helperPath, "guest-snapshots",
      "--node", String(guest.node),
      "--type", String(guest.type),
      "--vmid", String(guest.vmid)
    ]
    if (guest.serverId) cmd.push("--server-id", String(guest.serverId))
    snapListProc.command = cmd
    snapListProc.running = true
  }

  function runSnapshotOp(op, snapName, desc) {
    if (!snapshotGuest || readOnlyMode) return
    var clean = Model.sanitizeSnapName(snapName)
    if (!clean) {
      _showToast(strings.t("error.invalidSnapName"), true)
      return
    }
    if (demoMode) {
      var tk = op === "create" ? "toast.snapCreated" : (op === "rollback" ? "toast.snapRollback" : "toast.snapDeleted")
      _showToast(strings.t(tk).arg(clean), false)
      return
    }
    if (snapOpProc.running) return
    busySnapshot = true
    snapOpProc.buf = ""
    snapOpProc.opName = op
    snapOpProc.snapName = clean
    var cmd = [
      "python3", "-B", helperPath, "snapshot-" + op,
      "--node", String(snapshotGuest.node),
      "--type", String(snapshotGuest.type),
      "--vmid", String(snapshotGuest.vmid),
      "--name", clean
    ]
    if (snapshotGuest.serverId) cmd.push("--server-id", String(snapshotGuest.serverId))
    if (op === "create" && desc) cmd.push("--description", Model.truncateText(desc, 120))
    snapOpProc.command = cmd
    snapOpProc.running = true
  }

  onUnderFullscreenChanged: {
    if (underFullscreen && popupOpen) close()
  }

  onPopupOpenChanged: {
    if (popupOpen) {
      refreshSnapshot(true)
      if (!configured && !scanDone && !demoMode) discoverServers()
    } else {
      snapshotGuest = null
    }
  }

  Component.onCompleted: {
    if (!demoMode) refreshSnapshot(false)
  }

  Component.onDestruction: {
    snapshotWatchdog.stop()
    if (snapshotProc.running) snapshotProc.running = false
    if (saveProc.running) {
      saveProc.payload = ""
      saveProc.stdinEnabled = false
      saveProc.running = false
    }
  }

  Timer {
    id: snapshotWatchdog
    interval: 15000
    onTriggered: {
      if (snapshotProc.running) {
        snapshotProc.running = false
        snapshotProc.buf = ""
        root.loadingSnapshot = false
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Timer {
    id: pollTimer
    interval: root.refreshIntervalSec * 1000
    repeat: true
    running: !root.demoMode && root.configured
    onTriggered: root.refreshSnapshot(root.popupOpen)
  }

  Timer {
    id: postActionTimer
    interval: 1800
    onTriggered: {
      root.refreshSnapshot(root.popupOpen)
      if (root.snapshotGuest !== null) root.openSnapshotsForGuest(root.snapshotGuest)
    }
  }

  Timer {
    id: toastTimer
    interval: 3400
    onTriggered: {
      root.toastText = ""
      root.toastIsError = false
    }
  }

  // ==================== HELPER PROCESSES ====================
  Process {
    id: snapshotProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { snapshotProc.buf += line } }
    onExited: function() {
      snapshotWatchdog.stop()
      root.loadingSnapshot = false
      if (!snapshotProc.buf) return
      try {
        var d = JSON.parse(snapshotProc.buf)
        if (!d) return
        root.configured = Boolean(d.configured)
        if (d.servers !== undefined) root.serversList = d.servers || []
        if (d.host !== undefined) root.host = String(d.host || "")
        if (d.port !== undefined) root.port = Number(d.port) || 8006
        if (d.baseUrl !== undefined) root.baseUrl = String(d.baseUrl || "")
        if (d.tokenId !== undefined) root.tokenId = String(d.tokenId || "")
        if (d.tlsMode !== undefined) root.tlsMode = String(d.tlsMode || "system-ca")
        if (d.pinnedFingerprint !== undefined) root.pinnedFingerprint = String(d.pinnedFingerprint || "")
        if (d.tools) root.toolsInfo = d.tools

        root.tlsUntrusted = Boolean(d.tlsUntrusted)
        root.pendingServerId = String(d.untrustedServerId || "")
        root.pendingServerLabel = String(d.untrustedServerLabel || "")
        root.pendingServerHost = String(d.untrustedServerHost || "")
        root.pendingFingerprint = String(d.fingerprint || "")
        root.pendingFingerprintHex = String(d.fingerprintHex || "")

        if (d.ok) {
          root.connected = Boolean(d.configured)
          root.lastError = String(d.error || "")
          if (d.cluster) root.clusterInfo = d.cluster
          root.nodesList = d.nodes || []
          root.guestsList = d.guests || []
          root.storageList = d.storage || []
          root.tasksList = d.tasks || []
          if (d.alerts) root.alertsInfo = d.alerts
        } else {
          root.connected = false
          root.lastError = String(d.error || strings.t("error.requestFailed"))
        }
      } catch (e) {}
    }
  }

  // Safe stdin-only credential & TLS pin persistence (never puts token in argv)
  Process {
    id: saveProc
    property string buf: ""
    property string payload: ""
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    stdout: SplitParser { onRead: function(line) { saveProc.buf += line } }
    onExited: function() {
      root.savingConfig = false
      payload = ""
      stdinEnabled = false
      try {
        var d = JSON.parse(saveProc.buf || "{}")
        if (d && d.ok) {
          root.configured = true
          root.connected = true
          root.tlsUntrusted = false
          root.pendingServerId = ""
          root.pendingServerLabel = ""
          root.pendingServerHost = ""
          root.pendingFingerprint = ""
          root.pendingFingerprintHex = ""
          root.lastError = ""
          if (d.servers) root.serversList = d.servers
          var srv = d.server || (d.servers && d.servers[0]) || {}
          root.host = String(srv.host || root.host)
          root.port = Number(srv.port) || 8006
          root.baseUrl = String(srv.baseUrl || root.baseUrl)
          root.tokenId = String(srv.tokenId || root.tokenId)
          root.tlsMode = String(srv.tlsMode || "system-ca")
          root.pinnedFingerprint = String(srv.pinnedFingerprint || "")
          var lbl = srv.label || (d.pveVersion ? ("PVE " + d.pveVersion) : root.host)
          root._showToast(strings.t("toast.connected").arg(lbl), false)
          root.refreshSnapshot(true)
          if (Model.toArray(root.discoveredServers).length > 0) root.discoverServers()
        } else {
          root.tlsUntrusted = Boolean(d && d.tlsUntrusted)
          root.pendingServerId = String((d && d.id) || "")
          root.pendingServerLabel = String((d && d.label) || "")
          root.pendingServerHost = String((d && d.host) || "")
          root.pendingFingerprint = String((d && d.fingerprint) || "")
          root.pendingFingerprintHex = String((d && d.fingerprintHex) || "")
          root.lastError = String((d && d.error) || strings.t("error.requestFailed"))
          if (!root.tlsUntrusted) root._showToast(root.lastError, true)
        }
      } catch (e) {
        root.lastError = strings.t("error.requestFailed")
        root._showToast(root.lastError, true)
      }
    }
  }

  Process {
    id: removeProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { removeProc.buf += line } }
    onExited: function() {
      try {
        var d = JSON.parse(removeProc.buf || "{}")
        if (d && d.ok) {
          root.serversList = d.servers || []
          root.configured = Boolean(d.configured)
          root._showToast(strings.t("toast.serverRemoved"), false)
          if (Model.toArray(root.discoveredServers).length > 0) root.discoverServers()
          if (root.configured) root.refreshSnapshot(true)
          else {
            root.connected = false
            root.nodesList = []
            root.guestsList = []
            root.storageList = []
            root.tasksList = []
          }
        }
      } catch (e) {}
    }
  }

  Process {
    id: clearProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { clearProc.buf += line } }
    onExited: function() {
      root.configured = false
      root.connected = false
      root.serversList = []
      root.host = ""
      root.baseUrl = ""
      root.tokenId = ""
      root.pinnedFingerprint = ""
      root.tlsUntrusted = false
      root.pendingServerId = ""
      root.pendingServerLabel = ""
      root.pendingServerHost = ""
      root.pendingFingerprint = ""
      root.pendingFingerprintHex = ""
      root.lastError = ""
      root.nodesList = []
      root.guestsList = []
      root.storageList = []
      root.tasksList = []
      root.snapshotGuest = null
      root._showToast(strings.t("toast.disconnected"), false)
    }
  }

  Process {
    id: discoverProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { discoverProc.buf += line } }
    onExited: function() {
      root.scanningServers = false
      root.scanDone = true
      try {
        var d = JSON.parse(discoverProc.buf || "{}")
        if (d && d.ok) root.discoveredServers = d.servers || []
      } catch (e) {}
    }
  }

  Process {
    id: pasteProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { pasteProc.buf += line } }
    onExited: function(code) {
      var val = String(pasteProc.buf || "").trim()
      pasteProc.buf = ""
      if (code === 0 && val) {
        root.pastedToken = ""
        root.pastedToken = val
      } else {
        root._showToast(strings.t("error.clipboardEmpty"), true)
      }
    }
  }

  Process {
    id: actionProc
    property string buf: ""
    property string guestName: ""
    property string actionName: ""
    stdout: SplitParser { onRead: function(line) { actionProc.buf += line } }
    onExited: function() {
      root.busyAction = false
      try {
        var d = JSON.parse(actionProc.buf || "{}")
        if (d && d.ok) {
          root._showToast(strings.t("toast.actionSent").arg(actionProc.actionName).arg(actionProc.guestName), false)
          postActionTimer.restart()
        } else {
          root._showToast((d && d.error) || strings.t("error.requestFailed"), true)
        }
      } catch (e) {
        root._showToast(strings.t("error.requestFailed"), true)
      }
    }
  }

  Process {
    id: snapListProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { snapListProc.buf += line } }
    onExited: function() {
      root.loadingSnapshots = false
      try {
        var d = JSON.parse(snapListProc.buf || "{}")
        if (d && d.ok) root.guestSnapshots = d.snapshots || []
        else root._showToast((d && d.error) || strings.t("error.requestFailed"), true)
      } catch (e) {}
    }
  }

  Process {
    id: snapOpProc
    property string buf: ""
    property string opName: ""
    property string snapName: ""
    stdout: SplitParser { onRead: function(line) { snapOpProc.buf += line } }
    onExited: function() {
      root.busySnapshot = false
      try {
        var d = JSON.parse(snapOpProc.buf || "{}")
        if (d && d.ok) {
          var tk = snapOpProc.opName === "create"
            ? "toast.snapCreated"
            : (snapOpProc.opName === "rollback" ? "toast.snapRollback" : "toast.snapDeleted")
          root._showToast(strings.t(tk).arg(snapOpProc.snapName), false)
          postActionTimer.restart()
        } else {
          root._showToast((d && d.error) || strings.t("error.requestFailed"), true)
        }
      } catch (e) {
        root._showToast(strings.t("error.requestFailed"), true)
      }
    }
  }

  // ==================== COMPACT ICON-ONLY BAR INDICATOR ====================
  WidgetButton {
    id: button
    bar: root.bar
    text: ""
    labelVisible: false
    hasVisualContent: true
    fixedWidth: root.vertical ? -1 : Math.ceil(barContent.implicitWidth + (root.showPill ? Style.spaceReal(12) : Style.spaceReal(9)))
    fixedHeight: root.vertical ? Math.ceil(barContent.implicitHeight + Style.spaceReal(7)) : -1
    tooltipText: Model.buildBarTooltip(
      root.effectiveConfigured,
      root.effectiveConnected,
      root.effectiveCluster,
      root.effectiveAlerts,
      root.effectiveHost,
      {
        title: strings.t("plugin.name"),
        notConfigured: strings.t("tooltip.notConfigured"),
        unreachable: strings.t("tooltip.unreachable"),
        hint: strings.t("tooltip.hint")
      }
    )

    onPressed: function(mouseButton) {
      if (mouseButton === Qt.MiddleButton) {
        if (root.effectiveBaseUrl) root.openWebUi("", "")
        else root.popupOpen = true
      } else if (mouseButton === Qt.RightButton) {
        if (root.popupOpen && root.activeTab === "nodes") {
          root.close()
        } else {
          root.activeTab = "nodes"
          root.popupOpen = true
        }
      } else {
        if (root.popupOpen) root.close()
        else root.popupOpen = true
      }
    }

    // Compact icon-only indicator (default) or detailed guest-count pill
    Item {
      id: barContent
      anchors.centerIn: parent
      implicitWidth: root.showPill ? pillRect.implicitWidth : barIcon.width
      implicitHeight: root.showPill ? pillRect.implicitHeight : barIcon.height

      readonly property color stateCol: {
        if (!root.effectiveConnected) {
          return root.bar ? root.bar.barForeground : Commons.Color.foreground
        }
        if (root.healthState === "error") return Commons.Color.urgent
        if (root.healthState === "warn") return Commons.Color.warning
        return Commons.Color.accent
      }

      ProxLensIcon {
        id: barIcon
        visible: !root.showPill
        anchors.centerIn: parent
        width: Math.max(15, Math.round(Style.font.body + 2))
        height: width
        iconColor: barContent.stateCol
      }

      Rectangle {
        id: pillRect
        visible: root.showPill
        anchors.centerIn: parent
        radius: Math.min(Style.cornerRadius > 0 ? Style.cornerRadius : Style.space(4), Style.space(6))
        color: root.healthState === "ok"
          ? Qt.rgba(Commons.Color.foreground.r, Commons.Color.foreground.g, Commons.Color.foreground.b, 0.08)
          : Qt.rgba(barContent.stateCol.r, barContent.stateCol.g, barContent.stateCol.b, 0.18)
        border.width: Style.spacing.hairline
        border.color: root.healthState === "ok"
          ? Qt.rgba(Commons.Color.foreground.r, Commons.Color.foreground.g, Commons.Color.foreground.b, 0.18)
          : Qt.rgba(barContent.stateCol.r, barContent.stateCol.g, barContent.stateCol.b, 0.65)
        implicitWidth: pillRow.implicitWidth + Style.space(10)
        implicitHeight: Style.space(20)

        Row {
          id: pillRow
          anchors.centerIn: parent
          spacing: Style.space(4)

          Rectangle {
            width: Style.space(6)
            height: Style.space(6)
            radius: width / 2
            color: root.healthState === "ok" ? "#34d399" : barContent.stateCol
            anchors.verticalCenter: parent.verticalCenter
          }

          ProxLensIcon {
            width: Math.max(13, Math.round(Style.font.bodySmall + 2))
            height: width
            iconColor: root.healthState === "ok"
              ? (root.bar ? root.bar.barForeground : Commons.Color.foreground)
              : barContent.stateCol
            anchors.verticalCenter: parent.verticalCenter
          }

          PlainText {
            text: root.runningCount + "/" + root.totalCount
            color: root.bar ? root.bar.barForeground : Commons.Color.foreground
            font.family: root.bar ? root.bar.fontFamily : Style.font.family
            font.pixelSize: Math.max(10, Math.round(Style.font.bodySmall))
            font.bold: true
            anchors.verticalCenter: parent.verticalCenter
          }
        }
      }
    }
  }

  // ==================== 4-TAB KEYBOARD DASHBOARD PANEL ====================
  KeyboardPanel {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    focusTarget: panel.defaultFocusTarget
    contentWidth: popup.fittedContentWidth(Style.space(544))
    contentHeight: popup.fittedContentHeight(panel.implicitHeight)

    ProxPanelContent {
      id: panel
      width: parent.width
      open: root.popupOpen
      strings: strings
      activeTab: root.activeTab
      barDisplayMode: root.barDisplayMode
      configured: root.effectiveConfigured
      connected: root.effectiveConnected
      host: root.effectiveHost
      port: root.effectivePort
      baseUrl: root.effectiveBaseUrl
      tokenId: root.effectiveTokenId
      tlsMode: root.effectiveTlsMode
      pinnedFingerprint: root.effectivePinnedFingerprint
      tlsUntrusted: root.tlsUntrusted
      pendingServerId: root.pendingServerId
      pendingServerLabel: root.pendingServerLabel
      pendingServerHost: root.pendingServerHost
      pendingFingerprint: root.pendingFingerprint
      pendingFingerprintHex: root.pendingFingerprintHex
      lastError: root.lastError
      readOnlyMode: root.readOnlyMode
      storageWarnPct: root.storageWarnPct
      serversList: root.effectiveServers
      clusterInfo: root.effectiveCluster
      nodesList: root.effectiveNodes
      guestsList: root.effectiveGuests
      storageList: root.effectiveStorage
      tasksList: root.effectiveTasks
      alertsInfo: root.effectiveAlerts
      loadingSnapshot: root.loadingSnapshot
      savingConfig: root.savingConfig
      scanningServers: root.scanningServers
      scanDone: root.scanDone
      discoveredServers: root.discoveredServers
      busyAction: root.busyAction
      pastedToken: root.pastedToken
      snapshotGuest: root.snapshotGuest
      loadingSnapshots: root.loadingSnapshots
      busySnapshot: root.busySnapshot
      guestSnapshots: root.effectiveSnapshots
      toastText: root.toastText
      toastIsError: root.toastIsError

      onTabSelected: function(tab) { root.activeTab = tab }
      onBarDisplayChanged: function(mode) { root.setBarDisplay(mode) }
      onCloseRequested: root.close()
      onRefreshRequested: root.refreshSnapshot(true)
      onOpenWebUiRequested: function(base, h) { root.openWebUi(base, h) }
      onOpenTokensPageRequested: function(h) { root.openTokensPage(h) }
      onOpenPermissionsPageRequested: function(h) { root.openPermissionsPage(h) }
      onSaveConfigRequested: function(sid, lbl, h, t, p) { root.saveConfig(sid, lbl, h, t, p) }
      onRemoveServerRequested: function(sid) { root.removeServer(sid) }
      onDiscoverServersRequested: root.discoverServers()
      onClearConfigRequested: root.clearConfig()
      onPasteTokenRequested: root.pasteTokenFromClipboard()
      onOpenGuestConsoleRequested: function(g, web) { root.openGuestConsole(g, web) }
      onGuestActionRequested: function(g, act) { root.runGuestAction(g, act) }
      onOpenSnapshotsRequested: function(g) { root.openSnapshotsForGuest(g) }
      onCloseSnapshotsRequested: root.snapshotGuest = null
      onSnapshotOpRequested: function(op, name, desc) { root.runSnapshotOp(op, name, desc) }
      onOpenNodeSshRequested: function(n) { root.openNodeSsh(n) }
    }
  }
}
