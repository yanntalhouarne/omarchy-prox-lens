import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "ProxModel.js" as Model

// 4-tab Proxmox VE dashboard hosted inside KeyboardPanel:
//   1. Guests  — keyboard-first VM/LXC search, live CPU/RAM, 1-click consoles, inline snapshots, guarded power actions
//   2. Nodes   — cluster quorum, per-node CPU/RAM/RootFS/load gauges, 1-click node SSH & Web UI
//   3. Storage — ZFS/LVM/NFS/PBS datastore usage bars with configurable high-usage warning alerts
//   4. Tasks   — cluster task & backup feed with Running / Errors / Backups filters
Item {
  id: popup

  required property var strings
  property bool open: false
  property string activeTab: "guests"
  property string barDisplayMode: "icon"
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
  property bool readOnlyMode: false
  property int storageWarnPct: 85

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

  property var snapshotGuest: null
  property bool loadingSnapshots: false
  property bool busySnapshot: false
  property var guestSnapshots: []

  property string toastText: ""
  property bool toastIsError: false

  // Local view state
  property string searchQuery: ""
  property string serverFilter: "all" // "all" | <serverId>
  property string guestFilter: "all"  // "all" | "running" | "stopped" | "lxc" | "qemu"
  property string nodeFilter: "all"
  property string taskFilter: "all"   // "all" | "running" | "errors" | "backups"
  property int selectedIndex: 0
  property bool showSetup: false
  property bool showGuide: false
  property string editingServerId: ""
  property string editingServerLabel: ""
  property string editingServerTokenId: ""
  property string prePinHost: ""
  property string prePinHex: ""
  property string prePinDisplay: ""
  property string armedActionKey: ""  // e.g. "pve-home:qemu:104:shutdown"
  property string armedSnapKey: ""    // e.g. "rollback:clean-base" or "delete:clean-base"

  signal tabSelected(string tab)
  signal barDisplayChanged(string mode)
  signal closeRequested()
  signal refreshRequested()
  signal openWebUiRequested(string baseOverride, string hashPath)
  signal openTokensPageRequested(string hostInput)
  signal openPermissionsPageRequested(string hostInput)
  signal saveConfigRequested(string serverId, string labelInput, string hostInput, string tokenInput, string pinHex)
  signal removeServerRequested(string serverId)
  signal discoverServersRequested()
  signal clearConfigRequested()
  signal pasteTokenRequested()
  signal openGuestConsoleRequested(var guest, bool preferWeb)
  signal guestActionRequested(var guest, string action)
  signal openSnapshotsRequested(var guest)
  signal closeSnapshotsRequested()
  signal snapshotOpRequested(string op, string snapName, string description)
  signal openNodeSshRequested(var node)

  implicitWidth: Style.space(544)
  implicitHeight: mainCol.implicitHeight
  readonly property alias defaultFocusTarget: keySink

  readonly property color fg: Commons.Color.popups.text
  readonly property color muted: Commons.Color.muted
  readonly property color accent: Commons.Color.accent
  readonly property color warnCol: Commons.Color.warning
  readonly property color critCol: Commons.Color.urgent
  readonly property color okCol: "#34d399"
  readonly property color cardBg: Qt.rgba(fg.r, fg.g, fg.b, 0.04)
  readonly property color cardBorder: Qt.rgba(fg.r, fg.g, fg.b, 0.11)
  readonly property color inputBg: Qt.rgba(fg.r, fg.g, fg.b, 0.06)

  readonly property bool multiServer: Model.toArray(serversList).length > 1
  readonly property var visibleNodes: Model.filterByServer(nodesList, serverFilter)
  readonly property var visibleNodesSummary: Model.summarizeNodesUsage(visibleNodes)
  readonly property var visibleStorage: Model.filterByServer(storageList, serverFilter)
  readonly property var filteredGuests: Model.filterGuests(guestsList, searchQuery, guestFilter, nodeFilter, serverFilter)
  readonly property var filteredTasks: Model.filterTasks(tasksList, taskFilter, serverFilter)
  readonly property bool setupVisible: showSetup || !configured || tlsUntrusted
  readonly property int failedTasks24h: (alertsInfo && Number(alertsInfo.failedTasks24h)) ? Number(alertsInfo.failedTasks24h) : 0
  readonly property int highStorageCount: (alertsInfo && Number(alertsInfo.highStorageCount)) ? Number(alertsInfo.highStorageCount) : 0
  readonly property var firstMissingPermServer: {
    var list = Model.toArray(serversList)
    for (var i = 0; i < list.length; i++) {
      if (list[i] && list[i].connected && list[i].missingPermissions) return list[i]
    }
    return null
  }

  readonly property var nodeFilterChips: {
    // Only show node-level chips when a single server/cluster has 2+ nodes (multi-server uses the top server bar!)
    if (multiServer && serverFilter === "all") return []
    var ns = Model.toArray(visibleNodes)
    if (ns.length <= 1) return []
    var out = [{ id: "all", label: strings.t("guests.filterAll") }]
    for (var i = 0; i < ns.length; i++) {
      if (ns[i] && ns[i].name) out.push({ id: String(ns[i].name), label: String(ns[i].name) })
    }
    return out
  }

  function _clearServerForm() {
    editingServerId = ""
    editingServerLabel = ""
    editingServerTokenId = ""
    prePinHost = ""
    prePinHex = ""
    prePinDisplay = ""
    labelInput.text = ""
    hostInput.text = ""
    tokenIdInput.text = ""
    tokenSecretInput.text = ""
  }

  function _loadServerForEdit(srv) {
    if (!srv) return
    editingServerId = String(srv.id || "")
    editingServerLabel = String(srv.label || "")
    editingServerTokenId = String(srv.tokenId || "")
    prePinHost = ""
    prePinHex = ""
    prePinDisplay = ""
    labelInput.text = String(srv.label || "")
    hostInput.text = srv.port && srv.port !== 8006 ? (srv.host + ":" + srv.port) : String(srv.host || "")
    tokenIdInput.text = String(srv.tokenId || "")
    tokenSecretInput.text = ""
    Qt.callLater(function() { hostInput.forceActiveFocus() })
  }

  function _effectivePinForForm() {
    if (prePinHex && hostInput.text.trim() === prePinHost) return prePinHex
    return ""
  }

  function _combinedTokenValue() {
    var tid = tokenIdInput.text.trim()
    var sec = tokenSecretInput.text.trim()
    if (!sec) return ""
    if (sec.toLowerCase().indexOf("pveapitoken=") === 0) sec = sec.slice(12).trim()
    if (sec.indexOf("=") !== -1 && sec.indexOf("!") !== -1) return sec
    if (tid) return tid + "=" + sec
    return sec
  }

  function _cardRadius() {
    var cr = Style.cornerRadius
    if (cr <= 0) return Style.space(4)
    return Math.min(cr, Style.space(8))
  }

  function _usageColor(pct) {
    if (pct >= popup.storageWarnPct) return popup.critCol
    if (pct >= Math.max(60, popup.storageWarnPct - 12)) return popup.warnCol
    return popup.accent
  }

  function _armAction(key, callback) {
    if (armedActionKey === key) {
      armedActionKey = ""
      armTimer.stop()
      callback()
    } else {
      armedActionKey = key
      armTimer.restart()
    }
  }

  function _armSnap(key, callback) {
    if (armedSnapKey === key) {
      armedSnapKey = ""
      armTimer.stop()
      callback()
    } else {
      armedSnapKey = key
      armTimer.restart()
    }
  }

  Timer {
    id: armTimer
    interval: 6000
    onTriggered: {
      popup.armedActionKey = ""
      popup.armedSnapKey = ""
    }
  }

  onPastedTokenChanged: {
    if (pastedToken !== "") {
      var val = pastedToken.trim()
      if (val.toLowerCase().indexOf("pveapitoken=") === 0) val = val.slice(12).trim()
      var eq = val.indexOf("=")
      if (eq > 0 && val.indexOf("!") > 0 && val.indexOf("!") < eq) {
        tokenIdInput.text = val.slice(0, eq).trim()
        tokenSecretInput.text = val.slice(eq + 1).trim()
        tokenSecretInput.forceActiveFocus()
      } else if (val.indexOf("!") > 0 && val.indexOf("@") > 0 && eq === -1) {
        tokenIdInput.text = val
        tokenSecretInput.forceActiveFocus()
      } else {
        tokenSecretInput.text = val
        tokenSecretInput.forceActiveFocus()
      }
    }
  }

  onSavingConfigChanged: {
    if (!savingConfig && configured && !tlsUntrusted && lastError === "") {
      _clearServerForm()
      showSetup = false
    }
  }

  onServerFilterChanged: {
    nodeFilter = "all"
    selectedIndex = 0
  }

  onServersListChanged: {
    if (serverFilter !== "all") {
      var list = Model.toArray(serversList)
      var found = false
      for (var i = 0; i < list.length; i++) {
        if (list[i] && list[i].id === serverFilter) { found = true; break }
      }
      if (!found) serverFilter = "all"
    }
  }

  onFilteredGuestsChanged: {
    if (selectedIndex >= filteredGuests.length) selectedIndex = Math.max(0, filteredGuests.length - 1)
  }

  onOpenChanged: {
    if (open) {
      selectedIndex = 0
      armedActionKey = ""
      armedSnapKey = ""
      Qt.callLater(function() {
        if (!popup.open) return
        if (popup.setupVisible) {
          hostInput.forceActiveFocus()
        } else if (popup.activeTab === "guests" && popup.snapshotGuest === null) {
          searchInput.forceActiveFocus()
        } else {
          keySink.forceActiveFocus()
        }
      })
    } else {
      if (configured && !tlsUntrusted) showSetup = false
      searchQuery = ""
      armedActionKey = ""
      armedSnapKey = ""
    }
  }

  onActiveTabChanged: {
    armedActionKey = ""
    armedSnapKey = ""
    if (open && activeTab === "guests" && !setupVisible && snapshotGuest === null) {
      Qt.callLater(function() {
        if (popup.open && popup.activeTab === "guests") searchInput.forceActiveFocus()
      })
    }
  }

  Item {
    id: keySink
    width: parent.width
    height: mainCol.implicitHeight
    focus: popup.open

    Keys.onPressed: function(event) {
      if (event.key === Qt.Key_Escape) {
        if (popup.snapshotGuest !== null) {
          popup.closeSnapshotsRequested()
        } else if (popup.showSetup && popup.configured) {
          popup.showSetup = false
        } else if (popup.searchQuery !== "") {
          popup.searchQuery = ""
        } else {
          popup.closeRequested()
        }
        event.accepted = true
      } else if (!searchInput.activeFocus && !labelInput.activeFocus && !hostInput.activeFocus && !tokenIdInput.activeFocus && !tokenSecretInput.activeFocus && !snapNameInput.activeFocus && !snapDescInput.activeFocus) {
        if (event.key === Qt.Key_1) { popup.tabSelected("guests"); event.accepted = true }
        else if (event.key === Qt.Key_2) { popup.tabSelected("nodes"); event.accepted = true }
        else if (event.key === Qt.Key_3) { popup.tabSelected("storage"); event.accepted = true }
        else if (event.key === Qt.Key_4) { popup.tabSelected("tasks"); event.accepted = true }
        else if (event.key === Qt.Key_R) { popup.refreshRequested(); event.accepted = true }
      }
    }

    Column {
      id: mainCol
      width: parent.width
      spacing: Style.space(8)

      // ===================== HEADER =====================
      RowLayout {
        width: parent.width
        spacing: Style.space(6)

        Column {
          Layout.fillWidth: true
          spacing: Style.space(1)

          Row {
            spacing: Style.space(6)
            ProxLensIcon {
              width: Math.max(15, Math.round(Style.font.subtitle + 1))
              height: width
              iconColor: popup.connected ? popup.accent : popup.fg
              anchors.verticalCenter: parent.verticalCenter
            }
            PlainText {
              text: strings.t("plugin.name")
              color: popup.fg
              font.family: Style.font.family
              font.pixelSize: Style.font.subtitle
              font.bold: true
              anchors.verticalCenter: parent.verticalCenter
            }
          }

          PlainText {
            text: {
              if (!popup.configured) return strings.t("header.unconfigured")
              if (!popup.connected) return strings.t("header.unreachable")
              var c = popup.clusterInfo || {}
              if (popup.multiServer) {
                return strings.t("header.serversSummary")
                  .arg(Number(c.guestsRunning) || 0)
                  .arg(Number(c.guestsTotal) || 0)
                  .arg(Number(c.serversOnline) || 0)
                  .arg(Number(c.serversTotal) || 0)
              }
              return strings.t("header.summary")
                .arg(Number(c.guestsRunning) || 0)
                .arg(Number(c.guestsTotal) || 0)
                .arg(Number(c.nodesOnline) || 0)
                .arg(Number(c.nodesTotal) || 0)
            }
            color: !popup.configured ? popup.muted : (popup.connected ? popup.accent : popup.critCol)
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            elide: Text.ElideRight
          }
        }

        // 4-tab switcher
        Rectangle {
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder
          implicitWidth: tabRow.implicitWidth + Style.space(4)
          implicitHeight: Style.space(26)

          Row {
            id: tabRow
            anchors.centerIn: parent
            spacing: Style.space(2)

            Repeater {
              model: [
                { id: "guests",  glyph: "󰒍", label: strings.t("tab.guests"),  badge: 0 },
                { id: "nodes",   glyph: "󰣀", label: strings.t("tab.nodes"),   badge: 0 },
                { id: "storage", glyph: "󰋊", label: strings.t("tab.storage"), badge: popup.highStorageCount },
                { id: "tasks",   glyph: "󰋚", label: strings.t("tab.tasks"),   badge: popup.failedTasks24h }
              ]
              delegate: Rectangle {
                id: tabBtn
                required property var modelData
                readonly property bool isCurrent: popup.activeTab === modelData.id
                readonly property bool isHot: tabHover.hovered
                radius: Math.max(1, popup._cardRadius() - 2)
                implicitWidth: tabLbl.implicitWidth + Style.space(10)
                implicitHeight: Style.space(22)
                color: isCurrent
                  ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.24)
                  : (isHot ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08) : "transparent")
                border.width: isCurrent ? Style.spacing.hairline : 0
                border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55)

                HoverHandler { id: tabHover }

                Row {
                  id: tabLbl
                  anchors.centerIn: parent
                  spacing: Style.space(4)
                  PlainText {
                    text: tabBtn.modelData.glyph
                    color: tabBtn.isCurrent ? popup.accent : popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    anchors.verticalCenter: parent.verticalCenter
                  }
                  PlainText {
                    text: tabBtn.modelData.label
                    color: tabBtn.isCurrent ? popup.fg : popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: tabBtn.isCurrent
                    anchors.verticalCenter: parent.verticalCenter
                  }
                  Rectangle {
                    visible: (tabBtn.modelData.badge || 0) > 0
                    width: Style.space(6)
                    height: Style.space(6)
                    radius: width / 2
                    color: tabBtn.modelData.id === "tasks" ? popup.critCol : popup.warnCol
                    anchors.verticalCenter: parent.verticalCenter
                  }
                }

                MouseArea {
                  anchors.fill: parent
                  cursorShape: Qt.PointingHandCursor
                  onClicked: popup.tabSelected(tabBtn.modelData.id)
                }
              }
            }
          }
        }

        Button {
          iconText: "󰑐"
          iconSpinning: popup.loadingSnapshot
          iconSize: Style.font.bodySmall
          tooltipText: Model.neutralizeMarkup(strings.t("action.refresh"), 64)
          horizontalPadding: Style.space(5)
          verticalPadding: Style.space(4)
          foreground: popup.muted
          onClicked: popup.refreshRequested()
        }

        Button {
          visible: popup.baseUrl !== ""
          iconText: "󰖟"
          iconSize: Style.font.bodySmall
          tooltipText: Model.neutralizeMarkup(strings.t("action.webUi"), 64)
          horizontalPadding: Style.space(5)
          verticalPadding: Style.space(4)
          foreground: popup.muted
          onClicked: popup.openWebUiRequested("", "")
        }

        Button {
          iconText: popup.configured && !popup.tlsUntrusted ? "󰌋" : "󰒓"
          iconSize: Style.font.bodySmall
          selected: popup.showSetup
          tooltipText: Model.neutralizeMarkup(strings.t("action.setupTooltip"), 80)
          horizontalPadding: Style.space(5)
          verticalPadding: Style.space(4)
          foreground: popup.tlsUntrusted ? popup.warnCol : (popup.configured ? popup.okCol : popup.accent)
          accent: popup.accent
          onClicked: popup.showSetup = !popup.showSetup
        }
      }

      // ===================== UNIFIED MULTI-SERVER SCOPE BAR =====================
      Flow {
        visible: popup.multiServer && !popup.setupVisible
        width: parent.width
        spacing: Style.space(5)

        Rectangle {
          readonly property bool isSel: popup.serverFilter === "all"
          radius: Style.space(4)
          implicitWidth: allSrvTxt.implicitWidth + Style.space(14)
          implicitHeight: Style.space(21)
          color: isSel ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : popup.cardBg
          border.width: Style.spacing.hairline
          border.color: isSel ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55) : popup.cardBorder

          PlainText {
            id: allSrvTxt
            anchors.centerIn: parent
            text: strings.t("servers.allChip").arg(Model.toArray(popup.serversList).length)
            color: parent.isSel ? popup.fg : popup.muted
            font.family: Style.font.family
            font.pixelSize: Math.max(9, Style.font.caption - 1)
            font.bold: parent.isSel
          }
          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: popup.serverFilter = "all"
          }
        }

        Repeater {
          model: Model.toArray(popup.serversList)
          delegate: Rectangle {
            id: srvChip
            required property var modelData
            readonly property bool isSel: popup.serverFilter === modelData.id
            radius: Style.space(4)
            implicitWidth: srvChipRow.implicitWidth + Style.space(12)
            implicitHeight: Style.space(21)
            color: isSel ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : popup.cardBg
            border.width: Style.spacing.hairline
            border.color: isSel
              ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55)
              : (!modelData.connected ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.45) : popup.cardBorder)

            Row {
              id: srvChipRow
              anchors.centerIn: parent
              spacing: Style.space(5)
              Rectangle {
                width: Style.space(6)
                height: Style.space(6)
                radius: width / 2
                color: srvChip.modelData.tlsUntrusted
                  ? popup.warnCol
                  : (srvChip.modelData.connected ? popup.okCol : popup.critCol)
                anchors.verticalCenter: parent.verticalCenter
              }
              PlainText {
                text: srvChip.modelData.label
                color: srvChip.isSel ? popup.fg : popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
                font.bold: srvChip.isSel
                anchors.verticalCenter: parent.verticalCenter
              }
              PlainText {
                visible: Boolean(srvChip.modelData.connected)
                text: (Number(srvChip.modelData.guestsRunning) || 0) + "/" + (Number(srvChip.modelData.guestsTotal) || 0)
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(8, Style.font.caption - 2)
                anchors.verticalCenter: parent.verticalCenter
              }
            }
            MouseArea {
              anchors.fill: parent
              cursorShape: Qt.PointingHandCursor
              onClicked: popup.serverFilter = srvChip.modelData.id
            }
          }
        }
      }

      // ===================== MISSING PERMISSIONS HELPER BANNER =====================
      Rectangle {
        visible: popup.firstMissingPermServer !== null && !popup.setupVisible
        width: parent.width
        implicitHeight: visible ? mpCol.implicitHeight + Style.space(12) : 0
        radius: popup._cardRadius()
        color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.13)
        border.width: Style.spacing.hairline
        border.color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.55)

        Column {
          id: mpCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(8)
          spacing: Style.space(5)

          PlainText {
            width: parent.width
            wrapMode: Text.WordWrap
            text: popup.firstMissingPermServer
              ? "󰀦  " + strings.t("setup.missingPermTitle").arg(popup.firstMissingPermServer.label).arg(popup.firstMissingPermServer.tokenId || "API token")
              : ""
            color: popup.warnCol
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            font.bold: true
          }

          PlainText {
            width: parent.width
            wrapMode: Text.WordWrap
            text: strings.t("setup.missingPermHint")
            color: popup.fg
            font.family: Style.font.family
            font.pixelSize: Math.max(9, Style.font.caption - 1)
          }

          Row {
            spacing: Style.space(6)
            Button {
              text: strings.t("setup.openPermissions")
              iconText: "󰏌"
              fontSize: Style.font.caption
              iconSize: Style.font.caption
              bordered: true
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(2)
              foreground: popup.warnCol
              accent: popup.warnCol
              onClicked: if (popup.firstMissingPermServer) popup.openPermissionsPageRequested(popup.firstMissingPermServer.baseUrl)
            }
            Button {
              text: strings.t("setup.recheck")
              iconText: "󰑐"
              iconSpinning: popup.loadingSnapshot
              fontSize: Style.font.caption
              iconSize: Style.font.caption
              bordered: true
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(2)
              foreground: popup.fg
              accent: popup.accent
              onClicked: popup.refreshRequested()
            }
          }
        }
      }

      // ===================== COLLAPSIBLE API & MULTI-SERVER SETUP =====================
      Rectangle {
        visible: popup.setupVisible
        width: parent.width
        implicitHeight: visible ? setupCol.implicitHeight + Style.space(14) : 0
        radius: popup._cardRadius()
        color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.09)
        border.width: Style.spacing.hairline
        border.color: popup.tlsUntrusted
          ? Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.65)
          : Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.40)

        Column {
          id: setupCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(8)
          spacing: Style.space(6)

          RowLayout {
            width: parent.width
            spacing: Style.space(6)

            PlainText {
              text: popup.editingServerId
                ? strings.t("setup.editServer").arg(popup.editingServerLabel || popup.editingServerId)
                : strings.t("setup.title")
              color: popup.fg
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
              Layout.fillWidth: true
              elide: Text.ElideRight
            }

            Button {
              visible: popup.editingServerId !== ""
              text: strings.t("action.cancel")
              fontSize: Math.max(9, Style.font.caption - 1)
              horizontalPadding: Style.space(6)
              verticalPadding: Style.space(2)
              foreground: popup.muted
              onClicked: popup._clearServerForm()
            }

            Button {
              text: popup.scanningServers ? strings.t("setup.scanning") : strings.t("setup.scanNetwork")
              iconText: "󰛳"
              iconSpinning: popup.scanningServers
              fontSize: Math.max(9, Style.font.caption - 1)
              iconSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              tooltipText: Model.neutralizeMarkup(strings.t("setup.scanTooltip"), 96)
              horizontalPadding: Style.space(6)
              verticalPadding: Style.space(2)
              foreground: popup.accent
              accent: popup.accent
              onClicked: popup.discoverServersRequested()
            }

            Button {
              text: strings.t("setup.guideToggle")
              iconText: "󰋗"
              selected: popup.showGuide || !popup.configured
              fontSize: Math.max(9, Style.font.caption - 1)
              iconSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              horizontalPadding: Style.space(6)
              verticalPadding: Style.space(2)
              foreground: (popup.showGuide || !popup.configured) ? popup.accent : popup.muted
              accent: popup.accent
              onClicked: popup.showGuide = !popup.showGuide
            }
          }

          // Inline Bar Indicator Style Switcher (Compact Icon vs Detailed Pill)
          Rectangle {
            width: parent.width
            implicitHeight: proxBarStyleRow.implicitHeight + Style.space(10)
            radius: Math.max(2, popup._cardRadius() - 2)
            color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.04)
            border.width: Style.spacing.hairline
            border.color: popup.cardBorder

            RowLayout {
              id: proxBarStyleRow
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(6)
              spacing: Style.space(8)

              PlainText {
                text: strings.t("setup.barDisplay")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
                Layout.fillWidth: true
              }

              Row {
                spacing: Style.space(4)
                Repeater {
                  model: [
                    { id: "icon", label: strings.t("setup.barIcon") },
                    { id: "pill", label: strings.t("setup.barPill") }
                  ]
                  delegate: Rectangle {
                    id: pbdPill
                    required property var modelData
                    readonly property bool selected: popup.barDisplayMode === modelData.id
                    radius: Math.max(2, popup._cardRadius() - 3)
                    implicitWidth: pbdLbl.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(20)
                    color: selected
                      ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22)
                      : (pbdHover.hovered ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08) : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.04))
                    border.width: Style.spacing.hairline
                    border.color: selected ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.65) : popup.cardBorder

                    PlainText {
                      id: pbdLbl
                      anchors.centerIn: parent
                      text: pbdPill.modelData.label
                      color: pbdPill.selected ? popup.fg : popup.muted
                      font.family: Style.font.family
                      font.pixelSize: Math.max(9, Style.font.caption - 1)
                      font.bold: pbdPill.selected
                    }
                    HoverHandler { id: pbdHover; acceptedDevices: PointerDevice.Mouse | PointerDevice.TouchPad | PointerDevice.Stylus }
                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: popup.barDisplayChanged(pbdPill.modelData.id)
                    }
                  }
                }
              }
            }
          }

          // Configured servers list (supports adding 2+ independent Proxmox servers!)
          Column {
            visible: Model.toArray(popup.serversList).length > 0
            width: parent.width
            spacing: Style.space(3)

            Repeater {
              model: Model.toArray(popup.serversList)
              delegate: Rectangle {
                id: srvRow
                required property var modelData
                width: parent.width
                height: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.editingServerId === modelData.id
                  ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.16)
                  : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.04)
                border.width: Style.spacing.hairline
                border.color: popup.cardBorder

                RowLayout {
                  anchors.fill: parent
                  anchors.leftMargin: Style.space(7)
                  anchors.rightMargin: Style.space(4)
                  spacing: Style.space(6)

                  Rectangle {
                    width: Style.space(7)
                    height: Style.space(7)
                    radius: width / 2
                    color: srvRow.modelData.tlsUntrusted
                      ? popup.warnCol
                      : (srvRow.modelData.connected ? popup.okCol : popup.critCol)
                  }
                  PlainText {
                    text: srvRow.modelData.label
                    color: popup.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: true
                  }
                  PlainText {
                    text: srvRow.modelData.host + ":" + srvRow.modelData.port + " · " + (srvRow.modelData.tlsMode || "tls")
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Math.max(9, Style.font.caption - 1)
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                  }
                  Button {
                    iconText: "󰖟"
                    iconSize: Math.max(9, Style.font.caption - 1)
                    tooltipText: Model.neutralizeMarkup(strings.t("action.webUi"), 48)
                    horizontalPadding: Style.space(4)
                    verticalPadding: Style.space(1)
                    foreground: popup.muted
                    onClicked: popup.openWebUiRequested(srvRow.modelData.baseUrl, "")
                  }
                  Button {
                    iconText: "󰏫"
                    iconSize: Math.max(9, Style.font.caption - 1)
                    tooltipText: Model.neutralizeMarkup(strings.t("setup.editTooltip"), 48)
                    horizontalPadding: Style.space(4)
                    verticalPadding: Style.space(1)
                    foreground: popup.accent
                    onClicked: popup._loadServerForEdit(srvRow.modelData)
                  }
                  Button {
                    iconText: "󰅖"
                    iconSize: Math.max(9, Style.font.caption - 1)
                    tooltipText: Model.neutralizeMarkup(strings.t("setup.removeTooltip"), 48)
                    horizontalPadding: Style.space(4)
                    verticalPadding: Style.space(1)
                    foreground: popup.critCol
                    onClicked: {
                      if (popup.editingServerId === srvRow.modelData.id) popup._clearServerForm()
                      popup.removeServerRequested(srvRow.modelData.id)
                    }
                  }
                }
              }
            }
          }

          // Auto-discovered Proxmox VE servers (click any to auto-fill Label + Host)
          Column {
            visible: popup.scanningServers || Model.toArray(popup.discoveredServers).length > 0 || popup.scanDone
            width: parent.width
            spacing: Style.space(4)

            PlainText {
              visible: Model.toArray(popup.discoveredServers).length > 0
              text: strings.t("setup.discoveredTitle")
              color: popup.accent
              font.family: Style.font.family
              font.pixelSize: Math.max(9, Style.font.caption - 1)
              font.bold: true
            }

            PlainText {
              visible: !popup.scanningServers && popup.scanDone && Model.toArray(popup.discoveredServers).length === 0
              text: strings.t("setup.scanNone")
              color: popup.muted
              font.family: Style.font.family
              font.pixelSize: Math.max(9, Style.font.caption - 1)
            }

            Flow {
              visible: Model.toArray(popup.discoveredServers).length > 0
              width: parent.width
              spacing: Style.space(4)

              Repeater {
                model: Model.toArray(popup.discoveredServers).slice(0, 8)
                delegate: Rectangle {
                  id: discChip
                  required property var modelData
                  readonly property bool isHot: discHover.hovered
                  radius: Style.space(4)
                  implicitWidth: discRow.implicitWidth + Style.space(12)
                  implicitHeight: Style.space(22)
                  color: discChip.modelData.alreadyConfigured
                    ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.10)
                    : (isHot ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.24) : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.05))
                  border.width: Style.spacing.hairline
                  border.color: discChip.modelData.alreadyConfigured
                    ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.40)
                    : (isHot ? popup.accent : popup.cardBorder)

                  HoverHandler { id: discHover }

                  MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: {
                      popup.editingServerId = ""
                      popup.editingServerLabel = ""
                      popup.editingServerTokenId = ""
                      labelInput.text = String(discChip.modelData.label || "")
                      var hStr = discChip.modelData.port && discChip.modelData.port !== 8006
                        ? (discChip.modelData.ip + ":" + discChip.modelData.port)
                        : String(discChip.modelData.ip || "")
                      hostInput.text = hStr
                      popup.prePinHost = hStr
                      popup.prePinHex = String(discChip.modelData.fingerprintHex || "")
                      popup.prePinDisplay = String(discChip.modelData.fingerprint || "")
                      if (tokenIdInput.text.trim() === "") tokenIdInput.text = "root@pam!proxlens"
                      tokenSecretInput.text = ""
                      Qt.callLater(function() { tokenSecretInput.forceActiveFocus() })
                    }
                  }

                  Row {
                    id: discRow
                    anchors.centerIn: parent
                    spacing: Style.space(4)
                    PlainText {
                      text: discChip.modelData.alreadyConfigured ? "󰄬" : "󰐕"
                      color: discChip.modelData.alreadyConfigured ? popup.okCol : popup.accent
                      font.family: Style.font.family
                      font.pixelSize: Math.max(9, Style.font.caption - 1)
                      anchors.verticalCenter: parent.verticalCenter
                    }
                    PlainText {
                      text: discChip.modelData.label
                      color: popup.fg
                      font.family: Style.font.family
                      font.pixelSize: Math.max(9, Style.font.caption - 1)
                      font.bold: true
                      anchors.verticalCenter: parent.verticalCenter
                    }
                    PlainText {
                      text: Model.networkSourceLabel(discChip.modelData.source)
                      color: discChip.modelData.source === "lan" ? popup.muted : popup.accent
                      font.family: Style.font.family
                      font.pixelSize: Math.max(8, Style.font.caption - 2)
                      font.bold: true
                      anchors.verticalCenter: parent.verticalCenter
                    }
                    PlainText {
                      text: discChip.modelData.ip + " · " + discChip.modelData.latencyMs + "ms"
                      color: popup.muted
                      font.family: Style.font.family
                      font.pixelSize: Math.max(8, Style.font.caption - 2)
                      anchors.verticalCenter: parent.verticalCenter
                    }
                    PlainText {
                      visible: Boolean(discChip.modelData.alreadyConfigured)
                      text: strings.t("setup.addedBadge")
                      color: popup.okCol
                      font.family: Style.font.family
                      font.pixelSize: Math.max(8, Style.font.caption - 2)
                      font.bold: true
                      anchors.verticalCenter: parent.verticalCenter
                    }
                    Button {
                      iconText: "󰖟"
                      iconSize: Math.max(9, Style.font.caption - 1)
                      tooltipText: Model.neutralizeMarkup(strings.t("setup.openServerWeb").arg(discChip.modelData.label), 64)
                      horizontalPadding: Style.space(3)
                      verticalPadding: Style.space(1)
                      foreground: popup.accent
                      anchors.verticalCenter: parent.verticalCenter
                      onClicked: {
                        popup.editingServerId = ""
                        popup.editingServerLabel = ""
                        popup.editingServerTokenId = ""
                        labelInput.text = String(discChip.modelData.label || "")
                        var hStr = discChip.modelData.port && discChip.modelData.port !== 8006
                          ? (discChip.modelData.ip + ":" + discChip.modelData.port)
                          : String(discChip.modelData.ip || "")
                        hostInput.text = hStr
                        popup.prePinHost = hStr
                        popup.prePinHex = String(discChip.modelData.fingerprintHex || "")
                        popup.prePinDisplay = String(discChip.modelData.fingerprint || "")
                        if (tokenIdInput.text.trim() === "") tokenIdInput.text = "root@pam!proxlens"
                        popup.openWebUiRequested("https://" + discChip.modelData.ip + ":" + (discChip.modelData.port || 8006), "v1:0:=cluster/apitoken")
                      }
                    }
                  }
                }
              }
            }
          }

          // Label + Host input row
          RowLayout {
            width: parent.width
            spacing: Style.space(6)

            Rectangle {
              Layout.preferredWidth: Style.space(146)
              implicitHeight: Style.space(26)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: popup.inputBg
              border.width: Style.spacing.hairline
              border.color: labelInput.activeFocus ? popup.accent : popup.cardBorder

              PlainText {
                visible: labelInput.text === ""
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.leftMargin: Style.space(7)
                text: strings.t("setup.labelPlaceholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }

              TextInput {
                id: labelInput
                anchors.fill: parent
                leftPadding: Style.space(7)
                rightPadding: Style.space(7)
                verticalAlignment: TextInput.AlignVCenter
                selectByMouse: true
                activeFocusOnPress: true
                maximumLength: 40
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                clip: true
                onAccepted: hostInput.forceActiveFocus()
              }
            }

            Rectangle {
              Layout.fillWidth: true
              implicitHeight: Style.space(26)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: popup.inputBg
              border.width: Style.spacing.hairline
              border.color: hostInput.activeFocus ? popup.accent : popup.cardBorder

              PlainText {
                visible: hostInput.text === ""
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.leftMargin: Style.space(8)
                text: strings.t("setup.hostPlaceholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }

              TextInput {
                id: hostInput
                anchors.fill: parent
                leftPadding: Style.space(8)
                rightPadding: Style.space(8)
                verticalAlignment: TextInput.AlignVCenter
                selectByMouse: true
                activeFocusOnPress: true
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                clip: true
                onAccepted: tokenIdInput.forceActiveFocus()
              }
            }
          }

          // Token ID + Secret UUID + Paste + Add/Connect (matches Proxmox API Token dialog 1:1)
          RowLayout {
            width: parent.width
            spacing: Style.space(5)

            Rectangle {
              Layout.preferredWidth: Style.space(160)
              implicitHeight: Style.space(26)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: popup.inputBg
              border.width: Style.spacing.hairline
              border.color: tokenIdInput.activeFocus ? popup.accent : popup.cardBorder

              PlainText {
                visible: tokenIdInput.text === ""
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.leftMargin: Style.space(7)
                text: strings.t("setup.tokenIdPlaceholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }

              TextInput {
                id: tokenIdInput
                anchors.fill: parent
                leftPadding: Style.space(7)
                rightPadding: Style.space(7)
                verticalAlignment: TextInput.AlignVCenter
                selectByMouse: true
                activeFocusOnPress: true
                maximumLength: 80
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                clip: true
                onTextChanged: {
                  var eq = text.indexOf("=")
                  if (eq > 0 && text.indexOf("!") > 0 && text.indexOf("!") < eq) {
                    var left = text.slice(0, eq).trim()
                    var right = text.slice(eq + 1).trim()
                    if (left.toLowerCase().indexOf("pveapitoken=") === 0) left = left.slice(12).trim()
                    tokenIdInput.text = left
                    tokenSecretInput.text = right
                  }
                }
                onAccepted: tokenSecretInput.forceActiveFocus()
              }
            }

            Rectangle {
              Layout.fillWidth: true
              implicitHeight: Style.space(26)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: popup.inputBg
              border.width: Style.spacing.hairline
              border.color: tokenSecretInput.activeFocus ? popup.accent : popup.cardBorder

              PlainText {
                visible: tokenSecretInput.text === ""
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.leftMargin: Style.space(7)
                text: popup.editingServerTokenId ? "••••••••" : strings.t("setup.secretPlaceholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }

              TextInput {
                id: tokenSecretInput
                anchors.fill: parent
                leftPadding: Style.space(7)
                rightPadding: Style.space(7)
                verticalAlignment: TextInput.AlignVCenter
                echoMode: TextInput.Password
                selectByMouse: true
                activeFocusOnPress: true
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                clip: true
                onAccepted: {
                  if (!popup.savingConfig) {
                    popup.saveConfigRequested(popup.editingServerId, labelInput.text.trim(), hostInput.text.trim(), popup._combinedTokenValue(), popup._effectivePinForForm())
                  }
                }
              }
            }

            Button {
              text: strings.t("action.paste")
              iconText: "󰅌"
              fontSize: Style.font.caption
              iconSize: Style.font.caption
              bordered: true
              tooltipText: Model.neutralizeMarkup(strings.t("action.pasteTooltip"), 64)
              horizontalPadding: Style.space(7)
              verticalPadding: Style.space(3)
              foreground: popup.fg
              accent: popup.accent
              onClicked: popup.pasteTokenRequested()
            }

            Button {
              text: popup.savingConfig ? "…" : (popup.configured && !popup.editingServerId ? strings.t("setup.addServer") : strings.t("action.save"))
              fontSize: Style.font.caption
              bordered: true
              horizontalPadding: Style.space(9)
              verticalPadding: Style.space(3)
              foreground: popup.fg
              accent: popup.accent
              onClicked: {
                if (!popup.savingConfig) {
                  popup.saveConfigRequested(popup.editingServerId, labelInput.text.trim(), hostInput.text.trim(), popup._combinedTokenValue(), popup._effectivePinForForm())
                }
              }
            }
          }

          // Subtle confirmation line showing that the discovered server's SHA-256 cert pin is pre-loaded
          PlainText {
            visible: popup._effectivePinForForm() !== "" && !popup.tlsUntrusted
            width: parent.width
            elide: Text.ElideRight
            text: "󰌾  " + strings.t("setup.pinReady").arg(popup.prePinDisplay.slice(0, 23))
            color: popup.okCol
            font.family: Style.font.family
            font.pixelSize: Math.max(9, Style.font.caption - 1)
          }

          // 1-Click TOFU TLS Fingerprint Pinning Card (shown when stock self-signed Proxmox cert is detected)
          Rectangle {
            visible: popup.tlsUntrusted && popup.pendingFingerprint !== ""
            width: parent.width
            implicitHeight: visible ? pinCol.implicitHeight + Style.space(10) : 0
            radius: Math.max(2, popup._cardRadius() - 2)
            color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.12)
            border.width: Style.spacing.hairline
            border.color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.50)

            Column {
              id: pinCol
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.margins: Style.space(6)
              spacing: Style.space(4)

              RowLayout {
                width: parent.width
                spacing: Style.space(6)
                PlainText {
                  text: "󰀦  " + strings.t("setup.tlsPinPrompt")
                  color: popup.warnCol
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  font.bold: true
                  Layout.fillWidth: true
                  elide: Text.ElideRight
                }
                Button {
                  text: popup.savingConfig ? "…" : strings.t("setup.trustAndPin")
                  iconText: "󰄬"
                  fontSize: Style.font.caption
                  iconSize: Style.font.caption
                  bordered: true
                  horizontalPadding: Style.space(8)
                  verticalPadding: Style.space(2)
                  foreground: popup.warnCol
                  accent: popup.warnCol
                  onClicked: {
                    if (!popup.savingConfig) {
                      var sid = popup.editingServerId || popup.pendingServerId
                      var lbl = labelInput.text.trim() || popup.pendingServerLabel
                      var hst = hostInput.text.trim() || popup.pendingServerHost
                      popup.saveConfigRequested(sid, lbl, hst, popup._combinedTokenValue(), popup.pendingFingerprintHex)
                    }
                  }
                }
              }

              PlainText {
                width: parent.width
                wrapMode: Text.WrapAnywhere
                text: "SHA-256: " + popup.pendingFingerprint
                color: popup.fg
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }
            }
          }

          PlainText {
            visible: popup.lastError !== "" && !popup.tlsUntrusted
            width: parent.width
            wrapMode: Text.WordWrap
            text: popup.lastError
            color: popup.critCol
            font.family: Style.font.family
            font.pixelSize: Math.max(9, Style.font.caption - 1)
          }

          // Built-in step-by-step Proxmox Web UI instructions (auto-shown on first setup, toggleable via Guide)
          Rectangle {
            visible: popup.showGuide || !popup.configured
            width: parent.width
            implicitHeight: visible ? guideCol.implicitHeight + Style.space(10) : 0
            radius: Math.max(2, popup._cardRadius() - 2)
            color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.04)
            border.width: Style.spacing.hairline
            border.color: popup.cardBorder

            Column {
              id: guideCol
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.margins: Style.space(6)
              spacing: Style.space(3)

              RowLayout {
                width: parent.width
                spacing: Style.space(6)
                PlainText {
                  Layout.fillWidth: true
                  elide: Text.ElideRight
                  text: strings.t("setup.guideTitle")
                  color: popup.accent
                  font.family: Style.font.family
                  font.pixelSize: Math.max(9, Style.font.caption - 1)
                  font.bold: true
                }
                Button {
                  text: strings.t("setup.stepTokens")
                  iconText: "󰏌"
                  fontSize: Math.max(9, Style.font.caption - 1)
                  iconSize: Math.max(9, Style.font.caption - 1)
                  bordered: true
                  horizontalPadding: Style.space(6)
                  verticalPadding: Style.space(1)
                  foreground: popup.accent
                  accent: popup.accent
                  onClicked: popup.openTokensPageRequested(hostInput.text.trim())
                }
                Button {
                  text: strings.t("setup.stepPerms")
                  iconText: "󰏌"
                  fontSize: Math.max(9, Style.font.caption - 1)
                  iconSize: Math.max(9, Style.font.caption - 1)
                  bordered: true
                  horizontalPadding: Style.space(6)
                  verticalPadding: Style.space(1)
                  foreground: popup.accent
                  accent: popup.accent
                  onClicked: popup.openPermissionsPageRequested(hostInput.text.trim())
                }
              }
              PlainText {
                width: parent.width
                wrapMode: Text.WordWrap
                text: strings.t("setup.guideStep1")
                color: popup.fg
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }
              PlainText {
                width: parent.width
                wrapMode: Text.WordWrap
                text: strings.t("setup.guideStep2")
                color: popup.fg
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }
              PlainText {
                width: parent.width
                wrapMode: Text.WordWrap
                text: strings.t("setup.guideStep3")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }
            }
          }
        }
      }

      // ===================== INLINE SNAPSHOTS DRAWER =====================
      Rectangle {
        visible: popup.snapshotGuest !== null
        width: parent.width
        implicitHeight: visible ? snapCol.implicitHeight + Style.space(14) : 0
        radius: popup._cardRadius()
        color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.08)
        border.width: Style.spacing.hairline
        border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.45)

        Column {
          id: snapCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(8)
          spacing: Style.space(6)

          RowLayout {
            width: parent.width
            spacing: Style.space(6)
            PlainText {
              text: "󰁯"
              color: popup.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }
            PlainText {
              text: popup.snapshotGuest
                ? strings.t("snapshots.title").arg(popup.snapshotGuest.name).arg(popup.snapshotGuest.vmid)
                : ""
              color: popup.fg
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
              Layout.fillWidth: true
              elide: Text.ElideRight
            }
            Button {
              iconText: "󰅖"
              iconSize: Style.font.caption
              horizontalPadding: Style.space(4)
              verticalPadding: Style.space(2)
              foreground: popup.muted
              onClicked: popup.closeSnapshotsRequested()
            }
          }

          // Create Snapshot bar (hidden in read-only mode)
          RowLayout {
            visible: !popup.readOnlyMode
            width: parent.width
            spacing: Style.space(5)

            Rectangle {
              Layout.preferredWidth: Style.space(150)
              implicitHeight: Style.space(25)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: popup.inputBg
              border.width: Style.spacing.hairline
              border.color: snapNameInput.activeFocus ? popup.accent : popup.cardBorder
              PlainText {
                visible: snapNameInput.text === ""
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.leftMargin: Style.space(7)
                text: strings.t("snapshots.namePlaceholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }
              TextInput {
                id: snapNameInput
                anchors.fill: parent
                leftPadding: Style.space(7)
                rightPadding: Style.space(7)
                verticalAlignment: TextInput.AlignVCenter
                selectByMouse: true
                activeFocusOnPress: true
                maximumLength: 40
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                clip: true
              }
            }

            Rectangle {
              Layout.fillWidth: true
              implicitHeight: Style.space(25)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: popup.inputBg
              border.width: Style.spacing.hairline
              border.color: snapDescInput.activeFocus ? popup.accent : popup.cardBorder
              PlainText {
                visible: snapDescInput.text === ""
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.leftMargin: Style.space(7)
                text: strings.t("snapshots.descPlaceholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }
              TextInput {
                id: snapDescInput
                anchors.fill: parent
                leftPadding: Style.space(7)
                rightPadding: Style.space(7)
                verticalAlignment: TextInput.AlignVCenter
                selectByMouse: true
                activeFocusOnPress: true
                maximumLength: 100
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                clip: true
              }
            }

            Button {
              text: popup.busySnapshot ? "…" : strings.t("action.takeSnapshot")
              iconText: "󰐕"
              fontSize: Style.font.caption
              iconSize: Style.font.caption
              bordered: true
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(2)
              foreground: popup.fg
              accent: popup.accent
              onClicked: {
                if (!popup.busySnapshot) {
                  popup.snapshotOpRequested("create", snapNameInput.text.trim(), snapDescInput.text.trim())
                  snapNameInput.text = ""
                  snapDescInput.text = ""
                }
              }
            }
          }

          PlainText {
            visible: popup.loadingSnapshots
            text: strings.t("snapshots.loading")
            color: popup.accent
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
          }

          PlainText {
            visible: !popup.loadingSnapshots && Model.toArray(popup.guestSnapshots).length === 0
            text: strings.t("snapshots.empty")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
          }

          Repeater {
            model: Model.toArray(popup.guestSnapshots).slice(0, 5)
            delegate: RowLayout {
              id: sRow
              required property var modelData
              readonly property string rbKey: "rollback:" + modelData.name
              readonly property string delKey: "delete:" + modelData.name
              width: snapCol.width
              spacing: Style.space(6)

              PlainText {
                text: sRow.modelData.name
                color: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
              }
              PlainText {
                text: {
                  var pts = []
                  if (sRow.modelData.snaptime > 0) pts.push(Model.formatRelativeTime(sRow.modelData.snaptime))
                  if (sRow.modelData.description) pts.push(sRow.modelData.description)
                  return pts.join(" · ")
                }
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
                elide: Text.ElideRight
                Layout.fillWidth: true
              }
              Button {
                visible: !popup.readOnlyMode
                text: popup.armedSnapKey === sRow.rbKey ? strings.t("action.confirm") : strings.t("action.rollback")
                fontSize: Math.max(9, Style.font.caption - 1)
                bordered: true
                horizontalPadding: Style.space(6)
                verticalPadding: Style.space(1)
                foreground: popup.armedSnapKey === sRow.rbKey ? popup.warnCol : popup.fg
                accent: popup.warnCol
                onClicked: popup._armSnap(sRow.rbKey, function() { popup.snapshotOpRequested("rollback", sRow.modelData.name, "") })
              }
              Button {
                visible: !popup.readOnlyMode
                text: popup.armedSnapKey === sRow.delKey ? strings.t("action.confirm") : strings.t("action.delete")
                fontSize: Math.max(9, Style.font.caption - 1)
                bordered: true
                horizontalPadding: Style.space(6)
                verticalPadding: Style.space(1)
                foreground: popup.critCol
                accent: popup.critCol
                onClicked: popup._armSnap(sRow.delKey, function() { popup.snapshotOpRequested("delete", sRow.modelData.name, "") })
              }
            }
          }
        }
      }

      // ===================== TAB 1: GUESTS (VMs & LXCs) =====================
      Column {
        visible: popup.activeTab === "guests"
        width: parent.width
        spacing: Style.space(7)

        // Search bar + filter pills
        RowLayout {
          width: parent.width
          spacing: Style.space(6)

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(28)
            radius: popup._cardRadius()
            color: popup.inputBg
            border.width: Style.spacing.hairline
            border.color: searchInput.activeFocus
              ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.75)
              : popup.cardBorder

            RowLayout {
              anchors.fill: parent
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(6)
              spacing: Style.space(6)

              PlainText {
                text: "󰍉"
                color: searchInput.activeFocus ? popup.accent : popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.bodySmall
              }

              TextInput {
                id: searchInput
                Layout.fillWidth: true
                Layout.fillHeight: true
                verticalAlignment: TextInput.AlignVCenter
                selectByMouse: true
                activeFocusOnPress: true
                text: popup.searchQuery
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.bodySmall
                clip: true
                onTextChanged: {
                  if (popup.searchQuery !== text) {
                    popup.searchQuery = text
                    popup.selectedIndex = 0
                  }
                }
                Keys.onUpPressed: function(e) {
                  popup.selectedIndex = Math.max(0, popup.selectedIndex - 1)
                  e.accepted = true
                }
                Keys.onDownPressed: function(e) {
                  popup.selectedIndex = Math.min(Math.max(0, popup.filteredGuests.length - 1), popup.selectedIndex + 1)
                  e.accepted = true
                }
                Keys.onReturnPressed: function(e) {
                  if (popup.filteredGuests.length > 0) {
                    var idx = Math.max(0, Math.min(popup.selectedIndex, popup.filteredGuests.length - 1))
                    popup.openGuestConsoleRequested(popup.filteredGuests[idx], false)
                  }
                  e.accepted = true
                }
                Keys.onEscapePressed: function(e) {
                  if (popup.searchQuery !== "") popup.searchQuery = ""
                  else popup.closeRequested()
                  e.accepted = true
                }

                PlainText {
                  visible: searchInput.text === ""
                  anchors.verticalCenter: parent.verticalCenter
                  text: strings.t("guests.searchPlaceholder")
                  color: Qt.rgba(popup.muted.r, popup.muted.g, popup.muted.b, 0.75)
                  font.family: Style.font.family
                  font.pixelSize: Style.font.bodySmall
                }
              }

              PlainText {
                visible: popup.searchQuery !== ""
                text: "󰅖"
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                MouseArea {
                  anchors.fill: parent
                  cursorShape: Qt.PointingHandCursor
                  onClicked: popup.searchQuery = ""
                }
              }
            }
          }

          // Filter pills (All · Running · Stopped · LXC · VM)
          Rectangle {
            radius: popup._cardRadius()
            color: popup.cardBg
            border.width: Style.spacing.hairline
            border.color: popup.cardBorder
            implicitWidth: gFilterRow.implicitWidth + Style.space(4)
            implicitHeight: Style.space(28)

            Row {
              id: gFilterRow
              anchors.centerIn: parent
              spacing: Style.space(2)
              Repeater {
                model: [
                  { id: "all",     label: strings.t("guests.filterAll") },
                  { id: "running", label: strings.t("guests.filterRunning") },
                  { id: "stopped", label: strings.t("guests.filterStopped") },
                  { id: "lxc",     label: "LXC" },
                  { id: "qemu",    label: "VM" }
                ]
                delegate: Rectangle {
                  id: gfBtn
                  required property var modelData
                  readonly property bool isSel: popup.guestFilter === modelData.id
                  radius: Math.max(1, popup._cardRadius() - 2)
                  implicitWidth: gfTxt.implicitWidth + Style.space(8)
                  implicitHeight: Style.space(22)
                  color: isSel ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : "transparent"

                  PlainText {
                    id: gfTxt
                    anchors.centerIn: parent
                    text: gfBtn.modelData.label
                    color: gfBtn.isSel ? popup.fg : popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: gfBtn.isSel
                  }
                  MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: {
                      popup.guestFilter = gfBtn.modelData.id
                      popup.selectedIndex = 0
                    }
                  }
                }
              }
            }
          }
        }

        // Optional multi-node filter chips (only shown when cluster has 2+ nodes)
        Row {
          visible: popup.nodeFilterChips.length > 0
          spacing: Style.space(4)
          Repeater {
            model: popup.nodeFilterChips
            delegate: Rectangle {
              id: nfChip
              required property var modelData
              readonly property bool isSel: popup.nodeFilter === modelData.id
              radius: Style.space(4)
              implicitWidth: nfLbl.implicitWidth + Style.space(12)
              implicitHeight: Style.space(20)
              color: isSel ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : popup.cardBg
              border.width: Style.spacing.hairline
              border.color: isSel ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55) : popup.cardBorder
              PlainText {
                id: nfLbl
                anchors.centerIn: parent
                text: nfChip.modelData.label
                color: nfChip.isSel ? popup.fg : popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
                font.bold: nfChip.isSel
              }
              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: popup.nodeFilter = nfChip.modelData.id
              }
            }
          }
        }

        // Whole-server CPU & RAM summary strip (adapts to selected server or all servers; click for Nodes tab)
        Rectangle {
          visible: popup.configured && popup.visibleNodesSummary.onlineCount > 0 && popup.visibleNodesSummary.memTotal > 0
          width: parent.width
          implicitHeight: visible ? Style.space(30) : 0
          radius: popup._cardRadius()
          color: hostSumHover.hovered
            ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.11)
            : popup.cardBg
          border.width: Style.spacing.hairline
          border.color: hostSumHover.hovered
            ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.40)
            : popup.cardBorder

          HoverHandler { id: hostSumHover }
          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: popup.tabSelected("nodes")
          }

          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.space(9)
            anchors.rightMargin: Style.space(9)
            spacing: Style.space(10)

            PlainText {
              text: "󰣀"
              color: popup.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
            }

            // Host CPU meter
            RowLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 1
              spacing: Style.space(6)
              PlainText {
                text: "CPU"
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
                font.bold: true
              }
              Rectangle {
                Layout.fillWidth: true
                implicitHeight: Style.space(5)
                radius: Style.space(3)
                color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.10)
                Rectangle {
                  width: Math.max(2, parent.width * Math.min(1, Math.max(0, popup.visibleNodesSummary.cpuPct / 100.0)))
                  height: parent.height
                  radius: parent.radius
                  color: popup._usageColor(popup.visibleNodesSummary.cpuPct)
                }
              }
              PlainText {
                text: popup.visibleNodesSummary.cpuPct.toFixed(1) + "%"
                color: popup.fg
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
                font.bold: true
              }
            }

            Rectangle {
              width: Style.spacing.hairline
              height: Style.space(14)
              color: popup.cardBorder
            }

            // Host RAM meter
            RowLayout {
              Layout.fillWidth: true
              Layout.preferredWidth: 1.55
              spacing: Style.space(6)
              PlainText {
                text: "RAM"
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
                font.bold: true
              }
              Rectangle {
                Layout.fillWidth: true
                implicitHeight: Style.space(5)
                radius: Style.space(3)
                color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.10)
                Rectangle {
                  width: Math.max(2, parent.width * Math.min(1, Math.max(0, popup.visibleNodesSummary.memPct / 100.0)))
                  height: parent.height
                  radius: parent.radius
                  color: popup._usageColor(popup.visibleNodesSummary.memPct)
                }
              }
              PlainText {
                text: Model.formatBytes(popup.visibleNodesSummary.memUsed) + "/" + Model.formatBytes(popup.visibleNodesSummary.memTotal) + " (" + Math.round(popup.visibleNodesSummary.memPct) + "%)"
                color: popup.fg
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
                font.bold: true
              }
            }
          }
        }

        // Guest list card
        Rectangle {
          width: parent.width
          implicitHeight: Math.min(Style.space(340), Math.max(Style.space(118), guestsCol.implicitHeight + Style.space(14)))
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder
          clip: true

          PlainText {
            visible: popup.filteredGuests.length === 0
            anchors.centerIn: parent
            width: parent.width - Style.space(28)
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: popup.configured ? strings.t("guests.empty") : strings.t("guests.emptySetup")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          Flickable {
            id: guestsFlick
            anchors.fill: parent
            anchors.margins: Style.space(6)
            anchors.rightMargin: guestsFlick.contentHeight > guestsFlick.height ? Style.space(11) : Style.space(6)
            contentWidth: width
            contentHeight: guestsCol.implicitHeight
            clip: true
            interactive: contentHeight > height
            boundsBehavior: Flickable.StopAtBounds

            Column {
              id: guestsCol
              width: guestsFlick.width
              spacing: Style.space(4)

              Repeater {
                model: popup.filteredGuests
                delegate: Rectangle {
                  id: gCard
                  required property var modelData
                  required property int index

                  readonly property bool isSelected: popup.selectedIndex === index
                  readonly property bool isHot: gHover.hovered || isSelected
                  readonly property string shutKey: modelData.id + ":shutdown"
                  readonly property string rebKey: modelData.id + ":reboot"
                  readonly property string stopKey: modelData.id + ":stop"
                  readonly property real cpuVal: Math.max(0, Math.min(100, Number(modelData.cpuPct) || 0))
                  readonly property real memVal: Math.max(0, Math.min(100, Number(modelData.memPct) || 0))
                  readonly property real warnThresh: Math.max(60, popup.storageWarnPct - 12)

                  width: guestsCol.width
                  height: modelData.running ? Style.space(50) : Style.space(44)
                  radius: Math.max(2, popup._cardRadius() - 2)
                  color: isSelected
                    ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.14)
                    : (gHover.hovered ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.06) : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.02))
                  border.width: Style.spacing.hairline
                  border.color: isSelected
                    ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.50)
                    : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.07)

                  HoverHandler {
                    id: gHover
                    onHoveredChanged: if (hovered) popup.selectedIndex = gCard.index
                  }

                  MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: popup.openGuestConsoleRequested(gCard.modelData, false)
                  }

                  ColumnLayout {
                    anchors.fill: parent
                    anchors.leftMargin: Style.space(9)
                    anchors.rightMargin: Style.space(6)
                    anchors.topMargin: Style.space(5)
                    anchors.bottomMargin: Style.space(5)
                    spacing: Style.space(3)

                    // Top row: status dot, identity/badges, and hover/primary actions
                    RowLayout {
                      Layout.fillWidth: true
                      spacing: Style.space(7)

                      // Running / Stopped / Locked status dot
                      Rectangle {
                        Layout.preferredWidth: Style.space(8)
                        Layout.preferredHeight: Style.space(8)
                        radius: Style.space(4)
                        color: gCard.modelData.lock
                          ? popup.warnCol
                          : (gCard.modelData.running ? popup.okCol : Qt.rgba(popup.muted.r, popup.muted.g, popup.muted.b, 0.45))
                        Layout.alignment: Qt.AlignVCenter
                      }

                      // Guest identity & badges
                      Item {
                        Layout.fillWidth: true
                        Layout.preferredHeight: Style.space(20)
                        clip: true

                        Row {
                          anchors.left: parent.left
                          anchors.verticalCenter: parent.verticalCenter
                          spacing: Style.space(5)

                          PlainText {
                            text: gCard.modelData.name
                            color: gCard.modelData.running ? popup.fg : popup.muted
                            font.family: Style.font.family
                            font.pixelSize: Style.font.bodySmall
                            font.bold: true
                            anchors.verticalCenter: parent.verticalCenter
                          }

                          PlainText {
                            text: "#" + gCard.modelData.vmid
                            color: popup.muted
                            font.family: Style.font.family
                            font.pixelSize: Math.max(9, Style.font.caption - 1)
                            anchors.verticalCenter: parent.verticalCenter
                          }

                          // Type badge (LXC / VM)
                          Rectangle {
                            radius: Style.space(3)
                            color: gCard.modelData.type === "lxc"
                              ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.20)
                              : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.09)
                            implicitWidth: gtTxt.implicitWidth + Style.space(7)
                            implicitHeight: Style.space(15)
                            anchors.verticalCenter: parent.verticalCenter
                            PlainText {
                              id: gtTxt
                              anchors.centerIn: parent
                              text: gCard.modelData.type === "lxc" ? "LXC" : "VM"
                              color: gCard.modelData.type === "lxc" ? popup.accent : popup.muted
                              font.family: Style.font.family
                              font.pixelSize: Math.max(8, Style.font.caption - 1)
                              font.bold: true
                            }
                          }

                          // PVE tags (first 2)
                          Repeater {
                            model: Model.toArray(gCard.modelData.tags).slice(0, 2)
                            delegate: Rectangle {
                              required property string modelData
                              radius: Style.space(3)
                              color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.06)
                              implicitWidth: tgTxt.implicitWidth + Style.space(7)
                              implicitHeight: Style.space(15)
                              anchors.verticalCenter: parent.verticalCenter
                              PlainText {
                                id: tgTxt
                                anchors.centerIn: parent
                                text: modelData
                                color: popup.muted
                                font.family: Style.font.family
                                font.pixelSize: Math.max(8, Style.font.caption - 1)
                              }
                            }
                          }

                          // Optional lock pill
                          Rectangle {
                            visible: Boolean(gCard.modelData.lock)
                            radius: Style.space(3)
                            color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.16)
                            border.width: Style.spacing.hairline
                            border.color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.45)
                            implicitWidth: lkTxt.implicitWidth + Style.space(7)
                            implicitHeight: Style.space(15)
                            anchors.verticalCenter: parent.verticalCenter
                            PlainText {
                              id: lkTxt
                              anchors.centerIn: parent
                              text: "󰌾 " + gCard.modelData.lock
                              color: popup.warnCol
                              font.family: Style.font.family
                              font.pixelSize: Math.max(8, Style.font.caption - 1)
                              font.bold: true
                            }
                          }
                        }
                      }

                      // Guest actions: Snapshots, Console, Guarded Power Controls
                      Row {
                        spacing: Style.space(2)
                        Layout.alignment: Qt.AlignVCenter

                        Button {
                          visible: gCard.isHot
                          iconText: "󰁯"
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t("action.snapshots").arg(gCard.modelData.name), 64)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(2)
                          foreground: (popup.snapshotGuest && popup.snapshotGuest.id === gCard.modelData.id) ? popup.accent : popup.muted
                          onClicked: popup.openSnapshotsRequested(gCard.modelData)
                        }

                        Button {
                          visible: gCard.isHot && gCard.modelData.type === "lxc" && gCard.modelData.running
                          iconText: "󰖟"
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t("action.webConsole"), 64)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(2)
                          foreground: popup.muted
                          onClicked: popup.openGuestConsoleRequested(gCard.modelData, true)
                        }

                        Button {
                          visible: gCard.isHot && gCard.modelData.running && !popup.readOnlyMode
                          text: popup.armedActionKey === gCard.rebKey ? strings.t("action.confirm") : ""
                          iconText: "󰜉"
                          fontSize: Math.max(9, Style.font.caption - 1)
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t("action.reboot"), 48)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(2)
                          foreground: popup.armedActionKey === gCard.rebKey ? popup.warnCol : popup.muted
                          onClicked: popup._armAction(gCard.rebKey, function() { popup.guestActionRequested(gCard.modelData, "reboot") })
                        }

                        Button {
                          visible: gCard.isHot && gCard.modelData.running && !popup.readOnlyMode
                          text: popup.armedActionKey === gCard.shutKey ? strings.t("action.confirm") : ""
                          iconText: "󰐥"
                          fontSize: Math.max(9, Style.font.caption - 1)
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t("action.shutdown"), 48)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(2)
                          foreground: popup.armedActionKey === gCard.shutKey ? popup.critCol : popup.muted
                          onClicked: popup._armAction(gCard.shutKey, function() { popup.guestActionRequested(gCard.modelData, "shutdown") })
                        }

                        // Primary action: Start (when stopped) or Console (when running)
                        Button {
                          visible: !gCard.modelData.running && !popup.readOnlyMode
                          text: strings.t("action.start")
                          iconText: "󰐊"
                          fontSize: Style.font.caption
                          iconSize: Style.font.caption
                          bordered: true
                          horizontalPadding: Style.space(8)
                          verticalPadding: Style.space(2)
                          foreground: popup.okCol
                          accent: popup.okCol
                          onClicked: popup.guestActionRequested(gCard.modelData, "start")
                        }

                        Button {
                          visible: gCard.modelData.running
                          text: gCard.modelData.type === "lxc" ? "Shell" : "noVNC"
                          iconText: gCard.modelData.type === "lxc" ? "󰆍" : "󰍹"
                          fontSize: Style.font.caption
                          iconSize: Style.font.caption
                          bordered: true
                          tooltipText: Model.neutralizeMarkup(
                            gCard.modelData.type === "lxc"
                              ? strings.t("action.pctShell").arg(gCard.modelData.node)
                              : strings.t("action.webConsole"),
                            64
                          )
                          horizontalPadding: Style.space(8)
                          verticalPadding: Style.space(2)
                          foreground: popup.fg
                          accent: popup.accent
                          onClicked: popup.openGuestConsoleRequested(gCard.modelData, false)
                        }
                      }
                    }

                    // Bottom row (running): location/uptime + aligned visual CPU & RAM meters
                    RowLayout {
                      visible: gCard.modelData.running
                      Layout.fillWidth: true
                      Layout.leftMargin: Style.space(15)
                      Layout.rightMargin: Style.space(2)
                      spacing: Style.space(8)

                      PlainText {
                        Layout.fillWidth: true
                        Layout.minimumWidth: Style.space(64)
                        elide: Text.ElideRight
                        text: {
                          var m = gCard.modelData
                          var loc = (popup.multiServer && m.serverLabel && m.serverLabel !== m.node)
                            ? (m.serverLabel + "/" + m.node)
                            : m.node
                          return m.uptime > 0 ? (loc + " · " + Model.formatUptime(m.uptime)) : loc
                        }
                        color: popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Math.max(9, Style.font.caption - 1)
                      }

                      // Inline CPU bar + percentage
                      RowLayout {
                        spacing: Style.space(5)
                        Layout.alignment: Qt.AlignVCenter

                        PlainText {
                          text: "CPU"
                          color: popup.muted
                          font.family: Style.font.family
                          font.pixelSize: Math.max(9, Style.font.caption - 1)
                          font.bold: true
                        }

                        Rectangle {
                          Layout.preferredWidth: Style.space(48)
                          Layout.preferredHeight: Style.space(6)
                          radius: Style.space(3)
                          color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.11)

                          Rectangle {
                            width: gCard.cpuVal > 0 ? Math.max(3, parent.width * (gCard.cpuVal / 100.0)) : 0
                            height: parent.height
                            radius: parent.radius
                            color: popup._usageColor(gCard.cpuVal)
                          }
                        }

                        PlainText {
                          Layout.preferredWidth: Style.space(38)
                          horizontalAlignment: Text.AlignRight
                          text: gCard.cpuVal.toFixed(1) + "%"
                          color: gCard.cpuVal >= gCard.warnThresh ? popup._usageColor(gCard.cpuVal) : popup.fg
                          font.family: Style.font.family
                          font.pixelSize: Math.max(9, Style.font.caption - 1)
                          font.bold: true
                        }
                      }

                      Rectangle {
                        Layout.preferredWidth: Style.spacing.hairline
                        Layout.preferredHeight: Style.space(10)
                        color: popup.cardBorder
                      }

                      // Inline RAM bar + percentage + compact used/total
                      RowLayout {
                        spacing: Style.space(5)
                        Layout.alignment: Qt.AlignVCenter

                        PlainText {
                          text: "RAM"
                          color: popup.muted
                          font.family: Style.font.family
                          font.pixelSize: Math.max(9, Style.font.caption - 1)
                          font.bold: true
                        }

                        Rectangle {
                          Layout.preferredWidth: Style.space(54)
                          Layout.preferredHeight: Style.space(6)
                          radius: Style.space(3)
                          color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.11)

                          Rectangle {
                            width: gCard.memVal > 0 ? Math.max(3, parent.width * (gCard.memVal / 100.0)) : 0
                            height: parent.height
                            radius: parent.radius
                            color: popup._usageColor(gCard.memVal)
                          }
                        }

                        PlainText {
                          Layout.preferredWidth: Style.space(30)
                          horizontalAlignment: Text.AlignRight
                          text: Math.round(gCard.memVal) + "%"
                          color: gCard.memVal >= gCard.warnThresh ? popup._usageColor(gCard.memVal) : popup.fg
                          font.family: Style.font.family
                          font.pixelSize: Math.max(9, Style.font.caption - 1)
                          font.bold: true
                        }

                        PlainText {
                          Layout.preferredWidth: Style.space(56)
                          horizontalAlignment: Text.AlignRight
                          elide: Text.ElideRight
                          text: Model.formatMemRatioCompact(gCard.modelData.memUsed, gCard.modelData.memTotal)
                          color: popup.muted
                          font.family: Style.font.family
                          font.pixelSize: Math.max(9, Style.font.caption - 1)
                        }
                      }
                    }

                    // Bottom row (stopped): quiet allocation summary
                    PlainText {
                      visible: !gCard.modelData.running
                      Layout.fillWidth: true
                      Layout.leftMargin: Style.space(15)
                      elide: Text.ElideRight
                      text: {
                        var m = gCard.modelData
                        var loc = (popup.multiServer && m.serverLabel && m.serverLabel !== m.node)
                          ? (m.serverLabel + "/" + m.node)
                          : m.node
                        return loc + " · " + strings.t("guests.filterStopped") + " · " + m.maxCpu + " vCPU · " + Model.formatBytes(m.memTotal)
                      }
                      color: popup.muted
                      font.family: Style.font.family
                      font.pixelSize: Math.max(9, Style.font.caption - 1)
                    }
                  }
                }
              }
            }
          }

          Rectangle {
            visible: guestsFlick.contentHeight > guestsFlick.height
            anchors.right: parent.right
            anchors.rightMargin: Style.space(3)
            y: Style.space(6) + Math.max(0, Math.min(1, guestsFlick.visibleArea.yPosition)) * (parent.height - Style.space(12))
            width: 3
            height: Math.max(Style.space(22), Math.min(1, guestsFlick.visibleArea.heightRatio) * (parent.height - Style.space(12)))
            radius: 2
            color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55)
          }
        }

        // Footer legend
        RowLayout {
          width: parent.width
          PlainText {
            text: strings.t("guests.footerHint")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            Layout.fillWidth: true
          }
          PlainText {
            text: popup.readOnlyMode
              ? strings.t("guests.readOnlyBadge")
              : strings.t("guests.countSummary").arg(Number(popup.clusterInfo.guestsRunning) || 0).arg(Number(popup.clusterInfo.guestsTotal) || 0)
            color: Qt.rgba(popup.muted.r, popup.muted.g, popup.muted.b, 0.85)
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
          }
        }
      }

      // ===================== TAB 2: NODES =====================
      Column {
        visible: popup.activeTab === "nodes"
        width: parent.width
        spacing: Style.space(7)

        Rectangle {
          width: parent.width
          implicitHeight: Math.min(Style.space(360), Math.max(Style.space(120), nodesCol.implicitHeight + Style.space(14)))
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder
          clip: true

          PlainText {
            visible: Model.toArray(popup.visibleNodes).length === 0
            anchors.centerIn: parent
            text: strings.t("nodes.empty")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          Flickable {
            id: nodesFlick
            anchors.fill: parent
            anchors.margins: Style.space(6)
            anchors.rightMargin: nodesFlick.contentHeight > nodesFlick.height ? Style.space(11) : Style.space(6)
            contentWidth: width
            contentHeight: nodesCol.implicitHeight
            clip: true
            interactive: contentHeight > height
            boundsBehavior: Flickable.StopAtBounds

            Column {
              id: nodesCol
              width: nodesFlick.width
              spacing: Style.space(6)

              Repeater {
                model: Model.toArray(popup.visibleNodes)
                delegate: Rectangle {
                  id: nCard
                  required property var modelData
                  width: nodesCol.width
                  implicitHeight: nInner.implicitHeight + Style.space(14)
                  radius: Math.max(2, popup._cardRadius() - 2)
                  color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.03)
                  border.width: Style.spacing.hairline
                  border.color: nCard.modelData.online
                    ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.09)
                    : Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.45)

                  Column {
                    id: nInner
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: Style.space(8)
                    spacing: Style.space(6)

                    RowLayout {
                      width: parent.width
                      spacing: Style.space(6)

                      Rectangle {
                        width: Style.space(8)
                        height: Style.space(8)
                        radius: width / 2
                        color: nCard.modelData.online ? popup.okCol : popup.critCol
                      }

                      PlainText {
                        text: (popup.multiServer && nCard.modelData.serverLabel && nCard.modelData.serverLabel !== nCard.modelData.name)
                          ? (nCard.modelData.serverLabel + " / " + nCard.modelData.name)
                          : nCard.modelData.name
                        color: popup.fg
                        font.family: Style.font.family
                        font.pixelSize: Style.font.bodySmall
                        font.bold: true
                      }

                      PlainText {
                        text: {
                          var pts = []
                          if (nCard.modelData.pveVersion) pts.push(nCard.modelData.pveVersion)
                          if (nCard.modelData.ip) pts.push(nCard.modelData.ip)
                          if (nCard.modelData.uptime > 0) pts.push("up " + Model.formatUptime(nCard.modelData.uptime))
                          return pts.join(" · ")
                        }
                        color: popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Style.font.caption
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                      }

                      Button {
                        iconText: "󰆍"
                        text: "SSH"
                        fontSize: Math.max(9, Style.font.caption - 1)
                        iconSize: Math.max(9, Style.font.caption - 1)
                        bordered: true
                        tooltipText: Model.neutralizeMarkup(strings.t("action.nodeSsh").arg(nCard.modelData.name), 64)
                        horizontalPadding: Style.space(6)
                        verticalPadding: Style.space(2)
                        foreground: popup.fg
                        accent: popup.accent
                        onClicked: popup.openNodeSshRequested(nCard.modelData)
                      }

                      Button {
                        iconText: "󰖟"
                        iconSize: Style.font.caption
                        tooltipText: Model.neutralizeMarkup(strings.t("action.nodeWeb").arg(nCard.modelData.name), 64)
                        horizontalPadding: Style.space(5)
                        verticalPadding: Style.space(2)
                        foreground: popup.muted
                        onClicked: popup.openWebUiRequested(nCard.modelData.serverBaseUrl || "", "v1:0:=node/" + nCard.modelData.name)
                      }
                    }

                    // 3 compact resource bars (CPU / RAM / RootFS)
                    RowLayout {
                      width: parent.width
                      spacing: Style.space(10)

                      Repeater {
                        model: [
                          { lbl: "CPU", val: nCard.modelData.cpuPct.toFixed(1) + "%", pct: nCard.modelData.cpuPct },
                          { lbl: "RAM", val: Model.formatBytes(nCard.modelData.memUsed) + "/" + Model.formatBytes(nCard.modelData.memTotal), pct: nCard.modelData.memPct },
                          { lbl: "Disk", val: nCard.modelData.diskPct.toFixed(0) + "%", pct: nCard.modelData.diskPct }
                        ]
                        delegate: ColumnLayout {
                          required property var modelData
                          Layout.fillWidth: true
                          Layout.preferredWidth: 1
                          spacing: Style.space(3)
                          RowLayout {
                            Layout.fillWidth: true
                            PlainText {
                              text: modelData.lbl
                              color: popup.muted
                              font.family: Style.font.family
                              font.pixelSize: Math.max(9, Style.font.caption - 1)
                              font.bold: true
                            }
                            PlainText {
                              text: modelData.val
                              color: popup.fg
                              font.family: Style.font.family
                              font.pixelSize: Math.max(9, Style.font.caption - 1)
                              Layout.fillWidth: true
                              horizontalAlignment: Text.AlignRight
                              elide: Text.ElideRight
                            }
                          }
                          Rectangle {
                            Layout.fillWidth: true
                            implicitHeight: Style.space(5)
                            radius: Style.space(3)
                            color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.10)
                            Rectangle {
                              width: Math.max(2, parent.width * Math.min(1, Math.max(0, modelData.pct / 100.0)))
                              height: parent.height
                              radius: parent.radius
                              color: popup._usageColor(modelData.pct)
                            }
                          }
                        }
                      }
                    }

                    RowLayout {
                      width: parent.width
                      PlainText {
                        text: strings.t("nodes.guestsSummary").arg(nCard.modelData.runningGuests || 0).arg(nCard.modelData.stoppedGuests || 0)
                        color: popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Math.max(9, Style.font.caption - 1)
                        Layout.fillWidth: true
                      }
                      PlainText {
                        visible: Boolean(nCard.modelData.loadAvg)
                        text: strings.t("nodes.loadLabel").arg(nCard.modelData.loadAvg || "")
                        color: popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Math.max(9, Style.font.caption - 1)
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }

      // ===================== TAB 3: STORAGE & POOLS =====================
      Column {
        visible: popup.activeTab === "storage"
        width: parent.width
        spacing: Style.space(7)

        Rectangle {
          visible: popup.highStorageCount > 0
          width: parent.width
          implicitHeight: visible ? Style.space(26) : 0
          radius: popup._cardRadius()
          color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.14)
          border.width: Style.spacing.hairline
          border.color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.48)

          PlainText {
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: parent.left
            anchors.leftMargin: Style.space(9)
            text: "󰀦  " + strings.t("storage.warnBanner").arg(popup.highStorageCount).arg(popup.storageWarnPct)
            color: popup.warnCol
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            font.bold: true
          }
        }

        Rectangle {
          width: parent.width
          implicitHeight: Math.min(Style.space(340), Math.max(Style.space(120), storageCol.implicitHeight + Style.space(14)))
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder
          clip: true

          PlainText {
            visible: Model.toArray(popup.visibleStorage).length === 0
            anchors.centerIn: parent
            text: strings.t("storage.empty")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          Flickable {
            id: storageFlick
            anchors.fill: parent
            anchors.margins: Style.space(6)
            anchors.rightMargin: storageFlick.contentHeight > storageFlick.height ? Style.space(11) : Style.space(6)
            contentWidth: width
            contentHeight: storageCol.implicitHeight
            clip: true
            interactive: contentHeight > height
            boundsBehavior: Flickable.StopAtBounds

            Column {
              id: storageCol
              width: storageFlick.width
              spacing: Style.space(5)

              Repeater {
                model: Model.toArray(popup.visibleStorage)
                delegate: Rectangle {
                  id: stCard
                  required property var modelData
                  width: storageCol.width
                  implicitHeight: stInner.implicitHeight + Style.space(12)
                  radius: Math.max(2, popup._cardRadius() - 2)
                  color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.03)
                  border.width: Style.spacing.hairline
                  border.color: stCard.modelData.highUsage
                    ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.45)
                    : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08)

                  Column {
                    id: stInner
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.top: parent.top
                    anchors.margins: Style.space(8)
                    spacing: Style.space(4)

                    RowLayout {
                      width: parent.width
                      spacing: Style.space(6)

                      PlainText {
                        text: stCard.modelData.storage
                        color: popup.fg
                        font.family: Style.font.family
                        font.pixelSize: Style.font.bodySmall
                        font.bold: true
                      }

                      Rectangle {
                        visible: Boolean(stCard.modelData.pluginType)
                        radius: Style.space(3)
                        color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.18)
                        implicitWidth: ptTxt.implicitWidth + Style.space(8)
                        implicitHeight: Style.space(15)
                        PlainText {
                          id: ptTxt
                          anchors.centerIn: parent
                          text: stCard.modelData.pluginType
                          color: popup.accent
                          font.family: Style.font.family
                          font.pixelSize: Math.max(8, Style.font.caption - 1)
                          font.bold: true
                        }
                      }

                      PlainText {
                        text: (popup.multiServer && stCard.modelData.serverLabel && stCard.modelData.serverLabel !== stCard.modelData.node)
                          ? (stCard.modelData.serverLabel + " · " + stCard.modelData.node)
                          : stCard.modelData.node
                        color: popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Style.font.caption
                        Layout.fillWidth: true
                        elide: Text.ElideRight
                      }

                      PlainText {
                        text: stCard.modelData.pct.toFixed(1) + "%"
                        color: popup._usageColor(stCard.modelData.pct)
                        font.family: Style.font.family
                        font.pixelSize: Style.font.caption
                        font.bold: true
                      }
                    }

                    Rectangle {
                      width: parent.width
                      height: Style.space(6)
                      radius: Style.space(3)
                      color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.10)
                      Rectangle {
                        width: Math.max(2, parent.width * Math.min(1, Math.max(0, stCard.modelData.pct / 100.0)))
                        height: parent.height
                        radius: parent.radius
                        color: popup._usageColor(stCard.modelData.pct)
                      }
                    }

                    RowLayout {
                      width: parent.width
                      PlainText {
                        text: Model.formatBytes(stCard.modelData.used) + " / " + Model.formatBytes(stCard.modelData.total) + "  (" + strings.t("storage.freeLabel").arg(Model.formatBytes(stCard.modelData.avail)) + ")"
                        color: popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Math.max(9, Style.font.caption - 1)
                        Layout.fillWidth: true
                        elide: Text.ElideRight
                      }
                      PlainText {
                        text: stCard.modelData.content || ""
                        color: popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Math.max(9, Style.font.caption - 1)
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }

      // ===================== TAB 4: TASKS & BACKUPS =====================
      Column {
        visible: popup.activeTab === "tasks"
        width: parent.width
        spacing: Style.space(7)

        RowLayout {
          width: parent.width
          spacing: Style.space(6)

          Rectangle {
            radius: popup._cardRadius()
            color: popup.cardBg
            border.width: Style.spacing.hairline
            border.color: popup.cardBorder
            implicitWidth: tFilterRow.implicitWidth + Style.space(4)
            implicitHeight: Style.space(26)

            Row {
              id: tFilterRow
              anchors.centerIn: parent
              spacing: Style.space(2)
              Repeater {
                model: [
                  { id: "all",     label: strings.t("tasks.filterAll") },
                  { id: "running", label: strings.t("tasks.filterRunning") },
                  { id: "errors",  label: strings.t("tasks.filterErrors") },
                  { id: "backups", label: strings.t("tasks.filterBackups") }
                ]
                delegate: Rectangle {
                  id: tfBtn
                  required property var modelData
                  readonly property bool isSel: popup.taskFilter === modelData.id
                  radius: Math.max(1, popup._cardRadius() - 2)
                  implicitWidth: tfTxt.implicitWidth + Style.space(10)
                  implicitHeight: Style.space(20)
                  color: isSel ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : "transparent"
                  PlainText {
                    id: tfTxt
                    anchors.centerIn: parent
                    text: tfBtn.modelData.label
                    color: tfBtn.isSel ? popup.fg : popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: tfBtn.isSel
                  }
                  MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: popup.taskFilter = tfBtn.modelData.id
                  }
                }
              }
            }
          }

          Item { Layout.fillWidth: true }

          PlainText {
            visible: popup.failedTasks24h > 0
            text: "󰀦  " + strings.t("tasks.alertBanner").arg(popup.failedTasks24h)
            color: popup.critCol
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            font.bold: true
          }
        }

        Rectangle {
          width: parent.width
          implicitHeight: Math.min(Style.space(330), Math.max(Style.space(116), tasksCol.implicitHeight + Style.space(14)))
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder
          clip: true

          PlainText {
            visible: popup.filteredTasks.length === 0
            anchors.centerIn: parent
            text: strings.t("tasks.empty")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          Flickable {
            id: tasksFlick
            anchors.fill: parent
            anchors.margins: Style.space(6)
            anchors.rightMargin: tasksFlick.contentHeight > tasksFlick.height ? Style.space(11) : Style.space(6)
            contentWidth: width
            contentHeight: tasksCol.implicitHeight
            clip: true
            interactive: contentHeight > height
            boundsBehavior: Flickable.StopAtBounds

            Column {
              id: tasksCol
              width: tasksFlick.width
              spacing: Style.space(4)

              Repeater {
                model: popup.filteredTasks
                delegate: Rectangle {
                  id: tkCard
                  required property var modelData
                  width: tasksCol.width
                  height: Style.space(42)
                  radius: Math.max(2, popup._cardRadius() - 2)
                  color: (!modelData.running && !modelData.ok)
                    ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.08)
                    : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.02)
                  border.width: Style.spacing.hairline
                  border.color: (!modelData.running && !modelData.ok)
                    ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.40)
                    : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.07)

                  RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: Style.space(9)
                    anchors.rightMargin: Style.space(8)
                    spacing: Style.space(8)

                    Rectangle {
                      width: Style.space(8)
                      height: Style.space(8)
                      radius: width / 2
                      color: tkCard.modelData.running
                        ? popup.accent
                        : (tkCard.modelData.ok ? popup.okCol : popup.critCol)
                    }

                    Column {
                      Layout.fillWidth: true
                      spacing: Style.space(2)

                      Row {
                        spacing: Style.space(6)
                        width: parent.width
                        PlainText {
                          text: tkCard.modelData.label + (tkCard.modelData.vmid ? (" #" + tkCard.modelData.vmid) : "")
                          color: popup.fg
                          font.family: Style.font.family
                          font.pixelSize: Style.font.caption
                          font.bold: true
                        }
                        PlainText {
                          text: tkCard.modelData.node + (tkCard.modelData.user ? (" · " + tkCard.modelData.user) : "")
                          color: popup.muted
                          font.family: Style.font.family
                          font.pixelSize: Math.max(9, Style.font.caption - 1)
                        }
                      }

                      PlainText {
                        width: parent.width
                        elide: Text.ElideRight
                        text: tkCard.modelData.status
                        color: (!tkCard.modelData.running && !tkCard.modelData.ok) ? popup.critCol : popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Math.max(9, Style.font.caption - 1)
                      }
                    }

                    ColumnLayout {
                      spacing: Style.space(1)
                      PlainText {
                        text: Model.formatRelativeTime(tkCard.modelData.startTime)
                        color: popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Math.max(9, Style.font.caption - 1)
                        Layout.alignment: Qt.AlignRight
                      }
                      PlainText {
                        text: Model.formatUptime(tkCard.modelData.durationSec)
                        color: popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Math.max(9, Style.font.caption - 1)
                        Layout.alignment: Qt.AlignRight
                      }
                    }
                  }
                }
              }
            }
          }

          Rectangle {
            visible: tasksFlick.contentHeight > tasksFlick.height
            anchors.right: parent.right
            anchors.rightMargin: Style.space(3)
            y: Style.space(6) + Math.max(0, Math.min(1, tasksFlick.visibleArea.yPosition)) * (parent.height - Style.space(12))
            width: 3
            height: Math.max(Style.space(22), Math.min(1, tasksFlick.visibleArea.heightRatio) * (parent.height - Style.space(12)))
            radius: 2
            color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55)
          }
        }
      }

      // ===================== TOAST BAR =====================
      Rectangle {
        visible: popup.toastText !== ""
        width: parent.width
        implicitHeight: visible ? Style.space(26) : 0
        radius: popup._cardRadius()
        color: popup.toastIsError
          ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.18)
          : Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.16)
        border.width: Style.spacing.hairline
        border.color: popup.toastIsError
          ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.50)
          : Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.45)

        PlainText {
          anchors.verticalCenter: parent.verticalCenter
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.leftMargin: Style.space(9)
          anchors.rightMargin: Style.space(9)
          elide: Text.ElideRight
          text: popup.toastText
          color: popup.toastIsError ? popup.critCol : popup.okCol
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
          font.bold: true
        }
      }
    }
  }
}
