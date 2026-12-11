import test from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import path from "node:path"
import vm from "node:vm"
import { fileURLToPath } from "node:url"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, "..")

function loadModel() {
  const src = fs.readFileSync(path.join(repoRoot, "ProxModel.js"), "utf8").replace(/^\.pragma\s+library\s*/m, "")
  const ctx = vm.createContext({ Math, Date, Number, String, Boolean, Array, Object, JSON, encodeURIComponent, isFinite })
  vm.runInContext(src, ctx, { filename: "ProxModel.js" })
  return ctx
}

const M = loadModel()

test("neutralizeMarkup escapes HTML/tracker payloads and strips control chars", () => {
  const out = M.neutralizeMarkup("<img src='http://evil'>\n<b>PVE</b> & 'ok'")
  assert.equal(out.includes("<img"), false)
  assert.equal(out.includes("<b>"), false)
  assert.equal(out.includes("&lt;img"), true)
  assert.equal(out.includes("&amp;"), true)
  assert.equal(out.includes("\n"), false)
})

test("HTTPS URL and console builders enforce https:// and reject injection", () => {
  assert.equal(M.buildWebUiUrl("http://pve.lan:8006", ""), "")
  assert.equal(M.buildWebUiUrl("https://pve.lan:8006", "v1:0:=node/pve-main"), "https://pve.lan:8006/#v1:0:=node/pve-main")
  assert.equal(M.buildApiTokensUrl("http://192.168.1.10"), "")
  assert.equal(M.buildApiTokensUrl("192.168.1.10"), "https://192.168.1.10:8006/#v1:0:=cluster/apitoken")
  assert.equal(M.buildPermissionsUrl("192.168.1.10"), "https://192.168.1.10:8006/#v1:0:=cluster/permissions")
  assert.equal(M.buildPermissionsUrl("http://192.168.1.10"), "")

  const vmUrl = M.buildGuestConsoleUrl("https://pve.lan:8006", { type: "qemu", node: "pve-main", vmid: 104 })
  assert.equal(vmUrl, "https://pve.lan:8006/?console=kvm&novnc=1&vmid=104&node=pve-main")
  const lxcUrl = M.buildGuestConsoleUrl("https://pve.lan:8006", { type: "lxc", node: "pve-itx", vmid: 112 })
  assert.equal(lxcUrl, "https://pve.lan:8006/?console=lxc&xtermjs=1&vmid=112&node=pve-itx")
  assert.equal(M.buildGuestConsoleUrl("https://pve.lan:8006", { type: "qemu", node: "../bad", vmid: 104 }), "")
})

test("SSH and pct enter command builders reject flag injection", () => {
  assert.deepEqual([...M.buildNodeSshArgs("10.243.10.2", "root")], ["xdg-terminal-exec", "ssh", "-l", "root", "--", "10.243.10.2"])
  assert.deepEqual([...M.buildPctTerminalArgs("10.243.10.3", "yann", 112)], ["xdg-terminal-exec", "ssh", "-t", "-l", "yann", "--", "10.243.10.3", "pct", "enter", "112"])
  assert.equal(M.buildNodeSshArgs("-oProxyCommand=evil", "root"), null)
  assert.equal(M.buildPctTerminalArgs("10.243.10.3", "root", 0), null)
  assert.equal(M.sanitizeSnapName("pre_upgrade-1"), "pre_upgrade-1")
  assert.equal(M.sanitizeSnapName("1bad"), "")
  assert.equal(M.sanitizeSnapName("../evil"), "")
})

test("filterGuests, filterTasks, and computeHealthState work accurately", () => {
  const demo = M.buildDemoState()
  assert.equal(M.filterGuests(demo.guests, "", "all", "all").length, 6)
  assert.equal(M.filterGuests(demo.guests, "", "running", "all").length, 5)
  assert.equal(M.filterGuests(demo.guests, "", "stopped", "all").length, 1)
  assert.equal(M.filterGuests(demo.guests, "", "lxc", "all").length, 3)
  assert.equal(M.filterGuests(demo.guests, "zerotier", "all", "all", "all").length, 1)
  assert.equal(M.filterGuests(demo.guests, "", "all", "pve-itx", "all").length, 2)
  assert.equal(M.filterGuests(demo.guests, "", "all", "all", "pve-home-8006").length, 4)
  assert.equal(M.filterGuests(demo.guests, "", "all", "all", "pve-itx-8006").length, 2)
  assert.equal(M.filterByServer(demo.storage, "pve-itx-8006").length, 2)
  const sumAll = M.summarizeNodesUsage(demo.nodes)
  assert.equal(sumAll.onlineCount, 2)
  assert.equal(sumAll.totalCores, 24)
  assert.ok(sumAll.cpuPct > 15 && sumAll.cpuPct < 25)
  assert.ok(sumAll.memPct > 45 && sumAll.memPct < 60)
  const sumItx = M.summarizeNodesUsage(M.filterByServer(demo.nodes, "pve-itx-8006"))
  assert.equal(sumItx.cpuPct, 11.2)

  assert.equal(M.filterTasks(demo.tasks, "all", "all").length, 4)
  assert.equal(M.filterTasks(demo.tasks, "all", "pve-itx-8006").length, 1)
  assert.equal(M.filterTasks(demo.tasks, "errors", "all").length, 1)
  assert.equal(M.filterTasks(demo.tasks, "backups", "all").length, 2)

  assert.equal(M.networkSourceLabel("zerotier"), "ZeroTier")
  assert.equal(M.networkSourceLabel("tailscale"), "Tailscale")
  assert.equal(M.networkSourceLabel("netbird"), "NetBird")
  assert.equal(M.networkSourceLabel("wireguard"), "WireGuard")
  assert.equal(M.networkSourceLabel("lan"), "LAN")

  assert.equal(M.computeHealthState(false, false, {}), "setup")
  assert.equal(M.computeHealthState(true, false, {}), "error")
  assert.equal(M.computeHealthState(true, true, { offlineServers: 1 }), "warn")
  assert.equal(M.computeHealthState(true, true, { offlineNodes: 1 }), "error")
  assert.equal(M.computeHealthState(true, true, { failedBackups24h: 1 }), "warn")
  assert.equal(M.computeHealthState(true, true, { highStorageCount: 1 }), "warn")
  assert.equal(M.computeHealthState(true, true, { offlineNodes: 0, failedTasks24h: 0, highStorageCount: 0 }), "ok")
})

test("formatters and bar tooltip produce clean neutralized output", () => {
  assert.equal(M.formatBytes(1073741824), "1.0 GB")
  assert.equal(M.formatBytesCompact(268435456), "256M")
  assert.equal(M.formatBytesCompact(17179869184), "16G")
  assert.equal(M.formatMemRatioCompact(268435456, 1073741824), "256M/1G")
  assert.equal(M.formatMemRatioCompact(13421772800, 17179869184), "12.5/16G")
  assert.equal(M.formatMemRatioCompact(3221225472, 6442450944), "3/6G")
  assert.equal(M.formatUptime(90061), "1d 1h")
  const tip = M.buildBarTooltip(true, true, { name: "<b>lab</b>", guestsRunning: 5, guestsTotal: 6, nodesOnline: 2, nodesTotal: 2 }, { failedBackups24h: 1 }, "10.0.0.2", { title: "ProxLens" })
  assert.equal(tip.includes("<b>"), false)
  assert.equal(tip.includes("&lt;b&gt;"), true)
  assert.equal(tip.includes("1 backup failed"), true)
})

test("static QML safety audit: PlainText, neutralized tooltips, no Array.isArray on QVariantList, no sh -c", () => {
  const qmlFiles = ["BarWidget.qml", "ProxPanelContent.qml", "ProxLensIcon.qml", "PlainText.qml"]
  for (const file of qmlFiles) {
    const content = fs.readFileSync(path.join(repoRoot, file), "utf8")
    if (file !== "PlainText.qml") {
      assert.equal(/\bText\s*\{/.test(content), false, `${file} must use PlainText instead of raw Text`)
      assert.equal(/Array\.isArray\s*\(/.test(content), false, `${file} must use Model.isList/Model.toArray instead of Array.isArray`)
    } else {
      assert.equal(content.includes("textFormat: Text.PlainText"), true)
    }
    for (const match of content.matchAll(/tooltipText\s*:\s*([^\n]+)/g)) {
      const expr = match[1]
      assert.equal(
        expr.includes("Model.neutralizeMarkup(") || expr.includes("Model.buildBarTooltip("),
        true,
        `${file} tooltipText must neutralize markup: ${expr}`
      )
    }
    assert.equal(/["']sh["']\s*,\s*["']-c["']/.test(content), false, `${file} must not invoke sh -c`)
  }
})

test("i18n parity audit across all 7 locales and QML strings.t keys", () => {
  const i18nDir = path.join(repoRoot, "i18n")
  const en = JSON.parse(fs.readFileSync(path.join(i18nDir, "en.json"), "utf8"))
  const enKeys = Object.keys(en).sort()

  for (const file of ["BarWidget.qml", "ProxPanelContent.qml"]) {
    const content = fs.readFileSync(path.join(repoRoot, file), "utf8")
    for (const match of content.matchAll(/strings\.t\(\s*"([^"]+)"\s*\)/g)) {
      assert.equal(Object.prototype.hasOwnProperty.call(en, match[1]), true, `Missing key '${match[1]}' in en.json (${file})`)
    }
  }

  const localeFiles = fs.readdirSync(i18nDir).filter((f) => f.endsWith(".json"))
  assert.ok(localeFiles.length >= 7, "should ship at least 7 locale catalogs")
  for (const lf of localeFiles) {
    const cat = JSON.parse(fs.readFileSync(path.join(i18nDir, lf), "utf8"))
    assert.deepEqual(Object.keys(cat).sort(), enKeys, `${lf} keys must match en.json`)
  }
})
