# ProxLens

A **multi-server** Proxmox VE cockpit for `omarchy-shell`: monitor one or multiple independent Proxmox VE servers and clusters in one unified bar dashboard, with live VM & LXC stats, node gauges, storage pool alerts, backup & task history, inline snapshots, guarded 2-click power actions, 1-click `pct enter` / noVNC consoles, and zero-terminal HTTPS onboarding with per-server TOFU SHA-256 certificate pinning.

![ProxLens preview](preview.png)

## Features

- **Adaptive top-bar indicator:** Displays a crisp procedural vector emblem (`ProxLensIcon`) with an optional compact running/total guest pill (`● 5/6`). Turns **amber** when a datastore crosses your threshold or a backup/task failed in the last 24 hours, and **red** when a node or cluster is unreachable.
- **True multi-server & cluster support:** Connect up to **8 independent standalone Proxmox VE servers** (e.g., over LAN, ZeroTier, Tailscale, or WireGuard) or multi-node clusters simultaneously—each with its own label, `0600` API token, and TLS pin. Filter all 4 tabs by **All Servers** or any individual server in one click, with graceful partial-outage resilience if one server goes offline.
- **1-click Proxmox VE auto-discovery (`Scan`):** Automatically discovers Proxmox VE hosts across **ZeroTier**, **Tailscale / Headscale**, **NetBird**, **WireGuard**, **Avahi / LAN**, and `/etc/hosts` on first open or on demand—positively verifying `pve-api-daemon` on port `8006`, extracting the real server hostname from its X.509 certificate, and letting you click any discovered server to auto-fill Label + Host.
- **Zero-terminal HTTPS onboarding & strict TLS verification:**
  - Add or edit Proxmox servers right inside the popup with 1-click **Paste** (`wl-paste`) and **PVE Tokens** shortcut—saved over stdin at `0600` in `~/.config/omarchy/prox-lens/credentials.json` (never stored in `shell.json`, never passed in command-line arguments).
  - Plaintext `http://` is strictly refused. Supports system CAs, an optional `~/.config/omarchy/prox-lens/ca.pem` (or per-server `ca-<id>.pem`), or **1-click Trust-on-First-Use (TOFU) SHA-256 certificate pinning** per server for stock self-signed Proxmox certificates.
- **Guests tab (keyboard-first VMs & LXCs):**
  - Live fuzzy search across names, VMIDs, PVE tags, types, and nodes (`↑`/`↓` select, `Enter` console, `Esc` close), filter chips (`All` · `Running` · `Stopped` · `LXC` · `VM`), and automatic multi-node filter chips.
  - Shows live CPU %, RAM used/max, uptime, lock badges, and PVE tags.
  - **1-click consoles:** `pct enter` over SSH for LXCs (plus optional xterm.js web console) and Proxmox noVNC Web Console for VMs.
  - **Inline Snapshots drawer:** Inspect existing snapshots, create new snapshots with notes, and run 2-click guarded **Rollback** or **Delete** without leaving the popup.
  - **2-click guarded power actions:** Start stopped guests in 1 click, and arm + confirm **Shutdown** or **Reboot** on running guests (works gracefully with read-only `PVEAuditor` tokens or optional `readOnlyMode`).
- **Nodes tab:** Multi-node cluster overview with online status, PVE version, IP, uptime, CPU / RAM / RootFS bars, load averages, and 1-click Node SSH or Web UI buttons.
- **Storage tab:** Deduplicated cluster & per-node datastore list (`zfspool`, `lvmthin`, `pbs`, `nfs`, `dir`) with color-coded usage bars, free space, content tags, and configurable high-usage warning alerts.
- **Tasks & Backups tab:** Live cluster task feed with `All` · `Running` · `Errors` · `Backups` filters and 24-hour failure alerts so overnight `vzdump` failures never go unnoticed.
- **Localized & lightweight:** Ships in **7 languages** (`en`, `da`, `de`, `es`, `fr`, `ja`, `pt-BR`), adapts live to dark/light Omarchy themes and vertical bars, and uses Python 3 stdlib only.

## Proxmox API Token Permissions

In the Proxmox VE Web UI (*Datacenter → Permissions → API Tokens*), create a token with **Privilege Separation** checked, then grant it permissions under *Datacenter → Permissions → Add → API Token Permission* on path `/` (with *Propagate* checked):

- **Monitoring only:** assign built-in role `PVEAuditor`.
- **Full cockpit (power + snapshots):** create a role with `Sys.Audit`, `VM.Audit`, `Datastore.Audit`, `VM.PowerMgmt`, and `VM.Snapshot`.

## Dependencies

All required dependencies ship with a standard Omarchy installation:

- `python3` — stdlib-only helper for HTTPS Proxmox VE API v2 requests and TLS pinning
- `openssh` (`ssh`) & `xdg-terminal-exec` *(optional)* — launches interactive node SSH and `pct enter` LXC consoles
- `wl-clipboard` (`wl-paste`) *(optional)* — 1-click API token paste in the setup panel

## Installation

```bash
omarchy plugin add https://github.com/yanntalhouarne/omarchy-prox-lens.git --enable --section right
```

Or install from a local copy (without symlinks):

```bash
omarchy plugin validate ./omarchy-prox-lens
cp -r ./omarchy-prox-lens ~/.config/omarchy/plugins/io.github.yanntalhouarne.prox-lens
omarchy-shell shell rescanPlugins
omarchy plugin enable io.github.yanntalhouarne.prox-lens --section right
```

## Usage & Shortcuts

| Action / Key | Behavior |
| --- | --- |
| **Left-click bar widget** | Open or close the **Guests** dashboard |
| **Right-click bar widget** | Jump straight to the **Nodes** tab |
| **Middle-click bar widget** | Open the Proxmox VE Web UI in your browser |
| `↑` / `↓` / `Enter` | Select guest and launch its console |
| `1` / `2` / `3` / `4` / `R` / `Esc` | Switch tabs / refresh cluster / close |

## Configuration

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `refreshIntervalSec` | `integer` | `20` | Background cluster health poll interval in seconds (`10–120`) |
| `showBarStats` | `boolean` | `true` | Show running/total guest count pill beside the bar icon |
| `readOnlyMode` | `boolean` | `false` | Hide power and snapshot write controls for monitoring-only usage |
| `sshUser` | `string` | `"root"` | SSH username for node shells and LXC `pct enter` terminals |
| `storageWarnPct` | `integer` | `85` | Datastore usage percentage threshold (`50–98`) for warnings |

## Development & Verification

```bash
omarchy plugin validate .
node --test tests/prox_model_test.mjs
python3 -B -m unittest discover -s tests -p "*_test.py" -v
omarchy agent look plugin . --set demoMode=true
```

## Updating & Removal

```bash
omarchy plugin update io.github.yanntalhouarne.prox-lens
omarchy plugin disable io.github.yanntalhouarne.prox-lens
```

## License

MIT — see [LICENSE](LICENSE).
