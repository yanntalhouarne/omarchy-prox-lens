#!/usr/bin/env python3
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HELPER_PATH = Path(__file__).resolve().parent.parent / "helpers" / "prox_helper.py"
spec = importlib.util.spec_from_file_location("prox_helper", HELPER_PATH)
assert spec and spec.loader
PH = importlib.util.module_from_spec(spec)
spec.loader.exec_module(PH)


class ProxHelperTest(unittest.TestCase):
    def test_host_and_token_validation(self) -> None:
        self.assertEqual(PH.parse_host_input("pve.lan"), ("pve.lan", 8006, ""))
        self.assertEqual(PH.parse_host_input("https://192.168.1.10:8443"), ("192.168.1.10", 8443, ""))
        self.assertNotEqual(PH.parse_host_input("http://pve.lan:8006")[2], "")
        self.assertNotEqual(PH.parse_host_input("-badhost")[2], "")
        self.assertNotEqual(PH.parse_host_input("")[2], "")

        valid_tok = "proxlens@pve!bar=12345678-1234-1234-1234-123456789abc"
        self.assertTrue(PH.is_valid_pve_token(valid_tok))
        self.assertTrue(PH.is_valid_pve_token("PVEAPIToken=" + valid_tok))
        self.assertEqual(PH.token_public_id(valid_tok), "proxlens@pve!bar")
        self.assertFalse(PH.is_valid_pve_token("badtoken"))

        fp = "ab" * 32
        self.assertEqual(PH.normalize_fingerprint(fp.upper()), fp)
        self.assertEqual(len(PH.format_fingerprint(fp).split(":")), 32)
        self.assertEqual(PH.normalize_fingerprint("not-a-sha256"), "")

    def test_parse_cluster_resources_nodes_guests_storage_dedup_and_tasks(self) -> None:
        now = 1_700_000_000
        resources = [
            {"type": "node", "node": "pve-main", "status": "online", "cpu": 0.25, "maxcpu": 16, "mem": 16_000_000_000, "maxmem": 64_000_000_000, "disk": 20_000, "maxdisk": 100_000, "uptime": 3600},
            {"type": "node", "node": "pve-itx", "status": "online", "cpu": 0.10, "maxcpu": 8, "mem": 8_000_000_000, "maxmem": 32_000_000_000, "disk": 10_000, "maxdisk": 100_000, "uptime": 1800},
            {"type": "lxc", "node": "pve-itx", "vmid": 112, "name": "hermes-lxc", "status": "running", "cpu": 0.05, "maxcpu": 4, "mem": 1_000_000, "maxmem": 4_000_000, "uptime": 1200, "tags": "zerotier;ai"},
            {"type": "qemu", "node": "pve-main", "vmid": 104, "name": "docker-prod", "status": "stopped", "cpu": 0.0, "maxcpu": 8, "mem": 0, "maxmem": 8_000_000, "uptime": 0},
            {"type": "qemu", "node": "pve-main", "vmid": 900, "name": "debian-template", "status": "stopped", "template": 1},
            {"type": "storage", "node": "pve-main", "storage": "nvme-zfs", "plugintype": "zfspool", "content": "images,rootdir", "status": "available", "shared": 0, "disk": 900, "maxdisk": 1000},
            {"type": "storage", "node": "pve-main", "storage": "pbs-backups", "plugintype": "pbs", "content": "backup", "status": "available", "shared": 1, "disk": 500, "maxdisk": 1000},
            {"type": "storage", "node": "pve-itx", "storage": "pbs-backups", "plugintype": "pbs", "content": "backup", "status": "available", "shared": 1, "disk": 500, "maxdisk": 1000},
        ]
        cluster_status = [
            {"type": "cluster", "name": "homelab", "quorate": 1},
            {"type": "node", "name": "pve-main", "ip": "10.243.10.2"},
            {"type": "node", "name": "pve-itx", "ip": "10.243.10.3"},
        ]
        node_details = {
            "pve-main": {"loadavg": ["1.20", "1.10", "1.05"], "pveversion": "pve-manager/8.3.2/abc123"},
        }
        tasks_raw = [
            {"upid": "UPID:1", "node": "pve-main", "type": "vzdump", "id": "104", "user": "root@pam", "status": "ERROR: no space", "starttime": now - 600, "endtime": now - 580},
            {"upid": "UPID:2", "node": "pve-itx", "type": "vzsnapshot", "id": "112", "user": "proxlens@pve!bar", "status": "OK", "starttime": now - 1200, "endtime": now - 1190},
            {"upid": "UPID:3", "node": "pve-main", "type": "vzdump", "id": "104", "user": "root@pam", "status": "ERROR: old", "starttime": now - 100000, "endtime": now - 99990},
        ]

        parsed = PH.parse_cluster_resources(resources, cluster_status, node_details, tasks_raw, storage_warn_pct=85, now_ts=now)
        self.assertEqual(parsed["cluster"]["name"], "homelab")
        self.assertEqual(parsed["cluster"]["nodesOnline"], 2)
        self.assertEqual(parsed["cluster"]["guestsTotal"], 2)  # template excluded
        self.assertEqual(parsed["cluster"]["guestsRunning"], 1)

        # Running guest sorted first, tags parsed cleanly
        self.assertEqual(parsed["guests"][0]["name"], "hermes-lxc")
        self.assertEqual(parsed["guests"][0]["tags"], ["zerotier", "ai"])

        # Shared storage deduplicated across nodes, high-usage alert computed
        self.assertEqual(len(parsed["storage"]), 2)
        self.assertEqual(parsed["storage"][0]["storage"], "nvme-zfs")
        self.assertTrue(parsed["storage"][0]["highUsage"])
        self.assertEqual(parsed["alerts"]["highStorageCount"], 1)

        # Only last-24h failures counted in alerts
        self.assertEqual(parsed["alerts"]["failedTasks24h"], 1)
        self.assertEqual(parsed["alerts"]["failedBackups24h"], 1)

        # Node details attached
        by_node = {n["name"]: n for n in parsed["nodes"]}
        self.assertEqual(by_node["pve-main"]["ip"], "10.243.10.2")
        self.assertEqual(by_node["pve-main"]["pveVersion"], "PVE 8.3.2")
        self.assertEqual(by_node["pve-itx"]["runningGuests"], 1)

    def test_multi_server_creds_v1_migration_remove_and_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpath = os.path.join(td, "credentials.json")
            capath = os.path.join(td, "ca.pem")
            # Write two independent standalone servers at 0600
            PH._write_servers(
                [
                    {
                        "id": "pve-home",
                        "label": "pve-home",
                        "host": "10.243.10.2",
                        "port": 8006,
                        "token": "proxlens@pve!bar=supersecretvalue12345",
                        "pinnedFingerprint": "aa" * 32,
                    },
                    {
                        "id": "pve-itx",
                        "label": "pve-itx",
                        "host": "10.243.10.3",
                        "port": 8006,
                        "token": "proxlens@pve!itx=anothersecretvalue9999",
                        "pinnedFingerprint": "bb" * 32,
                    },
                ],
                creds_path=cpath,
            )
            mode = stat.S_IMODE(os.stat(cpath).st_mode)
            self.assertEqual(mode, 0o600)

            status = PH.cmd_config_status(creds_path=cpath, ca_path=capath)
            self.assertTrue(status["configured"])
            self.assertEqual(len(status["servers"]), 2)
            self.assertNotIn("supersecretvalue12345", json.dumps(status))
            self.assertNotIn("anothersecretvalue9999", json.dumps(status))

            # Remove one server cleanly without dropping the other
            rm = PH.cmd_remove_server("pve-itx", creds_path=cpath, ca_path=capath)
            self.assertTrue(rm["ok"])
            self.assertEqual([s["id"] for s in rm["servers"]], ["pve-home"])

            # Verify merging two standalone servers that BOTH have node="pve" and vmid=100 produces unique IDs
            p1 = PH.parse_cluster_resources(
                [{"type": "node", "node": "pve", "status": "online", "cpu": 0.1, "maxcpu": 4, "mem": 100, "maxmem": 1000, "disk": 10, "maxdisk": 100},
                 {"type": "lxc", "node": "pve", "vmid": 100, "name": "dns-a", "status": "running"}],
                server_id="srv-a", server_label="Home", server_base_url="https://10.243.10.2:8006", server_host="10.243.10.2",
            )
            p2 = PH.parse_cluster_resources(
                [{"type": "node", "node": "pve", "status": "online", "cpu": 0.2, "maxcpu": 4, "mem": 200, "maxmem": 1000, "disk": 20, "maxdisk": 100},
                 {"type": "lxc", "node": "pve", "vmid": 100, "name": "dns-b", "status": "running"}],
                server_id="srv-b", server_label="ITX", server_base_url="https://10.243.10.3:8006", server_host="10.243.10.3",
            )
            merged = PH.merge_server_snapshots([
                {"meta": {"id": "srv-a", "label": "Home", "host": "10.243.10.2", "port": 8006, "baseUrl": "https://10.243.10.2:8006", "tokenId": "a", "tlsMode": "pinned", "connected": True}, "parsed": p1},
                {"meta": {"id": "srv-b", "label": "ITX", "host": "10.243.10.3", "port": 8006, "baseUrl": "https://10.243.10.3:8006", "tokenId": "b", "tlsMode": "pinned", "connected": True}, "parsed": p2},
                {"meta": {"id": "srv-c", "label": "Offsite", "host": "10.243.10.9", "port": 8006, "baseUrl": "https://10.243.10.9:8006", "tokenId": "c", "tlsMode": "pinned", "connected": False, "error": "timed out"}, "parsed": None},
            ])
            self.assertTrue(merged["ok"])
            self.assertEqual(merged["cluster"]["serversTotal"], 3)
            self.assertEqual(merged["cluster"]["serversOnline"], 2)
            self.assertEqual(merged["alerts"]["offlineServers"], 1)
            self.assertEqual(len({g["id"] for g in merged["guests"]}), 2)

            cleared = PH.cmd_clear_config(creds_path=cpath)
            self.assertTrue(cleared["ok"])
            self.assertFalse(os.path.exists(cpath))

    def test_cli_config_status_and_invalid_guest_action_rejected(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(HELPER_PATH), "config-status"],
            capture_output=True, text=True, timeout=10, check=True,
        )
        data = json.loads(res.stdout.strip())
        self.assertTrue(data["ok"])

        bad = subprocess.run(
            [sys.executable, "-B", str(HELPER_PATH), "guest-action", "--node", "../evil", "--type", "qemu", "--vmid", "100", "--action", "start"],
            capture_output=True, text=True, timeout=10, check=True,
        )
        self.assertFalse(json.loads(bad.stdout.strip())["ok"])


if __name__ == "__main__":
    unittest.main()
