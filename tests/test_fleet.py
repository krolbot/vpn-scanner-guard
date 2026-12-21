import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from vpn_guard import controller as c


class Fleet(unittest.TestCase):
    def setUp(self):
        self.a = {"uuid": "one", "node": "A", "policy": {"tcp": [443]}}
        self.b = {"uuid": "two", "node": "B", "policy": {"tcp": [443]}}

    def test_no_fixed_count_or_order(self):
        self.assertEqual(
            c.enrolled([self.a, self.b], [self.b, self.a]), ([self.b, self.a], [])
        )

    def test_replacement_removal_or_change_requires_review(self):
        for live in (
            [],
            [self.b],
            [dict(self.a, policy={"tcp": [22]})],
            [self.a, self.a],
        ):
            with self.subTest(live=live), self.assertRaises((ValueError, RuntimeError)):
                c.enrolled([self.a], live)

    def test_ambiguous_binding_fails_before_ssh(self):
        aliases = ["lab-node-a", "lab-node-b"]
        inventory = {
            "project": "lab",
            "main_server": {"ssh_alias": "lab-main"},
            "ssh_aliases": {"nodes": aliases, "panel": "lab-main"},
            "nodes_meta": {a: {"remnawave": {"node_uuid": "one"}} for a in aliases},
        }
        for node in [self.a, self.b]:
            with self.assertRaisesRegex(ValueError, "unmapped_or_duplicate_uuid"):
                c.bindings(
                    SimpleNamespace(
                        name="lab",
                        panel={"main_alias": "lab-main", "node_prefix": "lab-node-"},
                    ),
                    [node],
                    inventory,
                )

    def test_live_management_network_is_protected(self):
        with self.assertRaisesRegex(ValueError, "protected_overlap"):
            c.reject_overlap({"4": ["192.0.2.0/24"], "6": []}, ["192.0.2.5/32"])

    def exercise(self, active, fail=False):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        config = root / "config.toml"
        config.write_bytes(b"project='lab'")
        fingerprint = hashlib.sha256(config.read_bytes()).hexdigest()
        manifest = json.dumps(
            {
                "format": 3,
                "namespace": "lab-guard",
                "config_hash": fingerprint,
                "project": "lab",
                "targets": active,
                "protected_inventory_hash": "hash",
                "files": {},
            }
        ).encode()
        (root / "manifest.json").write_bytes(manifest)
        (root / "CHECKSUMS").write_text(
            hashlib.sha256(manifest).hexdigest() + "  manifest.json"
        )
        previous = {
            "artifact_id": "old",
            "protected": ["192.0.2.1/32"],
            "protected_hash": "hash",
            "lists": {"4": [], "6": []},
        }
        (root / "artifact.json").write_text(json.dumps(previous))
        new = dict(previous, artifact_id="new", source={"revision": "updated"})
        calls = []

        def send(project, t, data, before):
            calls.append((t["node"], data["artifact_id"]))
            if fail and calls[-1] == ("B", "new"):
                raise RuntimeError("postcheck")
            return dict(data, counts={})

        with (
            patch.multiple(
                c,
                code_hashes=lambda: {},
                validate=lambda v: v,
                inspect_fleet=lambda p: ([self.a, self.b], previous["protected"], {}),
                artifact=lambda *args: new,
                remote_verify=lambda p, t: previous,
                probes=lambda p, ts: {"route_count": len(ts)},
                send_data=send,
            ),
            patch("builtins.print"),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "postcheck" if fail else "topology_review_required"
            ):
                c.refresh(
                    SimpleNamespace(
                        root=root,
                        name="lab",
                        namespace="lab-guard",
                        fingerprint=fingerprint,
                        config_path=config,
                    )
                )
        return root, calls

    def test_pending_node_does_not_block_or_receive_update(self):
        root, calls = self.exercise([self.a])
        self.assertEqual(calls, [("A", "new")])
        report = json.loads((root / "refresh-status.json").read_text())
        self.assertEqual(report["pending_enrollment"], ["B"])
        self.assertTrue(report["data_updated"])
        self.assertFalse(report["ok"])
        self.assertEqual(
            json.loads((root / "artifact.json").read_text())["artifact_id"], "new"
        )

    def test_failed_postcheck_restores_every_attempted_node(self):
        root, calls = self.exercise([self.a, self.b], True)
        self.assertEqual(
            calls, [("A", "new"), ("B", "new"), ("B", "old"), ("A", "old")]
        )
        self.assertEqual(
            json.loads((root / "artifact.json").read_text())["artifact_id"], "old"
        )
        self.assertEqual(
            json.loads((root / "rollback-status.json").read_text())["failed_nodes"], []
        )
