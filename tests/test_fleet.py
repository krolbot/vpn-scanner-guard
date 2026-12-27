import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from vpn_guard import controller as c
from vpn_guard import rollout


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

    def test_unavailable_enrolled_node_is_suspended_not_removed(self):
        down = [{"uuid": "two", "node": "B"}]
        self.assertEqual(c.enrolled([self.a, self.b], [self.a], down), ([self.a], []))
        with self.assertRaisesRegex(RuntimeError, "review_removed_target"):
            c.enrolled([self.a, self.b], [self.a], [{"uuid": "other"}])

    def test_incomplete_fleet_never_narrows_protection(self):
        previous = {"protected": ["192.0.2.1/32", "192.0.2.9/32"]}
        down = [{"uuid": "two"}]
        self.assertEqual(
            c.widen(["192.0.2.2/32"], previous, down),
            ["192.0.2.1/32", "192.0.2.2/32", "192.0.2.9/32"],
        )
        self.assertEqual(c.widen(["192.0.2.2/32"], previous, []), ["192.0.2.2/32"])
        self.assertEqual(c.widen(["192.0.2.2/32"], None, down), ["192.0.2.2/32"])

    def test_readdressing_keeps_enrolled_node_but_port_change_does_not(self):
        old = dict(self.a, ip="192.0.2.1", address="a.example", tls_checks=[1])
        moved = dict(old, ip="192.0.2.2", tls_checks=[2])
        self.assertTrue(rollout.same_node(old, moved))
        self.assertFalse(rollout.same_node(old, dict(moved, policy={"tcp": [22]})))
        self.assertFalse(rollout.same_node(None, moved))

    def test_source_change_rebinds_accepted_targets_by_alias(self):
        old = dict(self.a, uuid="alias-a", node="a-old", alias="node-a")
        old["policy"] = dict(old["policy"], node="a-old")
        moved = dict(old, uuid="real-uuid", node="Alpha")
        moved["policy"] = dict(old["policy"], node="Alpha")
        known = {"alias-a": old, "gone": dict(self.b, uuid="gone", alias="node-b")}
        rebound, changes = rollout.rebind_identity(known, [moved], [])
        self.assertEqual(rebound["real-uuid"], moved)
        self.assertEqual(rebound["gone"], known["gone"])
        self.assertEqual(
            changes,
            [
                {
                    "alias": old["alias"],
                    "uuid": ["alias-a", "real-uuid"],
                    "node": ["a-old", "Alpha"],
                }
            ],
        )
        other = dict(moved, policy={"tcp": [22], "node": "Alpha"})
        self.assertEqual(rollout.rebind_identity(known, [other], [])[1], [])
        with self.assertRaisesRegex(RuntimeError, "rebind_requires_connected_fleet"):
            rollout.rebind_identity(known, [moved], [{"uuid": "down"}])

    def test_panel_without_checker_covers_by_tls_only(self):
        project = SimpleNamespace(nodes=[], panel={"main_alias": "lab-main"})
        with (
            patch.object(c, "cover") as cover,
            patch.object(c, "invoke") as invoke,
        ):
            self.assertEqual(c.probes(project, [self.a]), {"route_count": 0})
        cover.assert_called_once_with(self.a)
        invoke.assert_not_called()

    def test_panel_skips_down_nodes_but_not_a_dead_fleet(self):
        def node(uuid, up):
            return {
                "uuid": uuid,
                "name": uuid,
                "address": uuid + ".example",
                "isDisabled": False,
                "isConnecting": False,
                "isConnected": up,
            }

        def serve(*nodes):
            reply = json.dumps({"response": list(nodes)})
            return patch.object(c, "invoke", return_value=reply)

        project = SimpleNamespace(name="lab")
        with serve(node("up", True), node("down", False)):
            live, down = c.panel(project)
        self.assertEqual([n["uuid"] for n in live], ["up"])
        self.assertEqual([n["uuid"] for n in down], ["down"])
        with (
            serve(node("down", False)),
            self.assertRaisesRegex(RuntimeError, "panel_health"),
        ):
            c.panel(project)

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
        fingerprint = "lab-section"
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
                inspect_fleet=lambda p: (
                    [self.a, self.b],
                    previous["protected"],
                    {},
                    [],
                ),
                artifact=lambda *args: new,
                remote_verify=lambda p, t: previous,
                probes=lambda p, ts: {"route_count": len(ts)},
                send_data=send,
            ),
            patch.object(
                c.Project, "load", return_value=SimpleNamespace(fingerprint=fingerprint)
            ),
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


class CatchUp(unittest.TestCase):
    """A node that missed accepted updates is brought level in two reviewed steps."""

    def setUp(self):
        self.calls = []
        node = {"id": "old", "protected": ["a"]}
        self.accepted = {"id": "new", "protected": ["a", "b"]}
        self.original = node
        patches = {
            "topology": lambda art, prot: dict(
                art, id=art["id"] + "+topo", protected=prot
            ),
            "rebind": lambda p, t, a, b: self.calls.append(
                ("rebind", a["id"], b["id"])
            ),
            "send_data": lambda p, t, data, base: self.calls.append(
                ("data", data["id"])
            ),
            "remote_verify": lambda p, t, code=True: {},
        }
        for name, fake in patches.items():
            patcher = patch.object(rollout, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_topology_first_then_data_and_reverse_to_undo(self):
        rollout.catch_up(None, {}, self.accepted, self.original)
        self.assertEqual(self.calls, [("rebind", "old", "old+topo"), ("data", "new")])
        self.calls.clear()
        rollout.undo_catch_up(None, {}, self.accepted, self.original)
        self.assertEqual(
            self.calls, [("data", "old+topo"), ("rebind", "old+topo", "old")]
        )

    def test_matching_protection_needs_no_rebind(self):
        original = {"id": "old", "protected": ["a", "b"]}
        with patch.object(rollout, "topology", lambda art, prot: dict(art)):
            rollout.catch_up(None, {}, self.accepted, original)
        self.assertEqual(self.calls, [("data", "new")])
