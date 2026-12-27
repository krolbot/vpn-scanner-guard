import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from vpn_guard import build_artifact, cli, controller, rollout
from vpn_guard.guard_common import digest
from vpn_guard.project import CODE, Project


def fixture(url, limit):
    if url.startswith("https://api.github.com/"):
        return json.dumps([{"sha": "a" * 40}]).encode()
    if url.endswith("-v4.txt"):
        return "".join(f"8.0.0.{i}/32\n" for i in range(0, 200, 2)).encode()
    return b"2001:4860::/48\n"


class Application(unittest.TestCase):
    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, HOME=home))
        self.path = Path(cli.init("demo")["config"])
        self.text = (
            self.path.read_text()
            .replace("203.0.113.10", "1.1.1.1")
            .replace("protected = []", 'protected = ["192.0.2.8/32"]')
        )
        self.path.write_text(self.text)
        self.p = Project.load("demo")
        self.enterContext(patch.object(build_artifact, "fetch", fixture))

    def test_isolation_and_lock(self):
        with self.assertRaises(FileExistsError):
            cli.init("demo")
        with self.assertRaises(ValueError):
            cli.init("../other")
        with self.assertRaises(FileExistsError):
            cli.init("other")
        self.path.write_text(
            self.text
            + self.text.replace("demo", "other")
            .replace("edge1", "edge2")
            .replace("1.1.1.1", "1.0.0.1")
        )
        other = Project.load("other")
        with controller.lock_run(self.p), controller.lock_run(other):
            with self.assertRaises(BlockingIOError):
                controller.lock_run(self.p)
        self.assertNotEqual(self.p.root, other.root)
        self.assertFalse(cli.status(self.p)["enrolled"])

    def test_reject_unsafe_config(self):
        for old, new in (
            ("[projects.demo]", '[projects.demo]\nnamespace = "../root"'),
            ("edge1-admin", "-oProxyCommand"),
            ("[443]", "[22,443]"),
            ("[443]", "[443.0]"),
            ("projects.demo", "projects.other"),
            ('"192.0.2.8/32"', ""),
            ("[[projects.demo.nodes]]", "bogus=1\n[[projects.demo.nodes]]"),
        ):
            with self.subTest(new=new), self.assertRaises(ValueError):
                self.path.write_text(self.text.replace(old, new))
                Project.load("demo")

    def test_templates(self):
        for file in (CODE / "remote").glob("*.py.in"):
            rendered = self.p.script(file.stem)
            self.assertNotRegex(rendered, r"@[a-z]+@")
            compile(rendered, file.name, "exec")
        self.assertIn("demo-guard-v4", self.p.script("node_apply.py"))
        self.assertIn("for name in []", self.p.script("preflight.py"))

    def test_partial_state_is_not_first_install(self):
        (self.p.root / "artifact.json").write_text("{}")
        with self.assertRaisesRegex(RuntimeError, "incomplete_state"):
            rollout.plan(self.p)

    def fleet(self, ssh_port=22):
        files = {
            "/etc/ufw/" + n: "*filter\n-A INPUT -j ACCEPT\nCOMMIT\n"
            for n in (
                "before.rules",
                "before6.rules",
                "user.rules",
                "user6.rules",
                "ufw.conf",
            )
        }
        row = dict(
            node="edge1",
            alias="edge1-admin",
            ssh_port=ssh_port,
            ssh_source="192.0.2.1",
            addresses=[{"addr_info": [{"local": "1.1.1.1"}]}],
            iptables={"out": ""},
            ip6tables={"out": ""},
            rsyslog_active={"out": "inactive"},
            before_files=files,
            owned_path_conflicts=[],
            tools={"ipset": True},
            backup_names=[],
            containers=[],
            installed=False,
        )
        nodes = [dict(n, uuid=n["alias"], address=n["ip"]) for n in self.p.nodes]
        targets, protected = build_artifact.build_targets(self.p, [row], nodes, None)
        return targets, protected, {"edge1": row}, []

    def test_discovered_ssh_collision(self):
        with self.assertRaisesRegex(ValueError, "unsafe_selector"):
            self.fleet(443)

    def test_fresh_plan_apply_and_review(self):
        fleet = self.fleet()
        self.enterContext(
            patch.multiple(
                rollout,
                inspect_fleet=lambda p: fleet,
                cover=lambda t: [443],
                probes=lambda *args: {"route_count": 0},
            )
        )
        m, packages, previous, data, _ = rollout.plan(self.p)
        self.assertIsNone(previous)
        payload = packages["edge1"]
        for path, metadata in payload["files"].items():
            content = base64.b64decode(metadata["content"])
            self.assertEqual(
                hashlib.sha256(content).hexdigest(), payload["hashes"][path]
            )
        self.assertIn(
            b"# BEGIN DEMO-GUARD RULES",
            base64.b64decode(payload["files"]["/etc/ufw/before.rules"]["content"]),
        )
        self.assertEqual(
            cli.execute(self.p, SimpleNamespace(command="plan"))["approval"], digest(m)
        )
        args = SimpleNamespace(command="apply", approve="0" * 64)
        with self.assertRaisesRegex(RuntimeError, "plan_changed"):
            cli.execute(self.p, args)
        args.approve = digest(m)

        def invoke(cmd, *a, **kw):
            if cmd[-1] == "python3 -":
                return json.dumps({"ok": True, "test_state_removed": True})
            return "0"

        def verify(p, t):
            return dict(artifact_id=data["artifact_id"], containers=[], file_hashes={})

        with patch.multiple(
            rollout, invoke=invoke, remote_verify=verify, install=lambda *a: None
        ):
            cli.execute(self.p, args)
        self.assertEqual(controller.accepted(self.p), (m, data))
        self.assertFalse(cli.status(self.p)["review_required"])
        gone = ([], fleet[1], {}, [])
        with patch.multiple(
            rollout,
            inspect_fleet=lambda p: gone,
            probes=lambda *args: {"route_count": 0},
        ):
            self.assertEqual(rollout.plan(self.p)[0]["retired"], ["edge1"])
        self.path.write_text(
            self.text + "\n# whitespace and another project\n[projects.other]\n"
        )
        self.assertFalse(cli.status(Project.load("demo"))["review_required"])
        self.path.write_text(self.text.replace("edge1", "edge2"))
        with self.assertRaisesRegex(RuntimeError, "config_review_required"):
            controller.refresh(Project.load("demo"))
        (self.p.root / "manifest.json").write_text("{}")
        with self.assertRaisesRegex(RuntimeError, "manifest_hash"):
            controller.accepted(self.p)

    def test_first_apply_failure_can_retry(self):
        fleet = self.fleet()
        with (
            patch.multiple(
                rollout,
                inspect_fleet=lambda p: fleet,
                cover=lambda t: [443],
                invoke=lambda *a: "",
                install=lambda *a: None,
            ),
            patch.object(rollout, "undo_install") as undo,
        ):
            plan = rollout.plan(self.p)
            for _ in range(2):
                with self.assertRaisesRegex(RuntimeError, "fresh_ssh"):
                    rollout.apply(self.p, *plan)
                self.assertEqual(controller.accepted(self.p, review=True), ({}, None))
            self.assertEqual(undo.call_count, 2)
