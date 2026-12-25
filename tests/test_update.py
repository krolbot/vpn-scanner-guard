import io
import json
import os
import subprocess
import sys
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vpn_guard import cli, update

NUMBER = "9.9.9"
NAME = f"vpn_scanner_guard-{NUMBER}-py3-none-any.whl"


def wheel(extra=None, source="def main():\n    return 0\n"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("vpn_guard/__init__.py", "")
        archive.writestr("vpn_guard/cli.py", source)
        archive.writestr(
            f"vpn_scanner_guard-{NUMBER}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: vpn-scanner-guard\nVersion: {NUMBER}\n",
        )
        for member in extra or ():
            archive.writestr(member, "x")
    return out.getvalue()


def releases(data, tag="v" + NUMBER, checksum=None):
    import hashlib

    digest = checksum or hashlib.sha256(data).hexdigest()
    base = update.DOWNLOAD + tag + "/"
    index = json.dumps(
        {
            "tag_name": tag,
            "assets": [
                {"name": NAME, "browser_download_url": base + NAME},
                {"name": "SHA256SUMS", "browser_download_url": base + "SHA256SUMS"},
            ],
        }
    ).encode()
    files = {
        update.LATEST: index,
        base + NAME: data,
        base + "SHA256SUMS": f"{digest}  {NAME}\n".encode(),
    }
    return lambda url, limit: files[url]


class Update(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.enterContext(
            patch.dict(os.environ, {"VPN_GUARD_STATE_DIR": directory.name})
        )
        self.enterContext(patch.object(update, "version", return_value="2.1.0"))

    def test_verified_release_is_installed_and_activated(self):
        self.assertEqual(update.install(releases(wheel())), NUMBER)
        root = self.state / ".runtime"
        self.assertEqual(os.readlink(root / "current"), NUMBER)
        self.assertTrue((root / NUMBER / "vpn_guard" / "cli.py").is_file())
        with patch.object(os, "execv") as execv:
            update.activate()
        argv = execv.call_args.args[1]
        self.assertIn(str((root / NUMBER).resolve()), argv)
        self.assertEqual(argv[1], "-I")

    def test_current_or_older_release_changes_nothing(self):
        with patch.object(update, "version", return_value=NUMBER):
            self.assertIsNone(update.install(releases(wheel())))
        self.assertFalse((self.state / ".runtime").exists())
        with patch.object(os, "execv") as execv:
            update.activate()
        execv.assert_not_called()

    def test_untrusted_release_is_rejected_before_anything_is_installed(self):
        bad = {
            "update_checksum": releases(wheel(), checksum="0" * 64),
            "unsafe_wheel": releases(wheel(["../escape.py"])),
            "update_selftest": releases(wheel(source="raise RuntimeError\n")),
        }
        for reason, fetch in bad.items():
            with self.subTest(reason=reason), self.assertRaises(Exception) as caught:
                update.install(fetch)
            self.assertEqual(str(caught.exception), reason)
            self.assertFalse((self.state / ".runtime" / "current").exists())
        foreign = releases(wheel())

        def other_host(url, limit):
            data = foreign(url, limit)
            return data.replace(b"github.com/krolbot", b"example.net/evil")

        with self.assertRaises(ValueError):
            update.install(other_host)

    def test_newer_runtime_never_loops_and_old_runtime_is_ignored(self):
        update.install(releases(wheel()))
        with (
            patch.object(update, "version", return_value=NUMBER),
            patch.object(os, "execv") as execv,
        ):
            update.activate()
        execv.assert_not_called()

    def test_can_be_disabled(self):
        for value, expected in (("0", False), ("1", True)):
            with patch.dict(os.environ, {"VPN_GUARD_AUTO_UPDATE": value}):
                self.assertEqual(update.enabled(), expected)
        self.assertEqual(update.enabled(), True)

    def test_failed_update_is_reported_not_raised(self):
        with patch.object(update, "install", side_effect=ValueError("update_checksum")):
            self.assertEqual(
                cli.self_update(),
                {"state": "update_failed", "reason": "update_checksum"},
            )


class Reaccept(unittest.TestCase):
    def run_case(self, manifest, packages=(), enabled="1", moved=None, reason=None):
        project = type("P", (), {"fingerprint": "cfg"})()
        with (
            patch.dict(os.environ, {"VPN_GUARD_AUTO_UPDATE": enabled}),
            patch.object(
                cli.controller,
                "accepted",
                return_value=(manifest, {"artifact_id": "a"}),
            ),
            patch.object(cli.controller, "code_hashes", return_value={"a": "new"}),
            patch.object(
                cli.rollout,
                "plan",
                return_value=(
                    {"targets": manifest.get("targets", [])},
                    packages,
                    1,
                    {"artifact_id": moved or "a"},
                    3,
                ),
            ),
            patch.object(cli.rollout, "apply") as apply,
        ):
            try:
                cli.reaccept(project, *([reason] if reason else []))
            except RuntimeError as exc:
                return str(exc), apply
        return None, apply

    def test_only_a_pure_code_update_is_accepted_automatically(self):
        stale = {"config_hash": "cfg", "files": {"a": "old"}, "targets": []}
        self.assertEqual(self.run_case(stale)[0], None)
        self.assertTrue(self.run_case(stale)[1].called)
        same = {"config_hash": "cfg", "files": {"a": "new"}, "targets": []}
        self.assertIsNone(self.run_case(same, (), "1", None, "node_code_drift")[0])
        readdressed = dict(stale, targets=[{"uuid": 1}])
        with patch.object(cli.rollout, "plan") as plan:
            plan.return_value = (
                {"targets": [{"uuid": 2}]},
                (),
                1,
                {"artifact_id": "a"},
                3,
            )
            with (
                patch.dict(os.environ, {"VPN_GUARD_AUTO_UPDATE": "1"}),
                patch.object(
                    cli.controller,
                    "accepted",
                    return_value=(readdressed, {"artifact_id": "a"}),
                ),
                patch.object(cli.controller, "code_hashes", return_value={"a": "new"}),
                patch.object(cli.rollout, "apply") as apply,
                self.assertRaisesRegex(RuntimeError, "review_required"),
            ):
                cli.reaccept(type("P", (), {"fingerprint": "cfg"})())
            apply.assert_not_called()
        for label, args in {
            "config edited": (
                {"config_hash": "other", "files": {"a": "old"}, "targets": []},
            ),
            "code unchanged": ({"config_hash": "cfg", "files": {"a": "new"}},),
            "new node install": (stale, ["Edge"]),
            "disabled": (stale, (), "0"),
            "protected set changed": (stale, (), "1", "b"),
        }.items():
            with self.subTest(label):
                reason, apply = self.run_case(*args)
                self.assertEqual(reason, "review_required")
                apply.assert_not_called()


class NodeUpgrade(unittest.TestCase):
    def run_script(self, request, healthy):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        source = (
            Path(update.__file__).parent / "remote" / "upgrade_node.py.in"
        ).read_text()
        apply = root / "apply"
        apply.write_text(
            "import fcntl, sys\n"
            f"fcntl.flock(open({str(root / 'lock')!r}, 'a'), fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            f"sys.exit({0 if healthy else 1})\n"
        )
        script = (
            source.replace("/usr/local/libexec/@namespace@-apply", str(apply))
            .replace("/run/lock/@namespace@.lock", str(root / "lock"))
            .replace("@namespace@", "lab-guard")
        )
        target = root / "node.py"
        target.write_text("old")
        request = dict(
            request,
            backup=str(root / "backup"),
            files={str(target): {"content": "bmV3", "mode": 0o600}},
        )
        run = subprocess.run(
            [sys.executable, "-c", script],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            check=False,
        )
        return run, target

    def test_failed_self_check_puts_the_old_file_back(self):
        run, target = self.run_script({"action": "upgrade"}, healthy=True)
        self.assertEqual((run.returncode, target.read_text()), (0, "new"))
        self.assertEqual(json.loads(run.stdout)["upgraded"], True)
        run, target = self.run_script({"action": "upgrade"}, healthy=False)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(target.read_text(), "old")


if __name__ == "__main__":
    unittest.main()
