import datetime
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vpn_guard import cli, controller
from vpn_guard.project import Project, projects, select_project, template


class Discovery(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config, self.data = base / "config", base / "data"
        self.enterContext(
            patch.dict(
                os.environ,
                VPN_GUARD_CONFIG_DIR=str(self.config),
                VPN_GUARD_STATE_DIR=str(self.data),
            )
        )
        self.now = datetime.datetime.now(datetime.UTC)

    def add(self, name):
        folder = self.config / name
        folder.mkdir(mode=0o700, parents=True)
        path = folder / "config.toml"
        path.touch(mode=0o600)
        path.write_text(
            template()
            .replace("203.0.113.10", "1.1.1.1")
            .replace("protected = []", 'protected = ["192.0.2.8/32"]')
        )
        return path

    def test_auto_select_changes_and_removal_without_init(self):
        with self.assertRaisesRegex(ValueError, "missing_config"):
            select_project(None)
        path = self.add("demo")
        self.assertEqual(select_project(None), "demo")
        with patch.object(controller, "invoke", side_effect=AssertionError):
            info = cli.tick("demo", self.now)
            self.assertEqual(info["state"], "awaiting_approval")
            self.assertEqual(Project.load("demo").namespace, "demo-guard")
            self.assertEqual(list(path.parent.iterdir()), [path])
            path.write_text(path.read_text().replace("edge1", "edge2"))
            self.assertNotEqual(
                cli.tick("demo", self.now)["config_hash"], info["config_hash"]
            )
            self.add("another")
            self.assertEqual(projects(), ["another", "demo"])
            with self.assertRaisesRegex(ValueError, "select_project"):
                select_project(None)
            cli.tick("another", self.now)
            path.unlink()
            self.assertEqual(select_project(None), "another")
            for name in ("demo", "another"):
                self.assertTrue((self.data / name / "refresh.lock").exists())

    def test_private_state_is_required(self):
        self.add("demo")
        self.data.mkdir()
        (self.data / "demo").symlink_to(self.config / "demo")
        with self.assertRaisesRegex(ValueError, "unsafe_state_permissions"):
            Project.load("demo")

    def test_scheduler_skips_drift_and_persists_attempts(self):
        self.add("demo")
        p = Project.load("demo")
        manifest = p.root / "manifest.json"
        manifest.touch()
        os.utime(manifest, (0, 0))
        m = {
            "config_hash": "different",
            "files": controller.code_hashes(),
            "targets": [],
        }
        data = {"source": {"revision": "rev"}, "artifact_id": "id", "lists": {}}
        self.enterContext(patch.object(controller, "accepted", return_value=(m, data)))
        refresh = self.enterContext(
            patch.object(
                controller, "refresh", side_effect=RuntimeError("feed_failure")
            )
        )
        self.assertEqual(cli.tick("demo", self.now)["state"], "review_required")
        refresh.assert_not_called()
        m["config_hash"] = p.fingerprint
        with self.assertRaisesRegex(RuntimeError, "feed_failure"):
            cli.tick("demo", self.now)
        self.assertEqual(cli.tick("demo", self.now)["state"], "refresh_failed")
        refresh.assert_called_once()
        tomorrow = self.now + datetime.timedelta(days=1)

        def success(project):
            result = {"last_checked_utc": tomorrow.isoformat(), "revision": "rev"}
            controller.save(project, "refresh-status.json", result)
            return result

        refresh.side_effect = success
        self.assertEqual(cli.tick("demo", tomorrow)["state"], "refreshed")
        self.assertEqual(cli.tick("demo", tomorrow)["state"], "ready")
        self.assertEqual(refresh.call_count, 2)
