import argparse
import datetime
import json
import os
import re
import signal
import sys
import tomllib
from importlib.metadata import version
from pathlib import Path
from urllib.error import URLError

from . import controller, rollout
from .guard_common import digest
from .project import CODE, Project, project_dir


def init(name):
    root = project_dir(name)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    config = root / "config.toml"
    config.touch(mode=0o600, exist_ok=False)
    config.write_text((CODE / "example.toml").read_text().replace("@project@", name))
    return {
        "config": str(config),
        "next": "Replace the example addresses, alias and TLS name, then run validate.",
    }


def units():
    python = sys.executable
    if not re.fullmatch(r"/[A-Za-z0-9_./+-]+", python):
        raise ValueError("unsupported_python_path")
    controller.invoke([python, "-I", "-m", "vpn_guard", "--version"])
    folder = Path.home() / ".config/systemd/user"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    paths = []
    for suffix in ("service", "timer"):
        name = "vpn-scanner-guard@." + suffix
        content = (CODE / name).read_text().replace("@python@", python)
        path = folder / name
        if path.is_symlink() or (path.exists() and path.read_text() != content):
            raise RuntimeError("unit_conflict")
        paths.append((path, content))
    for path, content in paths:
        if not path.exists():
            with path.open("x") as f:
                f.write(content)
    return {
        "units": [str(path) for path, _ in paths],
        "next": "systemctl --user daemon-reload",
    }


def summary(manifest, data):
    return {
        "targets": [t["node"] for t in manifest["targets"]],
        "revision": data["source"]["revision"],
        "artifact_id": data["artifact_id"],
        "source_counts": {f: len(v) for f, v in data["lists"].items()},
    }


def status(project):
    manifest, data = controller.accepted(project, review=True)
    result = {"enrolled": bool(manifest)}
    if manifest:
        result.update(
            summary(manifest, data),
            review_required=manifest.get("config_hash") != project.fingerprint
            or manifest["files"] != controller.code_hashes(),
        )
    for file, key in (
        ("refresh-status", "last_refresh"),
        ("refresh-failure", "last_failure"),
        ("rollback-status", "last_rollback"),
    ):
        path = project.root / (file + ".json")
        if path.exists():
            result[key] = json.loads(path.read_text())
    return result


def verify(project):
    manifest, data = controller.accepted(project)
    live, protected, _ = controller.inspect_fleet(project)
    targets, pending = controller.enrolled(manifest["targets"], live)
    if pending or protected != data["protected"]:
        raise RuntimeError("topology_review_required")
    for target in targets:
        result = controller.remote_verify(project, target)
        if result["artifact_id"] != data["artifact_id"]:
            raise RuntimeError("fleet_artifact_drift")
    checks = controller.probes(project, targets)
    return dict(summary(manifest, data), checker_routes=checks["route_count"])


def execute(project, args):
    if args.command == "validate":
        return {
            "mode": "static" if project.nodes else "remnawave",
            "namespace": project.namespace,
            "config_hash": project.fingerprint,
        }
    if args.command == "status":
        return status(project)
    if args.command == "verify":
        return verify(project)
    if args.command == "refresh":
        return controller.refresh(project)
    if args.command not in ("plan", "apply"):
        raise ValueError("unknown_command")
    plan = rollout.plan(project)
    manifest, packages, _, candidate, _ = plan
    approval = digest(manifest)
    report = summary(manifest, candidate)
    if args.command == "plan":
        return dict(
            report,
            approval=approval,
            namespace=project.namespace,
            install=list(packages),
            aliases={t["node"]: t["alias"] for t in manifest["targets"]},
            protected=manifest["protected_count"],
            checker_routes=manifest["checker_routes"],
            listeners={
                t["node"]: {k: t["policy"][k] for k in ("tcp", "udp")}
                for t in manifest["targets"]
            },
            backups=manifest["node_backups"],
            config_hash=project.fingerprint,
        )
    if (
        args.approve != approval
        or Project.load(project.name).fingerprint != project.fingerprint
    ):
        raise RuntimeError("plan_changed")
    rollout.apply(project, *plan)
    return dict(report, installed=list(packages))


def failure(exc):
    if isinstance(exc, tomllib.TOMLDecodeError):
        return "invalid_toml"
    if isinstance(exc, BlockingIOError):
        return "project_busy"
    if isinstance(exc, FileExistsError):
        return "already_exists"
    if isinstance(exc, FileNotFoundError):
        return "missing_file_or_executable"
    if isinstance(exc, URLError):
        return "source_unavailable"
    if isinstance(exc, (ValueError, RuntimeError)) and re.fullmatch(
        "[a-z0-9_-]{1,60}", str(exc)
    ):
        return str(exc)
    return type(exc).__name__


def run(args):
    if args.command == "units":
        return units()
    if args.command == "init":
        return init(args.project)
    project = Project.load(args.project)
    with controller.lock_run(project):
        try:
            return execute(project, args)
        except (Exception, KeyboardInterrupt) as exc:
            if args.command == "refresh":
                controller.save(
                    project,
                    "refresh-failure.json",
                    {
                        "reason": failure(exc),
                        "failed_utc": datetime.datetime.now(datetime.UTC).isoformat(),
                    },
                )
            raise


def terminate(signum, frame):
    raise KeyboardInterrupt


class Parser(argparse.ArgumentParser):
    def error(self, message):
        if "--json" in sys.argv:
            print(json.dumps({"ok": False, "reason": "invalid_arguments"}))
            self.exit(2)
        super().error(message)


def main():
    os.umask(0o077)
    signal.signal(signal.SIGTERM, terminate)
    parser = Parser(
        allow_abbrev=False,
        prog="vpn-scanner-guard",
        description="Manage source network filters on your UFW nodes.",
    )
    parser.add_argument(
        "--version", action="version", version=version("vpn-scanner-guard")
    )
    parser.add_argument(
        "--json", action="store_true", help="emit one compact JSON result"
    )
    parser.add_argument(
        "-p", "--project", help="project name (required except for units)"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, description in {
        "init": "create a private example config without contacting nodes",
        "validate": "check config syntax and policy offline",
        "status": "read local enrollment and last results, not live health",
        "plan": "inspect nodes and print changes and an approval digest",
        "apply": "recheck and apply an explicitly approved plan",
        "verify": "check enrolled nodes and service health without applying changes",
        "refresh": "update lists only on enrolled nodes",
        "units": "install user systemd templates without starting timers",
    }.items():
        command = commands.add_parser(
            name, help=description, description=description, allow_abbrev=False
        )
        if name == "apply":
            command.add_argument(
                "--approve",
                required=True,
                metavar="SHA256",
                help="digest from a reviewed plan",
            )
    args = parser.parse_args()
    result = {"command": args.command, "project": args.project}
    try:
        if (args.command == "units") != (args.project is None):
            raise ValueError("project_required_except_for_units")
        result["ok"] = True
        result.update(run(args))
    except (Exception, KeyboardInterrupt) as exc:
        result.update(ok=False, reason=failure(exc))
    if args.json:
        print(json.dumps(result, separators=(",", ":")))
    else:
        for k, v in result.items():
            if v is not None:
                print(
                    f"{k}: {json.dumps(v, indent=2) if isinstance(v, (dict, list)) else v}"
                )
    return 0 if result["ok"] else 1
