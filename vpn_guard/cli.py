import argparse
import datetime
import json
import os
import re
import signal
import sys
import threading
import tomllib
from importlib.metadata import version
from pathlib import Path
from urllib.error import URLError

from . import controller, rollout, update
from .guard_common import digest
from .project import CODE, Project, config_dir, read_projects, template


def init(name):
    content = template(name)
    root = config_dir()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = root / "config.toml"
    with open(
        config, "x", opener=lambda path, flags: os.open(path, flags, 0o600)
    ) as file:
        file.write(content)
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
    live, fresh, _, unavailable = controller.inspect_fleet(project)
    protected = controller.widen(fresh, data, unavailable)
    targets, pending = controller.enrolled(manifest["targets"], live, unavailable)
    if pending or protected != data["protected"]:
        raise RuntimeError("topology_review_required")
    for target in targets:
        result = controller.remote_verify(project, target)
        if result["artifact_id"] != data["artifact_id"]:
            raise RuntimeError("fleet_artifact_drift")
    checks = controller.probes(project, targets)
    return dict(
        summary(manifest, data),
        checker_routes=checks["route_count"],
        unavailable=[n["node"] for n in unavailable],
    )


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
        return refresh(project)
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
            unavailable=manifest["unavailable"],
            retired=manifest["retired"],
            rebound=manifest["rebound"],
            node_upgrades=sorted(manifest["node_upgrades"]),
            catch_up=sorted(manifest["catch_up"]),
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


def reaccept(project, reason="controller_code_drift"):
    """Accept this release's own code; config, topology and new nodes need a human."""
    manifest, previous = controller.accepted(project, review=True)
    if (
        not update.enabled()
        or manifest.get("config_hash") != project.fingerprint
        or (
            reason == "controller_code_drift"
            and manifest["files"] == controller.code_hashes()
        )
    ):
        raise RuntimeError("review_required")
    plan = rollout.plan(project)
    if (
        plan[1]
        or plan[3]["artifact_id"] != previous["artifact_id"]
        or sorted(plan[0]["targets"], key=lambda t: t["uuid"])
        != sorted(manifest["targets"], key=lambda t: t["uuid"])
    ):
        raise RuntimeError("review_required")
    rollout.apply(project, *plan)


def refresh(project):
    try:
        try:
            return controller.refresh(project)
        except RuntimeError as exc:
            if str(exc) not in ("controller_code_drift", "node_code_drift"):
                raise
            reaccept(project, str(exc))
            return controller.refresh(project)
    except (Exception, KeyboardInterrupt) as exc:
        controller.save(
            project,
            "refresh-failure.json",
            {
                "reason": failure(exc),
                "failed_utc": datetime.datetime.now(datetime.UTC).isoformat(),
            },
        )
        raise


def run(args):
    if args.command == "projects":
        return {"projects": sorted(read_projects())}
    if args.command == "units":
        return units()
    if args.command == "init":
        return init(args.project)
    project = Project.load(args.project)
    with controller.lock_run(project):
        return {"project": project.name, **execute(project, args)}


def tick(project, now):
    with controller.lock_run(project):
        state = status(project)
        info = {"config_hash": project.fingerprint}
        if not state["enrolled"]:
            return dict(info, state="awaiting_approval")
        if state["review_required"]:
            recent = state.get("last_failure")
            if recent and now - datetime.datetime.fromisoformat(
                recent["failed_utc"]
            ) < datetime.timedelta(hours=1):
                return dict(info, state="review_required", reason=recent["reason"])
            try:
                reaccept(project)
            except (Exception, KeyboardInterrupt) as exc:
                reason = failure(exc)
                if reason != "review_required":
                    controller.save(
                        project,
                        "refresh-failure.json",
                        {"reason": reason, "failed_utc": now.isoformat()},
                    )
                return dict(info, state="review_required", reason=reason)
            state = status(project)
        # Spread projects over the same UTC window as the native timer.
        slot = now.replace(
            hour=3, minute=17, second=0, microsecond=0
        ) + datetime.timedelta(seconds=int(project.fingerprint[:8], 16) % (4 * 3600))
        if now < slot:
            slot -= datetime.timedelta(days=1)
        last = datetime.datetime.fromtimestamp(
            (project.root / "manifest.json").stat().st_mtime, datetime.UTC
        )
        for key, stamp in (
            ("last_refresh", "last_checked_utc"),
            ("last_failure", "failed_utc"),
        ):
            if key in state:
                last = max(last, datetime.datetime.fromisoformat(state[key][stamp]))
        if last < slot:
            result = refresh(project)
            return dict(info, state="refreshed", revision=result["revision"])
        if "last_failure" in state and last == datetime.datetime.fromisoformat(
            state["last_failure"]["failed_utc"]
        ):
            return dict(
                info, state="refresh_failed", reason=state["last_failure"]["reason"]
            )
        return dict(info, state="ready")


def self_update():
    """Install a newer release and restart into it; return an event only on failure."""
    if not update.enabled():
        return None
    try:
        if update.install():
            update.activate()
    except (Exception, KeyboardInterrupt) as exc:
        return {"state": "update_failed", "reason": failure(exc)}
    return None


def serve():
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    previous = {}
    error = None
    update_due = datetime.datetime.now(datetime.UTC)
    update_error = None
    while not stop.is_set():
        if datetime.datetime.now(datetime.UTC) >= update_due:
            update_due += datetime.timedelta(days=1)
            event = self_update()
            if event and event != update_error:
                print(json.dumps(event), flush=True)
            update_error = event
        try:
            projects = read_projects()
        except (OSError, ValueError) as exc:
            reason = failure(exc)
            if reason != error:
                print(
                    json.dumps({"state": "config_error", "reason": reason}), flush=True
                )
                error = reason
            stop.wait(30)
            continue
        if error:
            print(json.dumps({"state": "config_loaded"}), flush=True)
            error = None
        for name in previous.keys() - projects.keys():
            print(json.dumps({"project": name, "state": "removed"}), flush=True)
            del previous[name]
        for name, section in projects.items():
            if stop.is_set():
                break
            try:
                event = tick(
                    Project.from_section(name, section),
                    datetime.datetime.now(datetime.UTC),
                )
            except BlockingIOError:
                continue
            except Exception as exc:
                event = {"state": "error", "reason": failure(exc)}
            if previous.get(name) != event:
                print(json.dumps({"project": name, **event}), flush=True)
                previous[name] = event
        stop.wait(30)
    return 0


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
        "-p", "--project", help="project name (optional for a single config)"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, description in {
        "template": "print a TOML project section for config.toml",
        "projects": "list configured projects",
        "serve": "watch projects and refresh enrolled nodes daily",
        "init": "create the shared config once without overwriting it",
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
    update.activate()
    args = parser.parse_args()
    if args.command in ("units", "projects", "serve") and args.project is not None:
        parser.error("this command does not accept a project")
    if args.command in ("init", "template") and args.project is None:
        args.project = "demo"
    if args.command == "serve":
        return serve()
    result = {"command": args.command, "project": args.project}
    try:
        if args.command == "template":
            text = template(args.project)
            print(
                json.dumps({"ok": True, "template": text})
                if args.json
                else text.rstrip()
            )
            return 0
        result["ok"] = True
        if args.command == "refresh" and (event := self_update()):
            result["update"] = event["reason"]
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
