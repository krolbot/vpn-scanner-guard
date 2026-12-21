#!/usr/bin/python3
"""Guarded first installation, preserving all foreign UFW bytes."""

import base64
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
BASE = pathlib.Path(__file__).resolve().parent


def run(args, text=None, check=True, timeout=60):
    p = subprocess.run(
        args, input=text, text=True, capture_output=True, timeout=timeout
    )
    if check and p.returncode:
        if BASE.exists():
            safe = {"program": args[0], "arguments": args[1:], "exit": p.returncode}
            if args[0] in [
                "python3",
                "iptables-restore",
                "ip6tables-restore",
                "systemd-analyze",
                "rsyslogd",
            ]:
                safe.update({"stdout": p.stdout[:1500], "stderr": p.stderr[:1500]})
            f = BASE / "last-failed-step.json"
            f.write_text(json.dumps(safe))
            f.chmod(0o600)
        raise RuntimeError("command_" + args[0] + "_exit_" + str(p.returncode))
    return p


def rollback():
    saved = json.loads((BASE / "files.json").read_text())
    # Remove UFW dependency first, then remove live references, then owned sets.
    for name, had in saved.items():
        path = pathlib.Path(name)
        copy = BASE / "files" / name.lstrip("/")
        if had:
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(copy, path)
        else:
            path.unlink(missing_ok=True)
    run(["systemctl", "daemon-reload"])
    reload = run(["ufw", "reload"], check=False)
    if reload.returncode or any(
        "STRIKE-RKN" in run([tool, "-S"]).stdout for tool in ("iptables", "ip6tables")
    ):
        # A failing UFW reload must not prevent removal of our exact owned hooks.
        for tool, before in [
            ("iptables", "ufw-before-input"),
            ("ip6tables", "ufw6-before-input"),
        ]:
            if (
                run([tool, "-C", before, "-j", "STRIKE-RKN"], check=False).returncode
                == 0
            ):
                run([tool, "-D", before, "-j", "STRIKE-RKN"])
            run([tool, "-F", "STRIKE-RKN"], check=False)
            run([tool, "-X", "STRIKE-RKN"], check=False)
    run(["systemctl", "disable", "--now", "strike-rkn-sets.service"], check=False)
    for name in [
        "strike-rkn-v4-next",
        "strike-rkn-v6-next",
        "strike-rkn-v4",
        "strike-rkn-v6",
    ]:
        run(["ipset", "destroy", name], check=False)
    run(["systemctl", "restart", "systemd-journald"])
    if (
        run(["systemctl", "is-active", "--quiet", "rsyslog"], check=False).returncode
        == 0
    ):
        run(["systemctl", "restart", "rsyslog"])
    (BASE / "rolled-back").touch(mode=0o600)
    print(json.dumps({"rolled_back": True, "backup": str(BASE)}))


def install(p):
    global BASE
    BASE = pathlib.Path(p["backup"])
    if BASE.parent != pathlib.Path("/root/vpn-ops-backups") or not BASE.name.startswith(
        "strike-rkn-"
    ):
        raise ValueError("backup_path")
    if BASE.exists():
        raise RuntimeError("backup_exists")
    for name, sha in p["before_hashes"].items():
        if hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest() != sha:
            raise RuntimeError("preflight_file_drift")
    if "Status: active" not in run(["ufw", "status"]).stdout:
        raise RuntimeError("ufw_inactive")
    if "ENABLED=yes" not in pathlib.Path("/etc/ufw/ufw.conf").read_text():
        raise RuntimeError("ufw_persistence_disabled")
    if any(pathlib.Path(f).exists() for f in p["files"] if f not in p["before_hashes"]):
        raise RuntimeError("owned_path_conflict")
    if shutil.which("ipset") is None:
        sim = run(["apt-get", "-s", "--no-install-recommends", "install", "ipset"])
        if any(
            l.startswith("Remv ")
            or (l.startswith("Inst ") and l.split()[1] not in ["ipset", "libipset13"])
            for l in sim.stdout.splitlines()
        ):
            raise RuntimeError("package_scope")
        q = run(
            [
                "apt-get",
                "--no-remove",
                "-y",
                "--no-install-recommends",
                "install",
                "ipset",
            ],
            check=False,
            timeout=180,
        )
        if q.returncode:
            raise RuntimeError("package_install_failed")
    if any(
        x.startswith("strike-rkn-")
        for x in run(["ipset", "list", "-name"]).stdout.splitlines()
    ):
        raise RuntimeError("existing_sets")
    BASE.mkdir(mode=0o700, parents=True)
    for tool in ["ipset", "iptables", "ip6tables"]:
        (BASE / tool).write_text(
            run([tool, "save"] if tool == "ipset" else [tool, "-S"]).stdout
        )
    files = {
        name: pathlib.Path(name).exists()
        for name in list(p["files"])
        + ["/etc/strike-rkn/ipset.conf", "/etc/strike-rkn/status.json"]
    }
    for name, exists in files.items():
        if exists:
            dest = BASE / "files" / name.lstrip("/")
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copy2(name, dest)
    (BASE / "files.json").write_text(json.dumps(files))
    for tool in ["iptables-save", "ip6tables-save"]:
        (BASE / tool).write_text(run([tool, "-c"]).stdout)
    shutil.copyfile(__file__, BASE / "rollback.py")
    (BASE / "rollback.py").chmod(0o700)
    run(
        [
            "systemd-run",
            "--unit=strike-rkn-install-rollback",
            "--on-active=8m",
            "/usr/bin/python3",
            str(BASE / "rollback.py"),
            "rollback",
        ]
    )
    try:
        for name, info in p["files"].items():
            if (
                hashlib.sha256(
                    base64.b64decode(info["content"], validate=True)
                ).hexdigest()
                != p["hashes"][name]
            ):
                raise ValueError("payload_hash")
            path = pathlib.Path(name)
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            path.write_bytes(base64.b64decode(info["content"]))
            path.chmod(info["mode"])
        pathlib.Path("/etc/strike-rkn").chmod(0o700)
        # Restore sets before the non-mutating firewall syntax check.
        run(["python3", "/usr/local/libexec/strike-rkn-apply", "restore"])
        for tool, file in [
            ("iptables-restore", "/etc/ufw/before.rules"),
            ("ip6tables-restore", "/etc/ufw/before6.rules"),
        ]:
            run([tool, "--test", "--noflush"], pathlib.Path(file).read_text())
        run(
            ["systemd-analyze", "verify", "/etc/systemd/system/strike-rkn-sets.service"]
        )
        if p["rsyslog"]:
            run(["rsyslogd", "-N1"])
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "--now", "strike-rkn-sets.service"])
        run(["systemctl", "restart", "systemd-journald"])
        if p["rsyslog"]:
            run(["systemctl", "restart", "rsyslog"])
        reload = run(["ufw", "reload"], check=False)
        if reload.returncode:
            # Preserve unrelated UFW state; a broken global logger is not repaired by flushing tables.
            raise RuntimeError("ufw_reload_failed")
        run(["python3", "/usr/local/libexec/strike-rkn-apply", "verify"])
        print(
            json.dumps(
                {
                    "installed": True,
                    "backup": str(BASE),
                    "rollback_timer": "strike-rkn-install-rollback.timer",
                    "artifact_id": p["artifact_id"],
                }
            )
        )
    except Exception:
        run(["systemctl", "stop", "strike-rkn-install-rollback.timer"], check=False)
        rollback()
        raise


if __name__ == "__main__":
    try:
        if len(sys.argv) > 1 and sys.argv[1] == "rollback":
            rollback()
        else:
            install(json.loads(sys.stdin.buffer.read(32 * 1024 * 1024)))
    except Exception as e:
        print(
            json.dumps({"ok": False, "error_class": type(e).__name__, "reason": str(e)})
        )
        sys.exit(1)
