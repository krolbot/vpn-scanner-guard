#!/usr/bin/python3
"""Sanitized runtime verification; no application configuration output."""

import hashlib
import json
import os
import pathlib
import re
import shlex
import subprocess

os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def run(args, check=True):
    p = subprocess.run(args, capture_output=True, text=True, timeout=35)
    if check and p.returncode:
        raise RuntimeError("command_" + args[0] + "_exit_" + str(p.returncode))
    return p


policy = json.loads(pathlib.Path("/etc/strike-rkn/policy.json").read_text())
artifact = json.loads(pathlib.Path("/etc/strike-rkn/artifact.json").read_text())
check = json.loads(
    run(["python3", "/usr/local/libexec/strike-rkn-apply", "verify"]).stdout
)
chains = {}
for family, tool, file, before in [
    (4, "iptables", "before.rules", "ufw-before-input"),
    (6, "ip6tables", "before6.rules", "ufw6-before-input"),
]:
    text = pathlib.Path("/etc/ufw/" + file).read_text()
    block = text.split("# BEGIN STRIKE-RKN RULES\n")[1].split(
        "# END STRIKE-RKN RULES\n"
    )[0]
    rules = block.splitlines()
    for line in rules:
        args = shlex.split(line)
        args[0] = "-C"
        run([tool] + args)
    active = run([tool, "-S", before]).stdout.splitlines()
    assert (
        next(l for l in active if l.startswith("-A ")) == f"-A {before} -j STRIKE-RKN"
    )
    own = run([tool, "-S", "STRIKE-RKN"]).stdout.splitlines()
    assert len([x for x in own if x.startswith("-A ")]) == len(rules) - 1
    chains[str(family)] = {
        "rules": len(rules) - 1,
        "early_hook": True,
        "selectors": {"tcp": policy["tcp"], "udp": policy["udp"]},
        "counters": run([tool, "-nvxL", "STRIKE-RKN"]).stdout,
    }
loader = run(
    [
        "systemctl",
        "show",
        "strike-rkn-sets.service",
        "-p",
        "ActiveState",
        "-p",
        "UnitFileState",
        "-p",
        "Result",
    ]
).stdout
assert (
    "ActiveState=active" in loader
    and "UnitFileState=enabled" in loader
    and "Result=success" in loader
)
ufw = run(
    [
        "systemctl",
        "show",
        "ufw.service",
        "-p",
        "ActiveState",
        "-p",
        "Requires",
        "-p",
        "After",
    ]
).stdout
assert "ActiveState=active" in ufw and "strike-rkn-sets.service" in ufw
assert "Status: active" in run(["ufw", "status"]).stdout
assert "ENABLED=yes" in pathlib.Path("/etc/ufw/ufw.conf").read_text()
j = run(["systemd-analyze", "cat-config", "systemd/journald.conf"]).stdout
for key, value in [("SystemMaxUse", "512M"), ("RuntimeMaxUse", "128M")]:
    values = re.findall(r"^" + key + r"=(.*)$", j, re.M)
    assert values and values[-1].strip() == value
assert run(["systemctl", "is-active", "systemd-journald"]).stdout.strip() == "active"
containers = []
for name in ["remnanode", "caddy", "caddy-selfsteal"]:
    p = run(["docker", "inspect", name], check=False)
    if p.returncode == 0:
        d = json.loads(p.stdout)[0]
        assert d["State"]["Running"]
        containers.append(
            {
                "name": name,
                "id": d["Id"],
                "running": d["State"]["Running"],
                "started": d["State"]["StartedAt"],
                "restarts": d["RestartCount"],
            }
        )
result = {
    "ok": True,
    "node": policy["node"],
    **check,
    "chains": chains,
    "loader_persistent": True,
    "ufw_active": True,
    "journal_system_max_bytes": 512 * 1024 * 1024,
    "journal_runtime_max_bytes": 128 * 1024 * 1024,
    "journal_usage": run(["journalctl", "--disk-usage"]).stdout.strip(),
    "failed_units": run(["systemctl", "--failed", "--no-legend", "--plain"]).stdout,
    "containers": containers,
    "policy": policy,
    "script_hashes": {
        f: hashlib.sha256(pathlib.Path(f).read_bytes()).hexdigest()
        for f in [
            "/usr/local/libexec/strike-rkn-apply",
            "/usr/local/lib/strike-rkn/guard_common.py",
        ]
    },
    "listeners": run(["ss", "-Hlntup"]).stdout,
    "file_hashes": {
        f: hashlib.sha256(pathlib.Path(f).read_bytes()).hexdigest()
        for f in ["/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/ufw/ufw.conf"]
    },
    "rules": {
        str(f): pathlib.Path("/etc/ufw/" + name)
        .read_text()
        .split("# BEGIN STRIKE-RKN RULES\n")[1]
        .split("# END STRIKE-RKN RULES\n")[0]
        .splitlines()
        for f, name in [(4, "before.rules"), (6, "before6.rules")]
    },
    "ssh_source": os.environ.get("SSH_CONNECTION", "").split()[0],
}
print(json.dumps(result))
