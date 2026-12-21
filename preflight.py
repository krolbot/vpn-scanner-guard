import datetime
import json
import os
import pathlib
import shutil
import subprocess

os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def cmd(args):
    p = subprocess.run(args, capture_output=True, text=True, timeout=30)
    return {"rc": p.returncode, "out": p.stdout, "err": p.stderr[:500]}


r = {
    "at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "hostname": cmd(["hostname"])["out"].strip(),
    "ssh_source": os.environ.get("SSH_CONNECTION", "").split()[0],
    "addresses": json.loads(cmd(["ip", "-j", "addr"])["out"]),
    "ufw_status": cmd(["ufw", "status", "verbose"]),
    "ufw_service": cmd(
        [
            "systemctl",
            "show",
            "ufw.service",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "Result",
            "-p",
            "UnitFileState",
        ]
    ),
    "tools": {
        x: shutil.which(x)
        for x in [
            "ipset",
            "rsyslogd",
            "logrotate",
            "iptables-restore",
            "ip6tables-restore",
            "ip",
            "logger",
            "curl",
        ]
    },
    "rsyslog_active": cmd(["systemctl", "is-active", "rsyslog"]),
    "failed_units": cmd(["systemctl", "--failed", "--no-legend", "--plain"]),
    "iptables_version": cmd(["iptables", "--version"])["out"].strip(),
}
r["before_files"] = {}
for f in [
    "/etc/ufw/before.rules",
    "/etc/ufw/before6.rules",
    "/etc/ufw/user.rules",
    "/etc/ufw/user6.rules",
    "/etc/ufw/ufw.conf",
    "/etc/default/ufw",
]:
    p = pathlib.Path(f)
    r["before_files"][f] = p.read_text()
r["iptables"] = cmd(["iptables-save", "-c"])
r["ip6tables"] = cmd(["ip6tables-save", "-c"])
r["nft"] = cmd(["nft", "-j", "list", "ruleset"])
r["containers"] = []
for name in ["remnanode", "caddy", "caddy-selfsteal"]:
    p = cmd(["docker", "inspect", name])
    if p["rc"] == 0:
        d = json.loads(p["out"])[0]
        r["containers"].append(
            {
                "name": name,
                "id": d["Id"],
                "running": d["State"]["Running"],
                "restarts": d["RestartCount"],
                "started": d["State"]["StartedAt"],
            }
        )
r["listeners"] = cmd(["ss", "-Hlntup"])["out"]
if not r["tools"]["ipset"]:
    r["package_simulation"] = cmd(
        ["apt-get", "-s", "--no-install-recommends", "install", "ipset"]
    )
r["owned_path_conflicts"] = [
    str(p)
    for d in [
        "/etc/strike-rkn",
        "/usr/local/libexec",
        "/etc/systemd/system",
        "/etc/rsyslog.d",
        "/etc/logrotate.d",
    ]
    for p in pathlib.Path(d).glob("*strike*rkn*")
]
r["backup_names"] = sorted(
    p.name for p in pathlib.Path("/root/vpn-ops-backups").glob("strike-rkn-*")
)
r["uid"] = os.getuid()
r["installed"] = pathlib.Path("/etc/strike-rkn/artifact.json").exists()
print(json.dumps(r))
