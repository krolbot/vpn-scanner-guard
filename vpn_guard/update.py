"""Install newer controller releases from this project's GitHub releases.

Releases are copied beside the state, never over the installed package, so a
read-only container or a root-owned install keeps working. Set
VPN_GUARD_AUTO_UPDATE=0 to disable every automatic code change.
"""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from importlib.metadata import version
from pathlib import Path, PurePosixPath

from .project import config_dir

DOWNLOAD = "https://github.com/krolbot/vpn-scanner-guard/releases/download/"
LATEST = "https://api.github.com/repos/krolbot/vpn-scanner-guard/releases/latest"
MAX_WHEEL = 5 << 20
VERSION = re.compile(r"\d+\.\d+\.\d+")
BOOT = "import sys;sys.path.insert(0,sys.argv.pop(1));from vpn_guard.cli import main;sys.exit(main())"
PROBE = "import sys;sys.path.insert(0,sys.argv[1]);import vpn_guard.cli;from importlib.metadata import version;print(version('vpn-scanner-guard'))"


def enabled():
    return os.environ.get("VPN_GUARD_AUTO_UPDATE", "1") != "0"


def runtime_root():
    # A dot keeps it apart from project state directories.
    return Path(os.environ.get("VPN_GUARD_STATE_DIR", config_dir())) / ".runtime"


def key(number):
    return tuple(map(int, number.split(".")))


def get(url, limit):
    request = urllib.request.Request(url, headers={"User-Agent": "vpn-scanner-guard"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("update_too_large")
    return data


def release(fetch):
    latest = json.loads(fetch(LATEST, 1 << 20))
    number = latest["tag_name"].removeprefix("v")
    if not VERSION.fullmatch(number):
        raise ValueError("invalid_release")
    return number, {a["name"]: a["browser_download_url"] for a in latest["assets"]}


def install(fetch=get):
    """Install the newest release; return its version, or None when current."""
    number, assets = release(fetch)
    if key(number) <= key(version("vpn-scanner-guard")):
        return None
    name = f"vpn_scanner_guard-{number}-py3-none-any.whl"
    if not all(assets.get(a, "").startswith(DOWNLOAD) for a in (name, "SHA256SUMS")):
        raise ValueError("invalid_release_asset")
    wheel = fetch(assets[name], MAX_WHEEL)
    sums = {
        parts[1].lstrip("*"): parts[0]
        for line in fetch(assets["SHA256SUMS"], 4096).decode().splitlines()
        if len(parts := line.split()) == 2
    }
    if hashlib.sha256(wheel).hexdigest() != sums.get(name):
        raise ValueError("update_checksum")
    root = runtime_root()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(dir=root, prefix=".stage-"))
    try:
        with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
            for member in archive.namelist():
                path = PurePosixPath(member)
                if path.is_absolute() or ".." in path.parts:
                    raise ValueError("unsafe_wheel")
            archive.extractall(stage)
        probe = subprocess.run(
            [sys.executable, "-I", "-c", PROBE, str(stage)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if probe.returncode or probe.stdout.strip() != number:
            raise RuntimeError("update_selftest")
        shutil.rmtree(root / number, ignore_errors=True)
        stage.rename(root / number)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    link = root / ".current"
    link.unlink(missing_ok=True)
    link.symlink_to(number)
    os.replace(link, root / "current")
    for old in sorted(
        (p for p in root.iterdir() if VERSION.fullmatch(p.name)),
        key=lambda p: key(p.name),
    )[:-2]:
        shutil.rmtree(old)
    return number


def activate():
    """Re-run this command from the installed release when it is newer than the running code."""
    link = runtime_root() / "current"
    if not link.is_symlink():
        return
    number = os.readlink(link)
    if (
        not VERSION.fullmatch(number)
        or not link.is_dir()
        or key(number) <= key(version("vpn-scanner-guard"))
    ):
        return
    os.execv(
        sys.executable,
        [sys.executable, "-I", "-c", BOOT, str(link.resolve()), *sys.argv[1:]],
    )
