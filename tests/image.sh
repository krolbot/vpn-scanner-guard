#!/bin/bash
set -euo pipefail
image=${1:?image required}
# Run offline with the same permissions as Compose and no host credentials.
cid=$(docker run -d --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /config:uid=1000,gid=1000,mode=700 --tmpfs /data:uid=1000,gid=1000,mode=700 "$image")
trap 'docker rm -f "$cid" >/dev/null' EXIT
docker exec "$cid" ssh -V
docker exec -i "$cid" python - <<'PY'
import json
from pathlib import Path
from subprocess import run
from vpn_guard.project import CODE

assert len(list((CODE / "remote").glob("*.py.in"))) == 7
assert not list(CODE.rglob("*.json"))
assert not (CODE / "config.toml").exists()

def call(*args, expected=0):
    p = run(["vpn-scanner-guard", "--json", *args], capture_output=True, text=True)
    assert p.returncode == expected, p
    return json.loads(p.stdout)

assert call("projects")["projects"] == []
text = call("template")["template"].replace("203.0.113.10", "1.1.1.1").replace("protected = []", 'protected = ["192.0.2.8/32"]')
for name in ("demo", "second"):
    directory = Path("/config", name)
    directory.mkdir(mode=0o700)
    (directory / "config.toml").touch(mode=0o600)
    (directory / "config.toml").write_text(text)
    if name == "demo":
        assert call("validate")["namespace"] == "demo-guard"
assert call("status", expected=1)["reason"] == "select_project"
assert not call("-p", "second", "status")["enrolled"]
PY
sleep 32
docker logs "$cid"
test "$(docker logs "$cid" | grep -c 'awaiting_approval')" -eq 2
docker stop --time 5 "$cid" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$cid")" = 0
