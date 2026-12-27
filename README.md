# VPN Scanner Guard

Install and refresh IPv4 and IPv6 source filters on your own Linux VPN nodes from one SSH controller. The controller checks each node before moving to the next. The daily job updates lists only. It never enrolls a node or updates executables.

## Docker Compose

Use [compose.yaml](compose.yaml) with Docker Compose v2 on Linux. Only the controller runs in Docker. It connects over SSH, without a Docker socket, host networking, privileged mode or local firewall capabilities. The image runs as UID 1000. Prepare a dedicated SSH directory with `config`, pinned `known_hosts` and only the required keys. Use container paths such as `IdentityFile ~/.ssh/edge1` and `User root` in the alias. Keep both mounted trees readable by UID 1000, `config/` and `ssh/` at 0700, config and keys at 0600, all owned by UID 1000.

```sh
umask 077
mkdir -p config ssh
docker compose pull
(set -C; docker compose run --rm -T guard template > config/config.toml)
```

Edit **`config/config.toml`** (mounted as `/config/config.toml`) and the SSH files before continuing. Replace the documentation addresses and TLS name; check the **node requirements and host-wide changes** below before applying. Keep the directory mount so atomic file replacements are visible to the container.

One file holds all projects. The table name identifies the project and defaults its namespace to `NAME-guard`. Add a new section to the same file, not a new directory. Print a section with `docker compose run --rm -T guard -p second template`. For example:

```toml
[projects.demo]
protected = ["192.0.2.10/32"]
[[projects.demo.nodes]]
name = "edge1"
alias = "edge1-admin"
ip = "203.0.113.10"
domain = "edge1.example.org"
tcp = [443]
udp = []

[projects.second]
protected = ["192.0.2.20/32"]
[[projects.second.nodes]]
name = "edge2"
alias = "edge2-admin"
ip = "203.0.113.20"
domain = "edge2.example.org"
tcp = [443]
udp = []
```

Start with a single configured project:

```sh
docker compose up -d
docker compose exec guard vpn-scanner-guard projects
docker compose exec guard vpn-scanner-guard validate
docker compose exec guard vpn-scanner-guard plan
# After reviewing the exact plan:
docker compose exec guard vpn-scanner-guard apply --approve REVIEWED_SHA256
docker compose exec guard vpn-scanner-guard verify
docker compose logs guard
```

With one project, omit `-p`. With several, select one explicitly, e.g. `docker compose exec -T guard vpn-scanner-guard --json -p demo status`. Each command reloads the config. The default `serve` process reads `/config/config.toml` at startup and 30 seconds after each pass. It reports additions, edits, errors and removals as JSON. New projects wait for approval. Removing a section stops scheduling after the current run; it does not uninstall rules or erase state. Only the changed section needs new approval. Invalid settings in one project do not block valid projects. A syntax error or duplicate table makes the entire TOML unreadable: the scheduler pauses until the file is corrected. Use `[projects]` alone to configure no projects.

Daily refresh runs serially between 03:17 and 07:17 UTC with a stable per-config offset, catching up once after downtime. Failures are recorded and not retried until the next daily slot. Review changes to configuration or controller code via `plan` and `apply`. Do not enable a second systemd scheduler. Back up the `state` volume (`/data/NAME`); **do not run `docker compose down -v`** on an enrolled installation. `/config` and the SSH mount are read-only. For native installations the corresponding settings are `VPN_GUARD_CONFIG_DIR` and `VPN_GUARD_STATE_DIR`, both defaulting to `~/.config/vpn-scanner-guard` unless the config directory alone is overridden, in which case state follows the config.

GitHub Actions tests every push to `main` and publishes the tested Linux amd64 image to `ghcr.io/krolbot/vpn-scanner-guard:sha-<full-commit>` and `:latest`. Pin a digest in Compose for controlled upgrades.

## Upgrade from 1.x

Stop the old scheduler and back up configuration and state before upgrading. In the shared `config.toml`, put each project’s settings under `[projects.NAME]`, remove the old `project` key and qualify its child tables as `[[projects.NAME.nodes]]` or `[projects.NAME.remnawave]`. Preserve the exact project names and namespaces. Place panel inventory data alongside the shared file as `NAME.inventory.json`. Keep the existing state volume or native state directories. Version 2 reads only the shared file. Check `projects`, then `validate`, `status`, `plan`, reviewed `apply` and `verify` for each project before resuming scheduled updates.

## Native installation and node requirements

1. On a Linux controller with Python 3.11+, OpenSSH and [uv](https://docs.astral.sh/uv/), install from the repository root or use `uv tool install ./vpn_scanner_guard-2.0.0-py3-none-any.whl` with a supplied wheel. No Python runtime dependencies. Run as the SSH operator, not with `sudo`.

   ```sh
   uv tool install .
   vpn-scanner-guard --version
   vpn-scanner-guard -p demo init
   ```

2. Edit `~/.config/vpn-scanner-guard/config.toml`. The [template](vpn_guard/example.toml) deliberately fails validation until you supply a real public IPv4 and protected networks. Use a project name of 2–14 lowercase letters, digits or hyphens, starting with a letter and ending with a letter or digit. Keep the generated namespace stable. Use one controller and one project per node.

   - Add every management, bastion and monitoring IP or network to `protected` (use `/32` and `/128` for individual addresses). An overlap rejects the entire list; this is not a firewall allow rule.
   - Repeat `[[projects.demo.nodes]]` for each host. `alias` is an existing SSH alias with a pinned host key, `User root`, explicit `IdentityFile` and unattended access without an agent. Never put keys in TOML. `ip` must match the SSH host and a local interface. `domain` must give a valid certificate and HTTP 200 on `https://domain/` when addressed directly at that IP from the node.
   - Declare only public services. TCP 443 is required, TCP 80/8443 and UDP 443 are optional. Never share protected ports with SSH, management or monitoring. Optional `containers` lists required running Docker containers. With no container names, standalone mode needs neither Docker, Remnawave nor Hermes.
   - Use Debian/Ubuntu nodes with active, enabled dual-stack UFW, systemd, journald, Python 3, iproute2, iptables/ip6tables, nft, curl, ipset kernel support and permission to create a temporary network namespace. The filter covers new INPUT traffic on the selected ports, **not** Docker-published FORWARD paths. Static mode checks listeners and HTTPS, not VPN tunnel availability.

3. Check locally, then inspect live nodes without installing anything:

   ```sh
   vpn-scanner-guard -p demo validate
   vpn-scanner-guard -p demo plan
   ```

   Review the aliases, ports, new installs, backup locations, protected count and feed revision. Start with one node and keep a separate console open. First installation can install `ipset` and `libipset13` via apt, adds UFW before-rules and a boot restore service, reloads UFW and restarts journald and active rsyslog. **Journal limits apply host-wide** (512 MiB persistent, 128 MiB runtime). Each selector logs at most 10/minute with burst 5. Confirm that these settings fit the host before approving.

4. Substitute the `approval` from the reviewed plan. `apply` repeats discovery and refuses a different digest. It verifies fresh SSH access, rules, sets, HTTPS, and a local TEST-NET packet drop on each new node. `verify` checks the current fleet without installing or downloading lists.

   ```sh
   vpn-scanner-guard -p demo apply --approve REVIEWED_SHA256
   vpn-scanner-guard -p demo verify
   vpn-scanner-guard -p demo status
   ```

   `status` reads saved state only. Use `verify` for live health. To add nodes, edit the config and repeat steps 3–4. A changed config or controller version requires review before the next refresh. Removing a node, changing an enrolled listener or replacing installed node code requires separate maintenance; this CLI will not silently overwrite it.

## Native daily service (without Docker)

Install the user units once, then enable each **verified** project separately. `units` does not start anything or replace conflicting files. Keep the installed Python environment in place.

```sh
vpn-scanner-guard units
systemctl --user daemon-reload
systemctl --user enable --now vpn-scanner-guard@demo.timer
systemctl --user list-timers vpn-scanner-guard@demo.timer
journalctl --user -u vpn-scanner-guard@demo.service -n 30
```

The persistent timer runs from 03:17 UTC with up to four hours of jitter. Missed runs can start immediately. For unattended operation enable lingering for the controller user (`loginctl enable-linger "$USER"` with administrator approval). For a different schedule use `systemctl --user edit vpn-scanner-guard@demo.timer`, reset `OnCalendar=` before setting the new time in `[Timer]`, then restart that timer. For manual data updates use `vpn-scanner-guard -p demo refresh`. A nonblocking per-project lock prevents overlapping runs.

Failures are visible in the journal. Optional Telegram alerts: if Hermes is already configured for the operator, install [this user unit](examples/vpn-scanner-guard-alert@.service) under `~/.config/systemd/user/`, then add `[Unit]` and `OnFailure=vpn-scanner-guard-alert@%i.service` on separate lines via `systemctl --user edit vpn-scanner-guard@demo.service`. Reload the user manager and test the alert separately with the recipient's permission.

## Automation

Put global flags before the command: `vpn-scanner-guard --json -p demo plan`. Operational commands emit one JSON object. Require exit 0 and `ok: true`. Exit 1 carries a `reason`; exit 2 means invalid arguments. `status.ok` only means the state was readable: check `enrolled`, `review_required`, `last_refresh` and `last_failure` timestamps. The last failure is retained after recovery.

An agent can run `validate`, `status`, `plan` and `verify` within the authorized project. Show the plan's `targets`, `aliases`, `install`, `listeners`, `revision` and `approval` to the operator. **Do not pipe the digest straight to apply.** After explicit authorization, pass the exact approved digest to `apply --approve`, then run `verify` and compare `artifact_id` with the applied result. On `plan_changed`, get a new review. Never retry a failed write blindly. Keep project state, node names and logs private.

## Remnawave instead of static nodes

For a panel-managed project, add the section shown in [examples/remnawave-project.toml](examples/remnawave-project.toml), adapting the project, namespace, container names and SSH aliases. Do not mix `nodes` and `remnawave` within one project. Different projects can use different modes. This integration requires `remna-api -p PROJECT get /api/nodes` returning `response` as a list, `main_alias` and `node_prefix`, plus an optional `checker`. With `checker`, the main host must run that container with `/app/xray_config.json`, `nsenter`, curl and working SOCKS routes to every node; each route is tested twice against `https://www.gstatic.com/generate_204`. Without `checker` the node list still comes from the panel, coverage is the same TLS check that static projects use (`checker_routes: 0`), and nothing connects to the main server over SSH, so `main_alias` only names the panel for `remna-api -p`. The service looks for `remna-api` in `~/.local/bin` and the system PATH.

A node the panel reports disabled, connecting or disconnected is skipped, not treated as a failure: it is not inspected or written, its checker routes are ignored, `plan` and `verify` list it under `unavailable`, and its address stays protected. While any node is unavailable the protected set can only grow, so addresses the controller cannot read from that node are kept. The run fails with `panel_health` only if no node is connected. A returning node that missed updates keeps the daily run stopped with `fleet_artifact_drift` until `plan` lists it under `catch_up` and `apply` brings it level: first its protected addresses, then the accepted lists, undone in reverse on failure. An enrolled node that changes address or domain but keeps its ports is re-enrolled by a reviewed `plan` and `apply`; a different listener or alias still requires separate maintenance.

## Retiring a node

A node that disappears from the fleet source (the panel's `/api/nodes`, or the project's `nodes` for a static project) is retired through review, never silently. Until then `verify` and the daily refresh stop with `review_removed_target`. `plan` lists the node under `retired`, drops it from the targets and its address from the protected set; nothing is run on the retired host. A node the panel still lists as disabled or disconnected is `unavailable`, not retired. `apply --approve` with the plan digest rebinds the remaining nodes to the narrower protected set and rewrites `manifest.json`, `artifact.json` and `CHECKSUMS`, undone to the previous state on failure. A retired and a new node can be reviewed and applied in the same `plan`.

## Changing the fleet source

When a project moves from static `nodes` to Remnawave, its accepted targets carry the static `uuid` and name. `plan` matches each accepted target with a live panel node by SSH alias, provided every other field (listeners, policy) is identical; the node name inside the policy is only a label and is ignored, as are names with spaces, and lists the change under `rebound` as `{alias, uuid: [old, new], node: [old, new]}`; the digest covers it. `apply --approve` rewrites `manifest.json`, `artifact.json` and `CHECKSUMS` with the new identities and reinstalls nothing on nodes whose artifact already matches. A node whose listeners differ is still `unrecognized_installation`. Rebinding requires every panel node to be connected (`rebind_requires_connected_fleet`). Accepted targets without a live match are retired as above.

The container does not include your panel adapter. Mount the trusted standalone `remna-api` executable read-only at `/usr/local/bin/remna-api` plus its own configuration and credentials separately. Use an adapter compatible with the image or extend it with its dependencies.

Keep `NAME.inventory.json` beside `config.toml` (a symlink to the trusted project inventory also works). It must provide `project`, `main_server.{ip,ssh_alias}`, `ssh_aliases.panel`, `ssh_aliases.nodes` (alias list) and `nodes_meta[alias].{ip,remnawave:{node_uuid,node_name}}`. The IDs, addresses and names must agree with the live panel and SSH configuration. A node whose panel inbounds name no TLS server name (an xHTTP origin behind a front or CDN) needs `nodes_meta[alias].domain`, the name that answers HTTPS directly at the node IP; it is added to the TLS coverage check.

For an existing format-2 installation, stop the old timer, wait for the service to finish and back up the original state. Copy `manifest.json`, `artifact.json` and `CHECKSUMS` together into the new state directory (`/data/NAME` in Docker). Keep the original project and namespace. Check `status` and `plan`; expect no new installs for an unchanged fleet. Review, apply and verify before enabling the new timer. Do not run two schedulers or resume an old controller with stale state.

## Automatic updates

On by default. At start and then daily, `serve` (and `refresh` under systemd) installs the latest GitHub release of this repository into `.runtime` beside the state (`/data/.runtime` in Docker, which therefore stays read-only) and restarts into it. The wheel is accepted only from this repository's release assets, with a matching `SHA256SUMS` entry, safe archive paths and a successful import test; the two newest versions are kept. Releases are published by the workflow when `pyproject.toml` gets a new version. A running image never downgrades: an image newer than `.runtime` wins.

After an update the controller accepts its own new code without review when the configuration is unchanged. It reinstalls the two node-side files (`*-apply` and `guard_common.py`) on enrolled nodes one at a time: the old files are backed up under `/root/vpn-ops-backups/NAMESPACE-code-*`, the node's own `verify` must pass, and any failure restores them. Rules, sets and lists are not rewritten by this step. A new node install, a configuration edit or a changed listener still waits for `plan` and `apply`.

Set `VPN_GUARD_AUTO_UPDATE=0` to turn all of this off. Update failures appear as `update_failed` events and in the `refresh` result; they never block the list refresh.

## Updates and recovery

Lists come from [C24Be/AS_Network_List](https://github.com/C24Be/AS_Network_List), pinned to one commit per download. Only the two blacklist text files are parsed. The controller checks hashes, network families, public ranges, prefix sizes, counts and protected networks. Both lists are required. Changes outside 0.5–2× the previous counts are rejected. A listed network can include legitimate users: review source coverage before installation.

- `topology_review_required`: inspect `status`. New panel nodes can remain pending while enrolled nodes received updated data. Review the new plan. `config_review_required` stops updates before distribution; `controller_code_drift` does too when automatic updates are off.
- `incomplete_state`, `manifest_hash` or `fleet_artifact_drift`: stop the timer with `systemctl --user disable --now vpn-scanner-guard@demo.timer`, check the service has exited and compare controller and node state. Do not delete checksums to force enrollment.
- On a failed install or refresh the controller attempts rollback in reverse order. New installs also arm an eight-minute node rollback timer until checks pass. Check `rollback-status.json`, `rollout-plan.json` and `evidence/` in the project state directory. For `rollback_incomplete` use the independent console and inspect each failed node. The exact initial backup is `node_backups[NAME]` in the plan. Only after comparing current UFW files against the backup and ruling out intervening edits, run `python3 /exact/backup/path/rollback.py rollback` as root on that node. This restores pre-install files, not a previous list revision. It does not uninstall apt packages. Reconcile state before resuming the timer.

## Development

Run `python3 -m unittest discover -s tests -v` and `uv build --wheel`. For Docker, run `docker build -t guard:test .` then `bash tests/image.sh guard:test`. The offline suite uses simulated remote I/O and checks approval, first deployment, rejection and rollback. It does not modify a firewall. Publishing source or installing a wheel does not deploy to nodes.
