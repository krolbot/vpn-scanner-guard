"""Run with injected sources and data in a disposable network namespace only."""

if __name__ == "__main__":
    import os

    if os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        raise SystemExit("isolated_network_required")
    COMMON, NODE, DATA = (globals()[name] for name in ("COMMON", "NODE", "DATA"))
    import json
    import pathlib
    import shutil
    import sys
    import tempfile
    import types

    common = types.ModuleType("guard_common")
    exec(COMMON, common.__dict__)
    sys.modules["guard_common"] = common
    module = types.ModuleType("node_apply")
    exec(NODE, module.__dict__)
    state = pathlib.Path(
        tempfile.mkdtemp(prefix="strike-rkn-verify-", dir=os.environ["TMPDIR"])
    )
    module.ROOT = state
    try:
        good = module.apply(DATA)
        assert good["counts"] == {k: len(v) for k, v in DATA["lists"].items()}
        oldfiles = {p.name: p.read_bytes() for p in state.iterdir()}
        original = module.run
        failures = []

        def failed_v6(args, text=None, check=True):
            if args[:3] == ["ipset", "swap", "strike-rkn-v6"]:
                raise RuntimeError("injected_swap_v6_failure")
            return original(args, text, check)

        module.run = failed_v6
        try:
            module.apply(DATA)
        except RuntimeError:
            failures.append("second_family_swap_rolled_back")
        else:
            raise AssertionError("swap_injection")
        module.run = original
        module.verify(DATA)
        assert oldfiles == {p.name: p.read_bytes() for p in state.iterdir()}
        oldatomic = module.atomic
        injected = [False]

        def fail_status(path, text):
            if path.name == "status.json" and not injected[0]:
                injected[0] = True
                raise OSError("injected_write_failure")
            return oldatomic(path, text)

        module.atomic = fail_status
        try:
            module.apply(DATA)
        except OSError:
            failures.append("disk_write_both_sets_and_files_rolled_back")
        else:
            raise AssertionError("write_injection")
        module.atomic = oldatomic
        module.verify(DATA)
        assert oldfiles == {p.name: p.read_bytes() for p in state.iterdir()}

        def failed_prepare(args, text=None, check=True):
            if args == ["ipset", "restore"] and "strike-rkn-v6-next" in (text or ""):
                raise RuntimeError("injected_prepare_failure")
            return original(args, text, check)

        module.run = failed_prepare
        try:
            module.apply(DATA)
        except RuntimeError:
            failures.append("prepare_failure_preserved_live_sets")
        else:
            raise AssertionError("prepare_injection")
        module.run = original
        module.verify(DATA)
        assert sorted(original(["ipset", "list", "-name"]).stdout.splitlines()) == [
            "strike-rkn-v4",
            "strike-rkn-v6",
        ]
        assert oldfiles == {p.name: p.read_bytes() for p in state.iterdir()}
        print(
            json.dumps(
                {
                    "ok": True,
                    "isolated_real_kernel": True,
                    "initial_apply_and_host_prefix_normalization": True,
                    "rollback_checks": failures,
                    "counts": good["counts"],
                }
            )
        )
    finally:
        shutil.rmtree(state)
