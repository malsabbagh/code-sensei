"""Public pilot oracle. Run against this checkout, or its installed wheel with --installed."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def observe(installed):
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if installed:
        command = [str(Path(sys.executable).with_name("code-sensei"))]
    else:
        src = Path(__file__).resolve().parents[1] / "src"
        env["PYTHONPATH"] = str(src)
        command = [sys.executable, "-P", "-m", "code_sensei"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        if not installed:
            location = subprocess.run(
                [sys.executable, "-P", "-c", "from importlib.util import find_spec; print(find_spec('code_sensei').origin)"],
                cwd=root, env=env, text=True, capture_output=True, check=True, timeout=15)
            if Path(location.stdout.strip()).resolve() != src / "code_sensei" / "__init__.py":
                raise RuntimeError("The source probe did not select this checkout.")

        def cli(*args):
            return subprocess.run([*command, "--state-dir", str(root / "state"), *args],
                                  cwd=root, env=env, text=True, capture_output=True,
                                  check=True, timeout=15).stdout

        assert json.loads(cli("providers", "--json"))["data"]["providers"] == []
        empty = cli("providers")
        # The inventory operation fingerprints this inert file and never runs it.
        executable = root / "fixture"
        executable.write_bytes(b"inventory fixture\n")
        executable.chmod(0o700)
        config = {"format": "configured-provider-profile/1", "provider": "antigravity",
                  "adapter_configuration": {"format": "antigravity-native/1",
                    "executable": {"path": str(executable), "version": "fixture",
                                   "sha256": hashlib.sha256(executable.read_bytes()).hexdigest()},
                    "model": "inventory-model", "context": "include", "effort": "high",
                    "print_timeout_seconds": 20, "runtime_closure": {"kind": "native"}},
                  "limits": {"attempt_seconds": 20, "max_output_bytes": 65536,
                             "max_protocol_records": 64, "max_record_bytes": 4096,
                             "max_controller_submissions": 1, "max_proposal_bytes": 4096}}
        path = root / "config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        cli("configure-provider", "antigravity", "--config", str(path))
        rows = json.loads(cli("providers", "--json"))["data"]["providers"]
        assert [(r["provider"], r["model"]) for r in rows] == [("antigravity", "inventory-model")]
        populated = cli("providers")
        return {"empty_inventory_visible": "no configured providers" in empty.lower(),
                "configured_inventory_visible": "antigravity" in populated and "inventory-model" in populated}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed", action="store_true")
    result = observe(parser.parse_args().installed)
    print(json.dumps({"version": 1, "status": "passed" if all(result.values()) else "failed",
                      "observed": result, "effects": []}, sort_keys=True))
    raise SystemExit(0 if all(result.values()) else 1)
