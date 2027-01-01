"""Hosted producer/consumer compatibility without starting networking."""
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

import yaml
from profiles.runner import ready


class Fixture:
    def __init__(self, content):
        self.content = content

    def read_text(self):
        return self.content

    def lstat(self):
        return os.stat_result((0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0))


def verify(mode):
    root = Path(os.environ["ISOLATED_TEST_OUTPUT"])
    user = root / (mode + "-user.yaml")
    subprocess.run(["cloud-init", "schema", "--config-file", str(user)], check=True)
    seed = yaml.safe_load(user.read_text())
    network = root / (mode + "-network.yaml")
    actual = yaml.safe_load(network.read_text())
    expected = yaml.safe_load(Path("image/tests/isolated-network.yaml").read_text())
    expected["ethernets"]["worker"]["match"] = actual["ethernets"]["worker"]["match"]
    if actual != expected or seed["package_update"] or seed["package_upgrade"]:
        raise ValueError("incompatible network or update parameters")
    with tempfile.TemporaryDirectory() as dest:
        subprocess.run(["cloud-init", "devel", "net-convert", "-p", str(network), "-k", "yaml",
                        "-d", dest, "-D", "ubuntu", "-O", "netplan"], check=True)
        subprocess.run(["netplan", "generate", "--root-dir", dest], check=True)
    metadata = yaml.safe_load((root / (mode + "-meta.yaml")).read_text())
    contract, = [f["content"] for f in seed["write_files"] if f["path"] == "/etc/runner-network.json"]
    with patch.object(ready, "POLICY", Fixture(contract)):
        data = ready.policy(metadata["instance-id"])
    if data["live"] != (mode == "live") or data["mac"] != actual["ethernets"]["worker"]["match"]["macaddress"]:
        raise ValueError("identity or mode mismatch")
    print(mode, "controller seed accepted by image policy reader")


for name in ("inert", "live"):
    verify(name)
