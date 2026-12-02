import subprocess
import sys
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        root = Path(self.root)
        out = root / "src" / "orbit_client" / "_proto"
        out.mkdir(parents=True, exist_ok=True)
        protos = sorted(str(p) for p in (root / "proto").glob("*.proto"))
        subprocess.run(
            [sys.executable, "-m", "grpc_tools.protoc", "-Iproto",
             f"--python_out={out}", f"--grpc_python_out={out}", *protos],
            cwd=root, check=True,
        )
        build_data["artifacts"].append("src/orbit_client/_proto/*.py")
