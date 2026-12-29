import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "prepare-container-dependencies.sh"


class PrepareContainerDependenciesTests(unittest.TestCase):
    def test_uses_manifest_cmake_version(self):
        for version in ("4.4.2", "3.30.1"):
            with self.subTest(version=version):
                result, calls = self.run_preparation(version)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, [
                    "install:1",
                    f"cmake:v{version}:/usr/local:static-openssl",
                    "install:default",
                ])

    def test_reports_ninja_fetch_failure(self):
        result, calls = self.run_preparation("4.4.2", ninja_status="17")
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertIn("Ninja fetch failed", result.stderr)
        self.assertNotIn("unbound variable", result.stderr)
        self.assertEqual(calls, [])

    def run_preparation(self, version, ninja_status="0"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            vcpkg_root = root / "vcpkg"
            (vcpkg_root / "scripts").mkdir(parents=True)
            (vcpkg_root / "scripts" / "vcpkg-tools.json").write_text(json.dumps({
                "tools": [{"name": "cmake", "os": "linux", "arch": "amd64", "version": version}]
            }))
            calls = root / "calls"
            calls.touch()
            shutil.copyfile(SCRIPT, bin_dir / "prepare-container-dependencies")

            scripts = {
                bin_dir / "cmake": 'printf "cmake version %s\\n\\nCMake suite maintained by Kitware.\\n" "$TEST_CMAKE_VERSION"\n',
                bin_dir / "ninja": "exit 0\n",
                vcpkg_root / "bootstrap-vcpkg.sh": "exit 0\n",
                vcpkg_root / "vcpkg": '''
if [[ "$1" == fetch ]]; then
    if [[ "$TEST_NINJA_STATUS" != 0 ]]; then
        echo "Ninja fetch failed"
        exit "$TEST_NINJA_STATUS"
    fi
    echo "Acquiring Ninja"
    command -v ninja
else
    printf 'install:%s\\n' "${VCPKG_FORCE_SYSTEM_BINARIES:-default}" >> "$TEST_CALLS"
    for argument in "$@"; do
        if [[ "$argument" == --x-install-root=* ]]; then
            install_root="${argument#*=}"
        fi
    done
    mkdir -p "$install_root/vcpkg" "$install_root/x64-linux"
    echo '{}' > "$install_root/vcpkg/vcpkg-lock.json"
fi
''',
                bin_dir / "install-container-cmake": '''
[[ -d "$3" && "$3" == */x64-linux ]]
printf 'cmake:%s:%s:static-openssl\\n' "$1" "$2" >> "$TEST_CALLS"
''',
            }
            for path, content in scripts.items():
                path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + content)
                path.chmod(0o755)

            env = dict(os.environ)
            env.pop("VCPKG_FORCE_SYSTEM_BINARIES", None)
            env.update({
                "PATH": f"{bin_dir}:{env['PATH']}",
                "KOMPLI_VCPKG_ROOT": str(vcpkg_root),
                "VCPKG_DOWNLOADS": str(root / "downloads"),
                "VCPKG_DEFAULT_BINARY_CACHE": str(root / "binary-cache"),
                "X_VCPKG_REGISTRIES_CACHE": str(root / "registries"),
                "TEST_CMAKE_VERSION": "3.25.0",
                "TEST_NINJA_STATUS": ninja_status,
                "TEST_CALLS": str(calls),
            })
            result = subprocess.run(
                ["bash", str(bin_dir / "prepare-container-dependencies"), str(root)],
                env=env, capture_output=True, text=True, timeout=30,
            )
            if result.returncode == 0:
                self.assertEqual((vcpkg_root / "vcpkg-lock.json").read_text(), "{}\n")
            return result, calls.read_text().splitlines()


if __name__ == "__main__":
    unittest.main()
