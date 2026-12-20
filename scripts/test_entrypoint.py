#!/usr/bin/env python3
"""Tests for the container entrypoint and host runner."""
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parent
ENTRYPOINT = REPO / "docker" / "zoro-entrypoint.sh"
RUN_SH = REPO / "run.sh"


def run_entrypoint(home, extra_env, args=("--version",)):
    fake_bin = pathlib.Path(home) / "bin"
    fake_bin.mkdir(exist_ok=True)
    log = pathlib.Path(home) / "calls.log"
    log.unlink(missing_ok=True)
    native = fake_bin / "opencode-native"
    native.write_text(
        "#!/usr/bin/env bash\n"
        'printf \'opencode %s\\n\' "$*" >> "$ZORO_TEST_LOG"\n'
        'printf \'XDG=%s\\nTMPDIR=%s\\n\' "${XDG_RUNTIME_DIR-unset}" "${TMPDIR-unset}"\n',
        encoding="utf-8",
    )
    installer = fake_bin / "zoro-install-assets"
    installer.write_text(
        "#!/usr/bin/env bash\n"
        'printf \'install %s\\n\' "$*" >> "$ZORO_TEST_LOG"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    native.chmod(0o755)
    installer.chmod(0o755)
    env = {
        "PATH": f"{fake_bin}:/usr/bin:/bin",
        "HOME": str(home),
        "ZORO_TEST_LOG": str(log),
        **extra_env,
    }
    result = subprocess.run(
        ["bash", str(ENTRYPOINT), *args],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )
    values = dict(line.split("=", 1) for line in result.stdout.strip().splitlines() if "=" in line)
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return values, calls


class EntrypointTest(unittest.TestCase):
    def test_unusable_host_runtime_dirs_are_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = pathlib.Path(tmp) / "missing"
            values, calls = run_entrypoint(
                tmp,
                {"XDG_RUNTIME_DIR": str(missing / "xdg"), "TMPDIR": str(missing / "tmp")},
            )
            self.assertEqual(values["XDG"], "unset")
            self.assertEqual(values["TMPDIR"], "unset")
            self.assertEqual(calls, ["install ", "opencode --version"])

    def test_usable_runtime_dirs_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg = pathlib.Path(tmp) / "xdg"
            tmpdir = pathlib.Path(tmp) / "tmp"
            xdg.mkdir()
            tmpdir.mkdir()
            values, _ = run_entrypoint(tmp, {"XDG_RUNTIME_DIR": str(xdg), "TMPDIR": str(tmpdir)})
            self.assertEqual(values["XDG"], str(xdg))
            self.assertEqual(values["TMPDIR"], str(tmpdir))

    def test_unwritable_xdg_runtime_dir_is_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg = pathlib.Path(tmp) / "xdg"
            xdg.mkdir()
            if os.geteuid() == 0:
                self.skipTest("root can write every test directory")
            xdg.chmod(0o555)
            values, _ = run_entrypoint(tmp, {"XDG_RUNTIME_DIR": str(xdg)})
            self.assertEqual(values["XDG"], "unset")

    def test_entrypoint_launches_opencode_native_with_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, calls = run_entrypoint(tmp, {}, args=("--version",))
            self.assertEqual(calls[-1], "opencode --version")
            _, calls = run_entrypoint(tmp, {}, args=("run", "--standalone", "target.example"))
            self.assertEqual(calls[-1], "opencode run --standalone target.example")

    def test_run_sh_rebuilds_pre_opencode_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            build_log = root / "build-called"
            docker = fake_bin / "docker"
            docker.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "${1:-}" == "image" && "${2:-}" == "inspect" ]]; then\n'
                '  case " $* " in\n'
                '    *opencode-native-ref*) echo "<no value>" ;;\n'
                '  esac\n'
                "  exit 0\n"
                "fi\n"
                'if [[ "${1:-}" == "build" ]]; then touch "$FAKE_DOCKER_BUILD_LOG"; fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            docker.chmod(0o755)
            env = {
                "PATH": f"{fake_bin}:/usr/bin:/bin",
                "HOME": str(root),
                "ZORO_NO_UPDATE_CHECK": "1",
                "FAKE_DOCKER_BUILD_LOG": str(build_log),
            }
            subprocess.run(["bash", str(RUN_SH)], cwd=root, env=env, text=True, capture_output=True, check=True)
            self.assertTrue(build_log.exists(), "stale pre-OpenCode image should trigger local rebuild")

    def test_run_sh_does_not_forward_host_runtime_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            docker_log = root / "docker-args"
            docker = fake_bin / "docker"
            docker.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "${1:-}" == "run" ]]; then printf \'%s\\n\' "$@" > "$FAKE_DOCKER_LOG"; fi\n'
                'if [[ "${1:-}" == "image" && "${2:-}" == "inspect" ]]; then\n'
                '  case " $* " in\n'
                '    *opencode-native-ref*) echo "cli-rs-v0.1.0-preview.6" ;;\n'
                '  esac\n'
                'fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            docker.chmod(0o755)
            env = {
                "PATH": f"{fake_bin}:/usr/bin:/bin",
                "HOME": str(root),
                "FAKE_DOCKER_LOG": str(docker_log),
                "ZORO_NO_UPDATE_CHECK": "1",
                "XDG_RUNTIME_DIR": "/run/user/1000",
                "XDG_CONFIG_HOME": "/home/user/.config",
                "XDG_DATA_HOME": "/home/user/.local/share",
                "XDG_CACHE_HOME": "/home/user/.cache",
                "XDG_STATE_HOME": "/home/user/.local/state",
                "TMPDIR": str(root / "host-tmp"),
                "ZORO_TEST_FORWARD": "kept",
            }
            legacy = root / ".zoro" / "active.json"
            legacy.parent.mkdir()
            legacy.write_text("{}")
            subprocess.run(["bash", str(RUN_SH)], cwd=root, env=env, text=True, capture_output=True, check=True)
            args = docker_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("ZORO_TEST_FORWARD", args)
            for excluded in ("XDG_RUNTIME_DIR", "TMPDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
                self.assertNotIn(excluded, args)
            workspace = root / ".zoro"
            self.assertTrue(workspace.is_dir())
            self.assertIn(f"{workspace}:/workspace", args)
            self.assertIn("zoro-opencode-config:/home/agent/.config/opencode", args)
            self.assertIn("zoro-opencode-data:/home/agent/.local/share/opencode", args)
            self.assertIn("0:0", args)
            self.assertTrue(any(arg.startswith("ZORO_HOST_UID=") for arg in args))
            self.assertTrue(any(arg.startswith("ZORO_HOST_GID=") for arg in args))
            self.assertTrue((workspace / "reports").is_dir())
            self.assertTrue((workspace / ".gitignore").exists())
            self.assertFalse(legacy.exists())


if __name__ == "__main__":
    unittest.main()
