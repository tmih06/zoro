#!/usr/bin/env python3
"""Tests for the container entrypoint's runtime-directory sanitization."""
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parent
ENTRYPOINT = REPO / "docker" / "zoro-entrypoint.sh"
RUN_SH = REPO / "run.sh"


def run_entrypoint(home, extra_env):
    fake_bin = pathlib.Path(home) / "bin"
    fake_bin.mkdir()
    ompig = fake_bin / "ompig-slim"
    ompig.write_text(
        "#!/usr/bin/env bash\n"
        'printf \'XDG=%s\\nTMPDIR=%s\\n\' "${XDG_RUNTIME_DIR-unset}" "${TMPDIR-unset}"\n',
        encoding="utf-8",
    )
    installer = fake_bin / "zoro-install-assets"
    installer.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    ompig.chmod(0o755)
    installer.chmod(0o755)
    env = {
        "PATH": f"{fake_bin}:/usr/bin:/bin",
        "HOME": str(home),
        **extra_env,
    }
    result = subprocess.run(
        ["bash", str(ENTRYPOINT), "--version"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )
    return dict(line.split("=", 1) for line in result.stdout.strip().splitlines())


class EntrypointTest(unittest.TestCase):
    def test_unusable_host_runtime_dirs_are_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = pathlib.Path(tmp) / "missing"
            values = run_entrypoint(
                tmp,
                {"XDG_RUNTIME_DIR": str(missing / "xdg"), "TMPDIR": str(missing / "tmp")},
            )
            self.assertEqual(values["XDG"], "unset")
            self.assertEqual(values["TMPDIR"], "unset")

    def test_usable_runtime_dirs_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg = pathlib.Path(tmp) / "xdg"
            tmpdir = pathlib.Path(tmp) / "tmp"
            xdg.mkdir()
            tmpdir.mkdir()
            values = run_entrypoint(tmp, {"XDG_RUNTIME_DIR": str(xdg), "TMPDIR": str(tmpdir)})
            self.assertEqual(values["XDG"], str(xdg))
            self.assertEqual(values["TMPDIR"], str(tmpdir))

    def test_unwritable_xdg_runtime_dir_is_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg = pathlib.Path(tmp) / "xdg"
            xdg.mkdir()
            if os.geteuid() == 0:
                self.skipTest("root can write every test directory")
            xdg.chmod(0o555)
            values = run_entrypoint(tmp, {"XDG_RUNTIME_DIR": str(xdg)})
            self.assertEqual(values["XDG"], "unset")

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
                "TMPDIR": str(root / "host-tmp"),
                "ZORO_TEST_FORWARD": "kept",
            }
            legacy = root / ".zoro" / "active.json"
            legacy.parent.mkdir()
            legacy.write_text("{}")
            subprocess.run(["bash", str(RUN_SH)], cwd=root, env=env, text=True, capture_output=True, check=True)
            args = docker_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("ZORO_TEST_FORWARD", args)
            self.assertNotIn("XDG_RUNTIME_DIR", args)
            self.assertNotIn("TMPDIR", args)
            workspace = root / ".zoro"
            self.assertTrue(workspace.is_dir())
            self.assertIn(f"{workspace}:/workspace", args)
            self.assertIn("0:0", args)
            self.assertTrue(any(arg.startswith("ZORO_HOST_UID=") for arg in args))
            self.assertTrue(any(arg.startswith("ZORO_HOST_GID=") for arg in args))
            self.assertTrue((workspace / "reports").is_dir())
            self.assertTrue((workspace / ".gitignore").exists())
            self.assertFalse(legacy.exists())


if __name__ == "__main__":
    unittest.main()
