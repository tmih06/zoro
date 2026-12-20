#!/usr/bin/env python3
"""Tests for the generic baked OpenCode asset installer."""
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parent
ASSET_ROOT = REPO / "assets"
PLUGIN_SOURCE = REPO / "plugin"
spec = importlib.util.spec_from_file_location("agent_assets", ROOT / "agent_assets.py")
assets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assets)


class AgentAssetsTest(unittest.TestCase):
    def test_install_preserves_settings_and_registers_opencode_assets(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_dir = pathlib.Path(tmp) / "opencode"
            config_dir.mkdir()
            config_path = config_dir / "opencode.json"
            original = {
                "model": "anthropic/claude-sonnet-5-5",
                "customKeep": {"x": 1},
                "instructions": ["./extra.md"],
                "agents": {"pentest-hunter": {"model": "anthropic/claude-opus-4"}},
                "experimental": {"other": True},
            }
            config_path.write_text(json.dumps(original), encoding="utf-8")
            os.chmod(config_path, 0o640)
            cli_path = config_dir / "cli.json"
            cli_path.write_text(
                json.dumps({"theme": {"name": "nord", "mode": "system"}, "mouse": False}),
                encoding="utf-8",
            )
            os.chmod(cli_path, 0o600)
            stale = config_dir / "plugins" / "zoro" / "lib" / "stale.js"
            stale.parent.mkdir(parents=True)
            stale.write_text("stale", encoding="utf-8")

            first = assets.install_assets(str(ASSET_ROOT), str(config_dir), str(PLUGIN_SOURCE))
            second = assets.install_assets(str(ASSET_ROOT), str(config_dir), str(PLUGIN_SOURCE))
            self.assertEqual(first["roles"], 6)
            self.assertGreaterEqual(first["skill_references"], 75)
            self.assertGreaterEqual(first["plugin_files"], 5)
            self.assertEqual(second["plugin_written"], 0)
            self.assertFalse(stale.exists())
            for rel in (
                "agents/pentest-recon.md",
                "agents/pentest-hunter.md",
                "skills/zoro-pentest/SKILL.md",
                "plugins/zoro/index.js",
                "plugins/zoro/tui.tsx",
                "plugins/zoro/lib/guard.js",
                "themes/pentest-red.json",
            ):
                self.assertTrue((config_dir / rel).exists(), rel)
            self.assertFalse((config_dir / "plugins" / "zoro" / "test").exists())
            agent = (config_dir / "agents" / "pentest-recon.md").read_text(encoding="utf-8")
            self.assertTrue(agent.startswith("---\n"))
            self.assertIn("mode: subagent", agent)
            self.assertIn("reconnaissance specialist", agent)
            self.assertIn("Use OpenCode native tools normally", agent)
            tui = (config_dir / "plugins" / "zoro" / "tui.tsx").read_text(encoding="utf-8")
            self.assertIn("-zoro", tui)
            index = (config_dir / "skills" / "zoro-pentest" / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("name: zoro-pentest", index)
            self.assertIn("references/vulnerabilities/sql_injection.md", index)
            self.assertIn("OpenCode native tools", index)
            sql = (config_dir / "skills" / "zoro-pentest" / "references" / "vulnerabilities" / "sql_injection.md")
            self.assertFalse(sql.read_text(encoding="utf-8").startswith("---"))
            theme = json.loads((config_dir / "themes" / "pentest-red.json").read_text(encoding="utf-8"))
            self.assertIn("base", theme)
            self.assertIn("dark", theme)
            self.assertIn("hue", theme["dark"])

            settings = json.loads(config_path.read_text(encoding="utf-8"))
            self.assertEqual(settings["model"], "anthropic/claude-sonnet-5-5")
            self.assertEqual(settings["customKeep"], {"x": 1})
            self.assertEqual(settings["agents"]["pentest-hunter"]["model"], "anthropic/claude-opus-4")
            self.assertEqual(settings["experimental"]["other"], True)
            self.assertEqual(settings["experimental"]["todo"], True)
            self.assertEqual(settings["$schema"], "https://opencode.ai/config.json")
            self.assertEqual(settings["update"], "disable")
            overlay = str((ASSET_ROOT / "overlay.md").resolve())
            self.assertEqual(settings["instructions"], ["./extra.md", overlay])
            self.assertEqual(config_path.stat().st_mode & 0o777, 0o640)

            cli = json.loads(cli_path.read_text(encoding="utf-8"))
            self.assertEqual(cli["theme"], {"name": "nord", "mode": "system"})
            self.assertEqual(cli["mouse"], False)
            self.assertEqual(cli_path.stat().st_mode & 0o777, 0o600)

    def test_jsonc_config_and_default_cli_theme(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_dir = pathlib.Path(tmp) / "opencode"
            config_dir.mkdir()
            config_path = config_dir / "opencode.jsonc"
            config_path.write_text(
                """{
                  // keep my comment tolerance
                  "model": "openai/gpt-5",
                  "instructions": ["one.md",],
                }
                """,
                encoding="utf-8",
            )
            assets.install_assets(str(ASSET_ROOT), str(config_dir), str(PLUGIN_SOURCE))
            settings = json.loads(config_path.read_text(encoding="utf-8"))
            self.assertEqual(settings["model"], "openai/gpt-5")
            self.assertEqual(len(settings["instructions"]), 2)
            self.assertFalse((config_dir / "opencode.json").exists())
            cli = json.loads((config_dir / "cli.json").read_text(encoding="utf-8"))
            self.assertEqual(cli["theme"], {"name": "pentest-red", "mode": "dark"})

    def test_skill_bundle_removes_stale_references(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = pathlib.Path(tmp) / "skills" / "zoro-pentest"
            stale = skill_dir / "references" / "vulnerabilities" / "stale.md"
            stale.parent.mkdir(parents=True)
            stale.write_text("stale", encoding="utf-8")
            count = assets.install_skill(str(ASSET_ROOT), skill_dir)
            self.assertGreaterEqual(count, 75)
            self.assertFalse(stale.exists())
            sql = (skill_dir / "references" / "vulnerabilities" / "sql_injection.md").read_text(encoding="utf-8")
            self.assertIn("SQL", sql)
            self.assertFalse(sql.startswith("---"))


if __name__ == "__main__":
    unittest.main()
