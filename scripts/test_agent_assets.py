#!/usr/bin/env python3
"""Tests for the generic baked asset installer."""
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
ASSET_ROOT = ROOT.parent / "internal" / "prompt" / "assets"
spec = importlib.util.spec_from_file_location("agent_assets", ROOT / "agent_assets.py")
assets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assets)


class AgentAssetsTest(unittest.TestCase):
    def test_install_preserves_settings_and_migrates_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = pathlib.Path(tmp) / "agent"
            agent_dir.mkdir()
            settings_path = agent_dir / "settings.json"
            original = {
                "defaultProvider": "openai",
                "defaultModel": "gpt-5",
                "customKeep": {"x": 1},
                "modelRoles": {"custom-role": "@slow", "pentest-hunter": "@slow"},
                "modelTags": {"custom-role": {"name": "Custom", "subagent": True}},
            }
            settings_path.write_text(json.dumps(original), encoding="utf-8")
            os.chmod(settings_path, 0o640)
            stale = agent_dir / "agents" / "pentest-recon.md"
            stale.parent.mkdir()
            stale.write_text("stale typed agent", encoding="utf-8")

            first = assets.install_assets(str(ASSET_ROOT), str(agent_dir))
            second = assets.install_assets(str(ASSET_ROOT), str(agent_dir))
            self.assertEqual(first["roles"], 6)
            self.assertGreaterEqual(first["skill_references"], 75)
            self.assertEqual(second["roles"], 6)
            self.assertFalse(stale.exists())
            for rel in (
                "prompts/pentest-recon.md",
                "skills/zoro-pentest/SKILL.md",
                "themes/pentest-red.json",
                "subagents.json",
            ):
                self.assertTrue((agent_dir / rel).exists(), rel)
            role_prompt = (agent_dir / "prompts" / "pentest-recon.md").read_text(encoding="utf-8")
            self.assertFalse(role_prompt.startswith("---"))
            self.assertIn("reconnaissance specialist", role_prompt)
            index = (agent_dir / "skills" / "zoro-pentest" / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("name: zoro-pentest", index)
            self.assertIn("references/vulnerabilities/sql_injection.md", index)

            settings = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(settings["defaultProvider"], "openai")
            self.assertEqual(settings["customKeep"], {"x": 1})
            self.assertEqual(settings["defaultTools"], ["+tool_search"])
            roles = settings["modelRoles"]
            self.assertEqual(roles["custom-role"], "@slow")
            self.assertEqual(roles["pentest-hunter"], "@slow")
            self.assertEqual(roles["pentest-recon"], "@default")
            tags = settings["modelTags"]
            self.assertEqual(tags["custom-role"]["name"], "Custom")
            self.assertTrue(tags["pentest-recon"]["subagent"])
            self.assertEqual(
                tags["pentest-recon"]["systemPrompt"],
                str(agent_dir.resolve() / "prompts" / "pentest-recon.md"),
            )
            self.assertEqual(settings_path.stat().st_mode & 0o777, 0o640)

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
