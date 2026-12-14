#!/usr/bin/env python3
"""Unit tests for guard_core (isolated temp directory, never touches real user files)."""
import json
from pathlib import Path
import tempfile
import unittest

import guard_core as core


class TestGuardCore(unittest.TestCase):
    def test_merge_wslconfig_preserves_existing_keys(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / ".wslconfig"
            cfg.write_text("[wsl2]\nmemory=8GB\nnetworkingMode=nat\n", encoding="utf-8")
            core.merge_wslconfig(cfg)
            parsed = core.parse_wslconfig(cfg)
            self.assertEqual(parsed["memory"], "8gb")
            self.assertEqual(parsed["networkingmode"], "mirrored")
            self.assertEqual(parsed["dnstunneling"], "true")
            self.assertEqual(parsed["autoproxy"], "true")

    def test_claude_cleanup_backup_sha256_and_preserve(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            claude_dir = home / ".claude"
            (claude_dir / "cache").mkdir(parents=True)
            (claude_dir / "cache" / "c.bin").write_bytes(b"cache-data")
            (claude_dir / "projects" / "p1").mkdir(parents=True)
            (claude_dir / "projects" / "p1" / "chat.jsonl").write_text("keep-me\n", encoding="utf-8")
            (claude_dir / ".credentials.json").write_text('{"token":"secret"}', encoding="utf-8")
            (claude_dir / "stats-cache.json").write_text('{"n":1}', encoding="utf-8")
            (claude_dir / "daemon").mkdir()
            (claude_dir / "daemon" / "control.key").write_bytes(b"1234")
            (claude_dir / "backups").mkdir()

            main_json = home / ".claude.json"
            main_json.write_text(json.dumps({
                "oauthAccount": {"email": "a@b.c"},
                "userID": "keep-user-id",
                "machineID": "keep-machine-id",
                "nested": {"deep": [1, 2, {"ok": True}]},
            }), encoding="utf-8")
            bkp_json = claude_dir / "backups" / ".claude.json.backup.123"
            bkp_json.write_text(json.dumps({
                "oauthAccount": {"email": "old@b.c"},
                "keep": 42,
            }), encoding="utf-8")

            # Audit first
            audit = core.audit_claude(home=home, scopes=("cache", "account"))
            self.assertIn(r".claude\cache", audit["move_candidates"])
            self.assertIn(r".claude\.credentials.json", audit["move_candidates"])
            self.assertIn(r".claude\daemon", audit["move_candidates"])
            self.assertEqual(len(audit["edit_candidates"]), 2)

            # Apply cleanup with stubbed empty process guard
            rep = core.apply_claude_cleanup(
                scopes=("cache", "account"),
                home=home,
                process_guard=lambda: [],
            )
            self.assertEqual(rep["status"], "complete")
            self.assertFalse((claude_dir / "cache").exists())
            self.assertFalse((claude_dir / ".credentials.json").exists())
            self.assertFalse((claude_dir / "daemon").exists())

            # Preserved data untouched
            self.assertEqual((claude_dir / "projects" / "p1" / "chat.jsonl").read_text(encoding="utf-8"), "keep-me\n")

            # Whitelisted key stripped, userID/machineID/nested preserved
            after_main = json.loads(main_json.read_text(encoding="utf-8"))
            self.assertNotIn("oauthAccount", after_main)
            self.assertEqual(after_main["userID"], "keep-user-id")
            self.assertEqual(after_main["machineID"], "keep-machine-id")
            self.assertEqual(after_main["nested"]["deep"][2]["ok"], True)

            after_bkp = json.loads(bkp_json.read_text(encoding="utf-8"))
            self.assertNotIn("oauthAccount", after_bkp)
            self.assertEqual(after_bkp["keep"], 42)

            # Backup & report exist
            self.assertTrue((Path(rep["backup"]) / "report.json").exists())
            self.assertTrue((Path(rep["backup"]) / "hashes.json").exists())
            self.assertTrue((Path(rep["backup"]) / ".claude" / ".credentials.json").exists())

    def test_claude_cleanup_aborts_when_process_running(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".claude" / "cache").mkdir(parents=True)
            (home / ".claude" / "cache" / "x").write_text("1", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                core.apply_claude_cleanup(
                    scopes=("cache",),
                    home=home,
                    process_guard=lambda: ["claude"],
                )
            self.assertTrue((home / ".claude" / "cache" / "x").exists())


if __name__ == "__main__":
    unittest.main()
