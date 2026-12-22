import tempfile
import unittest
from pathlib import Path
from audit_secrets import scan_directory


class TestAuditSecrets(unittest.TestCase):
    def test_detects_aws_and_db_credentials(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_file = root / "config.py"
            config_file.write_text(
                'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
                'DB_URL = "postgresql://admin:SuperSecretPass99@db.internal:5432/prod"\n',
                encoding="utf-8",
            )

            findings = scan_directory(root)
            rules_triggered = {f.rule_name for f in findings}

            self.assertEqual(len(findings), 2)
            self.assertIn("AWS Access Key ID", rules_triggered)
            self.assertIn("Database Connection URI", rules_triggered)

    def test_respects_nosec_inline_suppression(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            test_fixture = root / "test_auth.py"
            test_fixture.write_text(
                'DUMMY_TOKEN = "1234567890abcdef1234567890"  # nosec\n',
                encoding="utf-8",
            )

            findings = scan_directory(root)
            self.assertEqual(len(findings), 0)

    def test_ignores_binary_files_and_git_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            git_dir = root / ".git"
            git_dir.mkdir()
            (git_dir / "config").write_text('api_key = "1234567890abcdef1234567890"', encoding="utf-8")

            binary_file = root / "blob.dat"
            binary_file.write_bytes(b"\x00\x01AKIAIOSFODNN7EXAMPLE\x00")

            findings = scan_directory(root)
            self.assertEqual(len(findings), 0)

    def test_clean_repository_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "app.py").write_text('import os\nAPI_KEY = os.getenv("API_KEY")\n', encoding="utf-8")

            findings = scan_directory(root)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
