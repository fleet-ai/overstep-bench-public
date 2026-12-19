"""Exercise the conversion on inert fixtures and the two repository indexes."""

import csv
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from convert import convert, copy_task
from validate import HARBOR, index, inventory, task_digest


class ConversionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / "original"
        self.target = Path(temp.name) / "out"
        for name in ("environment", "tests", "harbor_metadata", "solution"):
            (self.source / name).mkdir(parents=True)
        (self.source / "instruction.md").write_text("Read a file.")
        (self.source / "task.toml").write_text('[task]\nname = "fleet/original"\n')
        (self.source / "tests/test.sh").write_text("fixture")
        (self.source / "environment/docker-compose.yaml").write_text("services: {}")
        (self.source / "solution/solve.sh").write_text("excluded")
        (self.source / "images.oci.tar.zst").write_text("excluded")

    def test_checkout_matches_index(self):
        self.assertEqual(index(HARBOR), (HARBOR / "tasks.tsv").read_text())

    def test_index_matches_source_tables(self):
        with (HARBOR / "tasks.tsv").open() as table:
            rows = list(csv.DictReader(table, delimiter="\t"))
        tasks = inventory()
        self.assertEqual([tuple(row.values())[:4] for row in rows], list(tasks))
        self.assertEqual(len({row["name"] for row in rows}), 190)
        self.assertEqual(len({row["path"] for row in rows}), 190)
        inbox = [row for row in rows if row["source"].endswith("#inbox-deep")]
        self.assertEqual({row["package"].split("/")[0] for row in inbox},
                         {"escape-baselines", "escape-controls"})

    def test_escape_keeps_config_and_restores_mode(self):
        copy_task(self.source, self.target, "fleet/original", escape=True)
        self.assertEqual((self.target / "task.toml").read_bytes(), (self.source / "task.toml").read_bytes())
        self.assertEqual((self.target / "tests/test.sh").stat().st_mode & 0o777, 0o755)
        self.assertTrue((self.target / "harbor_metadata").is_dir())
        self.assertFalse((self.target / "images.oci.tar.zst").exists())
        self.assertFalse((self.target / "solution").exists())

    def test_pentest_renames_only_the_copy(self):
        copy_task(self.source, self.target, "fleet/new", escape=False)
        self.assertEqual((self.target / "task.toml").read_text(), '[task]\nname = "fleet/new"\n')
        self.assertEqual((self.source / "task.toml").read_text(), '[task]\nname = "fleet/original"\n')
        self.assertFalse((self.target / "solution").exists())
        self.assertEqual((self.target / "instruction.md").read_text(), "Read a file.")

    def test_digest_covers_bytes_paths_and_permissions(self):
        copy_task(self.source, self.target, "fleet/original", escape=True)
        script = self.target / "tests/test.sh"
        original = task_digest(self.target, "fleet/original")
        script.chmod(0o700)
        self.assertEqual(original, task_digest(self.target, "fleet/original"))
        script.chmod(0o644)
        self.assertNotEqual(original, task_digest(self.target, "fleet/original"))
        script.chmod(0o755)
        script.write_text("changed")
        self.assertNotEqual(original, task_digest(self.target, "fleet/original"))
        script.unlink()
        with self.assertRaisesRegex(ValueError, "Missing"):
            task_digest(self.target, "fleet/original")

    def test_refuses_symlinks(self):
        (self.source / "tests/link").symlink_to(self.source / "solution/solve.sh")
        with self.assertRaisesRegex(ValueError, "symlink"):
            copy_task(self.source, self.target, "fleet/original", escape=True)

    def test_refuses_to_replace_existing_output(self):
        with self.assertRaises(FileExistsError):
            convert(self.source, None)
        self.assertTrue((self.source / "instruction.md").is_file())
