import hashlib
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import df_toolkit


class TestHash(unittest.TestCase):
    def test_known_digests(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "evidence.bin"
            p.write_bytes(b"digital forensics")
            digests = df_toolkit.hash_file(p)
            self.assertEqual(digests["sha256"],
                             hashlib.sha256(b"digital forensics").hexdigest())
            self.assertEqual(digests["md5"],
                             hashlib.md5(b"digital forensics").hexdigest())

    def test_single_algorithm(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.txt"
            p.write_text("x")
            self.assertEqual(list(df_toolkit.hash_file(p, ("sha1",))), ["sha1"])


class TestMetadata(unittest.TestCase):
    def test_fields(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "note.txt"
            p.write_text("hello")
            meta = df_toolkit.file_metadata(p)
            self.assertEqual(meta["name"], "note.txt")
            self.assertEqual(meta["size_bytes"], 5)
            self.assertIn("modified_utc", meta)


class TestTimeline(unittest.TestCase):
    def test_sorted_by_mtime(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            old, new = root / "old.txt", root / "sub" / "new.txt"
            new.parent.mkdir()
            old.write_text("1")
            new.write_text("2")
            past = time.time() - 3600
            os.utime(old, (past, past))
            rows = df_toolkit.build_timeline(root)
            self.assertEqual([r["path"] for r in rows],
                             ["old.txt", os.path.join("sub", "new.txt")])
            self.assertIn("modified_utc,created_utc", df_toolkit.timeline_csv(rows))


if __name__ == "__main__":
    unittest.main()
