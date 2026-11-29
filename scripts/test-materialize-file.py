import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("materialize", Path(__file__).with_name("materialize-file.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class MaterializeTests(unittest.TestCase):
    def test_verified_assembly_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            whole = b"first" + b"second"
            records = []
            for offset, data in [(0, b"first"), (5, b"second")]:
                name = str(offset)
                (root / name).write_bytes(data)
                records.append({"path": name, "metadata": {
                    "status": "ok", "content_kind": "file", "offset_unit": "bytes",
                    "url": "https://example.com/a.pdf", "filename": "a.pdf",
                    "mime_type": "application/pdf", "total_bytes": len(whole),
                    "sha256": m.digest(whole), "revision": m.digest(whole),
                    "offset": offset, "chunk_bytes": len(data), "chunk_sha256": m.digest(data),
                    "next_offset": 5 if offset == 0 else None}})
            out = root / "out.pdf"
            self.assertEqual(m.materialize(records[::-1], out, root)["status"], "PASS")
            self.assertEqual(out.read_bytes(), whole)
            with self.assertRaises(FileExistsError):
                m.materialize(records, out, root)
            for change in ["missing", "duplicate", "wrong_hash", "wrong_revision", "bad_offset", "wrong_next", "bad_final"]:
                bad = copy.deepcopy(records)
                if change == "missing": bad.pop()
                elif change == "duplicate": bad.append(bad[0])
                elif change == "wrong_hash": bad[1]["metadata"]["chunk_sha256"] = "0"*64
                elif change == "wrong_revision": bad[1]["metadata"]["revision"] = "0"*64
                elif change == "bad_offset": bad[1]["metadata"]["offset"] = 4
                elif change == "wrong_next": bad[0]["metadata"]["next_offset"] = 6
                elif change == "bad_final":
                    for record in bad:
                        record["metadata"]["sha256"] = record["metadata"]["revision"] = "0"*64
                target = root / change
                with self.subTest(change=change), self.assertRaises(ValueError):
                    m.materialize(bad, target, root)
                self.assertFalse(target.exists())
            (root / "5").write_bytes(b"bad")
            with self.assertRaises(ValueError):
                m.materialize(records, root / "tampered", root)
            self.assertFalse((root / "tampered").exists())

if __name__ == "__main__":
    unittest.main()
