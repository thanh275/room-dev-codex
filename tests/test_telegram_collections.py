"""Focused tests of the Gateway's durable manifest collection state."""
import hashlib
from pathlib import Path, PurePosixPath
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from devroom_telegram_collections import CollectionError, FileCollections, parse_manifest


OWNER = {"epoch": "fixture-owner", "user": 50, "chat": 50}
OTHER = {"epoch": "fixture-owner", "user": 55, "chat": 55}
A = {"project_id": "alpha", "boss_id": "boss-a", "thread_id": "a", "session_id": "session-a",
     "generation": 1}
B = {"project_id": "beta", "boss_id": "boss-b", "thread_id": "b", "session_id": "session-b",
     "generation": 1}
PROJECTS = {"alpha": A, "beta": B}


def allowed(filename):
    return PurePosixPath(filename).suffix.lower() in {".pdf", ".md", ".txt", ".png"}


def attached(record, number, name):
    return {"filename": name, "bytes": 25,
            "sha256": hashlib.sha256(name.encode()).hexdigest(),
            "content_type": "text/plain",
            "relative_path": f'PROJECTS/{record["project_id"]}/events/telegram-incoming/tg-{number}/{name}'}


class FileCollectionTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.path = Path(self.scratch.name) / "gateway.sqlite"
        self.connect()

    def connect(self):
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.collections = FileCollections(self.db, allowed)

    def declare(self, record, update_id, *filenames, owner=OWNER):
        with self.db:
            return self.collections.declare(owner, record, filenames,
                                            declaration_text="\n".join(f"• {name}" for name in filenames),
                                            declaration_update_id=update_id,
                                            declaration_message_id=update_id + 100)

    def reserve(self, name, update_id, *, owner=OWNER, projects=PROJECTS, file_id=None):
        with self.db:
            return self.collections.route_and_reserve(owner, projects, name, update_id, update_id + 100,
                                                      file_unique_id=file_id)

    def finish(self, record, collection_id, update_id, filename, *, caption=None):
        with self.db:
            return self.collections.finish(OWNER, record, collection_id, update_id,
                                           attached(record, update_id, filename), caption=caption)

    def test_manifest_parsing_unicode_order_and_rejection(self):
        text = "• Bàn giao.pdf\n\n2. Café.md\n- ảnh kiểm tra.PNG"
        self.assertEqual(parse_manifest(text, allowed), ["Bàn giao.pdf", "Café.md", "ảnh kiểm tra.PNG"])
        for invalid in ("Bàn giao.pdf\nđọc giúp tôi", "../Bàn giao.pdf", "đường/dẫn.md",
                        "url://file.md", "folder\\file.md", "secret.jpg", ".hidden.md",
                        "foo\u202e.md", "Café.md\nCAFE\u0301.MD"):
            with self.subTest(invalid=invalid):
                self.assertIsNone(parse_manifest(invalid, allowed))

    def test_out_of_order_progress_ready_and_durable_finalization(self):
        state = self.declare(A, 1, "Hướng dẫn.md", "Bàn giao.pdf")
        collection_id = state["collection_id"]
        self.assertEqual((state["received"], state["total"]), (0, 2))
        self.assertEqual(self.reserve("Khác.txt", 2)["status"], "UNEXPECTED")
        self.assertEqual(self.reserve("Bàn giao.pdf", 3, file_id="same_pdf")["status"], "RESERVED")
        self.assertEqual(self.reserve("Bàn giao.pdf", 3, file_id="same_pdf")["status"], "REPLAY")
        self.assertEqual(self.reserve("Bàn giao.pdf", 4, file_id="same_pdf")["status"], "BUSY")
        self.assertEqual(self.collections.ready(OWNER, PROJECTS), [])
        state = self.finish(A, collection_id, 3, "Bàn giao.pdf", caption="  Giữ nguyên & đủ 🧪\n")
        self.assertEqual((state["received"], state["missing"]), (1, ["Hướng dẫn.md"]))
        self.db.close()
        self.connect()
        self.assertEqual(self.reserve("HƯỚNG DẪN.md", 5)["status"], "RESERVED")
        state = self.finish(A, collection_id, 5, "HƯỚNG DẪN.md")
        self.assertEqual((state["received"], state["status"]), (2, "READY"))
        ready, = self.collections.ready(OWNER, PROJECTS)
        self.assertEqual((ready["route"], ready["declaration_update_id"], ready["declaration_message_id"]),
                         (A, 1, 101))
        self.assertEqual([file["filename"] for file in ready["attachments"]], ["HƯỚNG DẪN.md", "Bàn giao.pdf"])
        self.assertEqual([file["telegram_message_id"] for file in ready["attachments"]], [105, 103])
        self.assertEqual(ready["attachments"][1]["caption"], "  Giữ nguyên & đủ 🧪\n")
        self.assertEqual(self.declare(A, 6, "replacement.pdf")["status"], "READY")
        self.assertEqual(self.collections.ready(OWNER, PROJECTS), [ready])
        self.db.execute("BEGIN IMMEDIATE")
        self.assertTrue(self.collections.mark_enqueued(OWNER, A, collection_id, "event"))
        self.db.rollback()
        self.assertEqual(self.collections.ready(OWNER, PROJECTS), [ready])
        with self.db:
            self.assertTrue(self.collections.mark_enqueued(OWNER, A, collection_id, "event"))
            self.assertTrue(self.collections.mark_enqueued(OWNER, A, collection_id, "event"))
            self.assertFalse(self.collections.mark_enqueued(OWNER, A, collection_id, "different-event"))
        self.assertEqual(self.collections.ready(OWNER, PROJECTS), [])
        self.assertEqual(self.declare(A, 6, "replacement.pdf")["status"], "REPLAY")
        self.assertEqual(self.reserve("Bàn giao.pdf", 7, file_id="same_pdf")["status"], "REPLAY")
        self.assertEqual(self.reserve("Bàn giao.pdf", 8, file_id="new_pdf")["status"], "NONE")
        self.assertEqual(self.reserve("Khác.txt", 9, file_id="same_pdf")["status"], "NONE")
        next_collection = self.declare(B, 10, "Bàn giao.pdf")
        self.assertEqual(self.reserve("Bàn giao.pdf", 11, file_id="same_pdf"),
                         {"status": "CHOOSE_PROJECT", "projects": ["beta"]})
        with self.db:
            self.assertEqual(self.collections.choose(OWNER, B), 1)
        self.assertEqual(self.reserve("Bàn giao.pdf", 12, file_id="same_pdf")["collection_id"],
                         next_collection["collection_id"])

    def test_collision_requires_new_selection_and_no_replay_after_restart(self):
        first = self.declare(A, 10, "café.md", "alpha.pdf")
        second = self.declare(B, 11, "CAFÉ.MD", "beta.pdf")
        with self.db:
            self.assertEqual(self.collections.choose(OWNER, B), 0)
        blocked = self.reserve("Cafe\u0301.md", 12)
        self.assertEqual(blocked, {"status": "CHOOSE_PROJECT", "projects": ["alpha", "beta"]})
        self.db.close()
        self.connect()
        self.assertEqual(self.reserve("Cafe\u0301.md", 12)["status"], "REPLAY")
        with self.db:
            self.assertEqual(self.collections.choose(OWNER, A), 1)
        self.db.close()
        self.connect()
        self.assertEqual(self.reserve("Cafe\u0301.md", 12)["status"], "REPLAY")
        reservation = self.reserve("Cafe\u0301.md", 13)
        self.assertEqual(reservation["collection_id"], first["collection_id"])
        self.assertFalse(self.collections.is_reserved(OWNER, B, first["collection_id"], 13))
        self.assertIsNone(self.finish(B, first["collection_id"], 13, "café.md"))
        self.finish(A, first["collection_id"], 13, "Cafe\u0301.md")
        self.assertEqual(self.reserve("CAFÉ.MD", 14)["status"], "CHOOSE_PROJECT")
        with self.db:
            self.assertEqual(self.collections.choose(OWNER, B), 1)
        reservation = self.reserve("CAFÉ.MD", 15)
        self.assertEqual(reservation["collection_id"], second["collection_id"])
        self.assertFalse(self.collections.is_reserved(OTHER, B, second["collection_id"], 15))
        self.assertEqual(self.collections.status(OTHER, PROJECTS), [])

    def test_update_preserves_verified_unchanged_names_and_releases_removed_reservation(self):
        first = self.declare(A, 20, "giữ lại.md", "bỏ đi.txt", "tải dở.pdf")
        collection_id = first["collection_id"]
        self.reserve("giữ lại.md", 21)
        self.finish(A, collection_id, 21, "giữ lại.md")
        self.reserve("bỏ đi.txt", 22)
        self.finish(A, collection_id, 22, "bỏ đi.txt")
        self.reserve("tải dở.pdf", 23)
        state = self.declare(A, 24, "mới.png", "giữ lại.md")
        self.assertEqual((state["collection_id"], state["filenames"], state["received"]),
                         (collection_id, ["mới.png", "giữ lại.md"], 1))
        self.assertFalse(self.collections.is_reserved(OWNER, A, collection_id, 23))
        self.assertIsNone(self.finish(A, collection_id, 23, "tải dở.pdf"))
        self.assertEqual(self.declare(A, 24, "mới.png", "giữ lại.md")["status"], "REPLAY")
        self.assertEqual(self.reserve("bỏ đi.txt", 25)["status"], "UNEXPECTED")
        self.assertEqual(self.reserve("mới.png", 26)["status"], "RESERVED")
        self.finish(A, collection_id, 26, "mới.png")
        ready, = self.collections.ready(OWNER, PROJECTS)
        self.assertEqual([file["update_id"] for file in ready["attachments"]], [26, 21])
        self.assertEqual((ready["declaration_text"], ready["declaration_update_id"]),
                         ("• mới.png\n• giữ lại.md", 24))
        retained = self.db.execute("""
            SELECT state, attachment FROM file_collection_uploads WHERE update_id=22
        """).fetchone()
        self.assertEqual(retained["state"], "VERIFIED")
        self.assertIn("bỏ đi.txt", retained["attachment"])

    def test_removal_of_last_missing_slot_completes_declared_revision(self):
        first = self.declare(A, 30, "report.md", "extra.txt")
        self.reserve("report.md", 31)
        self.finish(A, first["collection_id"], 31, "report.md")
        state = self.declare(A, 32, "report.md")
        self.assertEqual(state["status"], "READY")
        self.assertEqual(self.collections.ready(OWNER, PROJECTS)[0]["declaration_update_id"], 32)

    def test_manifest_change_invalidates_collision_grant_and_needs_fresh_select(self):
        self.declare(A, 35, "identical.md", "alpha.pdf")
        self.declare(B, 36, "identical.md", "beta.pdf")
        self.assertEqual(self.reserve("identical.md", 37)["status"], "CHOOSE_PROJECT")
        with self.db:
            self.assertEqual(self.collections.choose(OWNER, B), 1)
        self.declare(B, 38, "beta.pdf")
        self.assertEqual(self.reserve("identical.md", 39), {"status": "CHOOSE_PROJECT", "projects": ["alpha"]})
        with self.db:
            self.assertEqual(self.collections.choose(OWNER, A), 1)
        self.assertEqual(self.reserve("identical.md", 40)["project_id"], "alpha")

    def test_wrong_path_release_cancellation_and_handoff_retain_data(self):
        state = self.declare(A, 41, "a.md", "b.md")
        collection_id = state["collection_id"]
        self.reserve("a.md", 42)
        with self.db:
            with self.assertRaises(CollectionError):
                self.collections.finish(OWNER, A, collection_id, 42, attached(B, 42, "a.md"))
            self.assertTrue(self.collections.release(OWNER, A, collection_id, 42))
        self.assertEqual(self.reserve("a.md", 42)["status"], "REPLAY")
        self.reserve("a.md", 43)
        self.finish(A, collection_id, 43, "a.md")
        self.reserve("b.md", 44)
        with self.db:
            stopped = self.collections.cancel(OWNER, A)
        self.assertEqual((stopped["status"], stopped["received"]), ("CANCELLED", 1))
        self.assertIsNone(self.finish(A, collection_id, 44, "b.md"))
        self.assertEqual(self.collections.ready(OWNER, PROJECTS), [])

        state = self.declare(A, 45, "orphan.md")
        self.reserve("orphan.md", 46)
        replacement = dict(A, boss_id="boss-c", thread_id="c", generation=2)
        self.assertFalse(self.collections.is_reserved(OWNER, replacement, state["collection_id"], 46))
        moved = dict(PROJECTS, alpha=replacement)
        with self.db:
            self.assertEqual(self.collections.status(OWNER, moved), [])
        self.assertEqual(self.reserve("orphan.md", 47, projects=moved)["status"], "STALE")
        self.assertEqual(self.collections.status(OWNER, moved), [])
        self.assertEqual(self.db.execute("SELECT state FROM file_collections WHERE id=?",
                                         (state["collection_id"],)).fetchone()[0], "STALE")
        self.assertIsNone(self.finish(A, state["collection_id"], 46, "orphan.md"))
        self.assertEqual(self.collections.ready(OWNER, PROJECTS), [])
        self.assertEqual(self.reserve("orphan.md", 48, projects=moved)["status"], "STALE")
        updated = self.declare(replacement, 49, "orphan.md")
        self.assertEqual(self.reserve("orphan.md", 50, projects=moved)["collection_id"],
                         updated["collection_id"])

    def test_owner_epoch_revoke_releases_pending_without_exposing_files(self):
        state = self.declare(A, 50, "a.md", "b.md")
        self.reserve("a.md", 51)
        self.finish(A, state["collection_id"], 51, "a.md")
        self.reserve("b.md", 52)
        with self.db:
            self.collections.revoke(OWNER)
        self.assertFalse(self.collections.is_reserved(OWNER, A, state["collection_id"], 52))
        self.assertEqual(self.collections.status(OWNER, PROJECTS), [])
        renewed = dict(OWNER, epoch="new-owner-epoch")
        self.assertEqual(self.collections.ready(renewed, PROJECTS), [])
        self.assertEqual(self.reserve("a.md", 53, owner=renewed)["status"], "NONE")


if __name__ == "__main__":
    unittest.main()
