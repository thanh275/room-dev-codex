"""Offline fixtures for Telegram artifact validation and notice pinning."""

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import devroom as controller
from devroom_boss import BossRegistry
from devroom_telegram_report import (
    AttachmentError, attachment_document, owner_document_limit, prepare_attachments,
    release_attachment, store_owner_document,
)

THREAD_A = "aaaa0000-0000-4000-8000-000000000001"
THREAD_B = "bbbb0000-0000-4000-8000-000000000002"
THREAD_C = "cccc0000-0000-4000-8000-000000000003"
NOTICE = "01" * 16
REPORT = "# Bàn giao\n\n- Regression 389/389\n- PARTIAL · G1 còn chờ.\n".encode()


def archive_bytes(entries, *, compression=zipfile.ZIP_DEFLATED):
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w", compression=compression) as archive:
        for name, contents in entries:
            archive.writestr(name, contents)
    return result.getvalue()


def png_bytes(metadata=None):
    chunks = [(
        b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0),
    ), (b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))]
    if metadata is not None:
        chunks.append((b"zTXt", b"Comment\0\0" + zlib.compress(metadata)))
    chunks.append((b"IEND", b""))
    return b"\x89PNG\r\n\x1a\n" + b"".join(
        struct.pack(">I", len(content)) + kind + content + struct.pack(">I", zlib.crc32(kind + content))
        for kind, content in chunks
    )


def pdf_bytes(content):
    compressed = zlib.compress(content)
    return (b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(compressed)).encode()
            + b" /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\nendobj\n%%EOF\n")


class TelegramArtifactTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.registry = BossRegistry(self.root)
        self.a = self.claim(THREAD_A, "alpha")
        self.b = self.claim(THREAD_B, "beta")
        self.project = self.a["project_id"]
        self.reports = Path(self.a["checkpoint"]).parent / "reports"
        self.reports.mkdir()
        call = mock.patch("export_handover._scan_staged_files")
        self.scanner = call.start()
        self.addCleanup(call.stop)

    def claim(self, thread, name):
        source = self.root / name
        source.mkdir()
        return self.registry.claim(thread, source)

    def allowlist(self, paths, descriptions=None):
        value = {"schema_version": 1, "paths": list(paths)}
        if descriptions:
            value["descriptions"] = descriptions
        (self.reports / "telegram-allowlist.json").write_text(json.dumps(value), encoding="utf-8")

    def command(self, *arguments):
        output = io.StringIO()
        with (mock.patch.object(controller, "ROOT", self.root),
              mock.patch.dict(os.environ, {"CODEX_HOME": str(self.root / "config/codex/boss"),
                                           "CODEX_THREAD_ID": THREAD_A}),
              redirect_stdout(output)):
            self.assertEqual(controller.main(["boss", *arguments]), 0)
        return json.loads(output.getvalue())

    def prepare(self, paths):
        return prepare_attachments(self.root, self.project, NOTICE, paths)

    def test_cli_pins_ordered_real_files_once_before_publish(self):
        archive = archive_bytes([("report.md", REPORT), ("cleanup.json", b'{"cleanup":"verified"}')])
        sources = {
            "report.md": REPORT,
            "report.zip": archive,
            "report.zip.sha256": (hashlib.sha256(archive).hexdigest() + "  report.zip\n").encode(),
            "cleanup.json": b'{"cleanup":"verified"}',
            "preview.pdf": pdf_bytes(b"BT (BOSS PARTIAL) Tj ET"),
            "preview.png": png_bytes(),
        }
        for filename, contents in sources.items():
            (self.reports / filename).write_bytes(contents)
        self.allowlist([*sources, "missing.md"], {"report.md": "Báo cáo bàn giao dự án"})
        order = ["report.md", "missing.md", *list(sources)[1:]]
        flags = [part for filename in order for part in ("--attachment", filename)]
        result = self.command("notify", "BOSS_FINAL", "handover", "Bàn giao PARTIAL", *flags)
        self.assertEqual(len(result["attachments"]), len(order))
        notice_path = self.registry.notices(self.project) / (result["event_id"] + ".json")
        event = json.loads(notice_path.read_text())
        self.assertEqual(event["summary"], "Bàn giao PARTIAL")
        self.assertEqual(event["attachments"], result["attachments"])
        self.assertEqual(event["attachments"][0]["description"], "Báo cáo bàn giao dự án")
        self.assertEqual([item["filename"] for item in event["attachments"]], order)
        for index, item in enumerate(event["attachments"], 1):
            with self.subTest(item=item["filename"]):
                self.assertEqual((item["notice_id"], item["order"]), (result["event_id"], index))
                if item["filename"] == "missing.md":
                    self.assertEqual((item["status"], item["reason_code"]), ("REJECTED", "missing"))
                    self.assertNotIn("sha256", item)
                else:
                    path = self.reports / item["filename"]
                    path.write_text("Thay đổi sau khi gửi", encoding="utf-8")
                    filename, contents = attachment_document(self.root, self.project, item)
                    self.assertEqual(contents, sources[filename])
                    self.assertEqual(item["bytes"], len(contents))
                    self.assertEqual(item["sha256"], hashlib.sha256(contents).hexdigest())
        replay = self.command("notify", "BOSS_FINAL", "handover", "Bàn giao PARTIAL", *flags)
        self.assertEqual(result, replay)
        self.assertEqual(self.scanner.call_count, 6)
        item = event["attachments"][0]
        with self.assertRaises(AttachmentError):
            attachment_document(self.root, self.b["project_id"], item)
        release_attachment(self.root, self.project, item)
        release_attachment(self.root, self.project, item)
        with self.assertRaises(AttachmentError):
            attachment_document(self.root, self.project, item)

    def test_attachment_path_secret_limit_and_missing_are_independent(self):
        self.allowlist(["valid.md", "oversize.md", "secret.md", "missing.md", "link.md",
                        "sub/report.md", "hardlink.md"])
        (self.reports / "valid.md").write_bytes(b"# Verified")
        (self.reports / "oversize.md").write_bytes(b"x" * 257)
        (self.reports / "secret.md").write_bytes(b"# " + b"sk-" + b"a" * 28)
        outside = self.root / "outside.md"
        outside.write_text("ignored")
        (self.reports / "link.md").symlink_to(outside)
        (self.reports / "sub").symlink_to(self.root, target_is_directory=True)
        os.link(outside, self.reports / "hardlink.md")
        with mock.patch.dict(os.environ, {"TELEGRAM_ATTACHMENT_MAX_BYTES": "256"}):
            results = self.prepare(["../outside.md", str(outside), "valid.md", "oversize.md",
                                    "secret.md", "missing.md", "link.md", "sub/report.md",
                                    "outside.md", "hardlink.md", "valid.md"])
        self.assertEqual([result.get("reason_code") for result in results],
                         ["path", "path", None, "size", "secret", "missing", "path", "path",
                          "allowlist", "path", "duplicate"])
        self.assertEqual(results[3]["bytes"], 257)
        for result in results:
            self.assertNotIn(str(self.root), json.dumps(result))
            self.assertNotIn("sk-" + "a" * 28, json.dumps(result))
        self.assertEqual(attachment_document(self.root, self.project, results[2]), ("valid.md", b"# Verified"))

    def test_zip_rejects_traversal_source_private_members_and_expansion(self):
        symlink = zipfile.ZipInfo("link.md")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        bad_members = {
            "traversal.zip": [("../escape.md", REPORT)],
            "absolute.zip": [("/absolute.md", REPORT)],
            "symlink.zip": [(symlink, b"elsewhere.md")],
            "raw.zip": [("sessions/report.md", REPORT)],
            "source.zip": [("script.py", b"print('source')")],
            "collision.zip": [("Report.md", REPORT), ("report.md", REPORT)],
            "nested.zip": [("another.zip", archive_bytes([("report.md", REPORT)]))],
            "expands.zip": [("large.md", b"Z" * 2_000_000)],
            "secret.zip": [("report.md", b"sk-" + b"b" * 24)],
        }
        self.allowlist([*bad_members, "size-mismatch.zip"])
        for filename, entries in bad_members.items():
            (self.reports / filename).write_bytes(archive_bytes(entries))
        lied = bytearray(archive_bytes([("report.md", REPORT)]))
        central = lied.index(b"PK\x01\x02")
        struct.pack_into("<I", lied, central + 24, 4)
        (self.reports / "size-mismatch.zip").write_bytes(lied)
        result = self.prepare(["size-mismatch.zip", *bad_members])
        self.assertTrue(all(entry["status"] == "REJECTED" for entry in result))
        self.assertEqual(result[-1]["reason_code"], "secret")
        self.scanner.assert_not_called()

    def test_scan_checks_pdf_png_and_expanded_archive_bytes(self):
        pdf = pdf_bytes(b"BT (secret scanner sentinel) Tj ET")
        png = png_bytes(b"secret scanner sentinel")
        archive = archive_bytes([("report.md", REPORT), ("fixture.pdf", pdf), ("fixture.png", png)])
        self.allowlist(["mixed.zip", "bad.pdf", "bad.png"])
        (self.reports / "mixed.zip").write_bytes(archive)
        (self.reports / "bad.pdf").write_bytes(pdf_bytes(b"/Jav#61Script"))
        (self.reports / "bad.png").write_bytes(png_bytes(b"sk-" + b"c" * 18))
        inspected = []

        def scan(root, paths):
            self.assertEqual(root, self.root)
            inspected.extend(path.read_bytes() for path in paths)

        self.scanner.side_effect = scan
        result = self.prepare(["mixed.zip", "bad.pdf", "bad.png"])
        self.assertEqual([item["status"] for item in result], ["READY", "REJECTED", "REJECTED"])
        self.assertIn(REPORT, inspected)
        self.assertIn(b"BT (secret scanner sentinel) Tj ET", inspected)
        self.assertIn(b"secret scanner sentinel", inspected)
        self.assertEqual(result[1]["reason_code"], "content")
        self.assertEqual(result[2]["reason_code"], "secret")

    def test_owner_document_is_safely_stored_once(self):
        png = png_bytes()
        file = store_owner_document(self.root, self.project, 42, "ảnh kiểm thử.png", png)
        path = self.root / file["relative_path"]
        self.assertEqual((path.read_bytes(), stat.S_IMODE(path.stat().st_mode)), (png, 0o600))
        self.assertEqual(store_owner_document(self.root, self.project, 42, file["filename"], png), file)
        self.assertEqual(file["sha256"], hashlib.sha256(png).hexdigest())
        with self.assertRaises(AttachmentError):
            store_owner_document(self.root, self.project, 43, "../escape.png", png)
        with self.assertRaises(AttachmentError):
            store_owner_document(self.root, self.project, 42, file["filename"], png_bytes(b"changed"))
        with mock.patch.dict(os.environ, {"TELEGRAM_ATTACHMENT_MAX_BYTES": "40000000"}):
            self.assertEqual(owner_document_limit(), 20_000_000)

    def test_handoff_allows_v4_null_native_wake_candidate(self):
        (self.registry.directory / "native-wake.json").write_text(json.dumps({
            "schema_version": 1,
            "projects": {self.project: {"candidate": None}},
        }), encoding="utf-8")
        updated = self.registry.handoff(self.a, THREAD_C)
        self.assertEqual(updated["thread_id"], THREAD_C)

    def test_handoff_requires_exact_native_wake_ack(self):
        event = self.registry.enqueue_owner(
            self.a, update_key="9001:50", text="Tiếp tục công việc",
            original_text=" /resume ",
        )
        self.assertEqual(event["original_text"], " /resume ")
        self.registry.deliver(self.a, event)
        self.registry.inbox(self.project).acknowledge(
            event["event_id"], "ACCEPTED",
            details={"thread_id": THREAD_A, "boss_id": self.a["boss_id"]},
        )
        (self.registry.directory / "native-wake.json").write_text(json.dumps({
            "schema_version": 1,
            "projects": {
                self.project: {
                    "candidate": {"event_id": event["event_id"], "route": "instruction"}
                }
            },
        }), encoding="utf-8")
        updated = self.registry.handoff(self.a, THREAD_C)
        self.assertEqual(updated["thread_id"], THREAD_C)


if __name__ == "__main__":
    unittest.main()
