"""Tests use only synthetic data, temporary files and mocked system calls."""

import io
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import audit
import crack
import privacy
import ui


class PrivateFiles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_private_defaults_and_no_overwrite(self):
        folder = self.root / "private"
        privacy.ensure_private_dir(folder)
        path = folder / "sample.txt"
        privacy.write_private_text(path, "original\n")
        privacy.ensure_private_dir(folder)
        privacy.check_private_file(path)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            privacy.write_private_text(path, "replacement")
        self.assertEqual(path.read_bytes(), b"original\n")

    def test_reject_hardlink_without_changing_original(self):
        path = self.root / "original"
        privacy.write_private_text(path, "unchanged")
        alias = self.root / "alias"
        os.link(path, alias)
        with self.assertRaises(PermissionError):
            privacy.check_private_file(alias)
        self.assertEqual(path.read_text(), "unchanged")

    def test_reject_symlinks_and_windows_junctions(self):
        for mode, attrs in [(stat.S_IFLNK, 0), (stat.S_IFDIR, stat.FILE_ATTRIBUTE_REPARSE_POINT)]:
            with self.subTest(mode=mode):
                path = Mock()
                path.lstat.return_value = SimpleNamespace(st_mode=mode, st_file_attributes=attrs)
                with self.assertRaises(PermissionError):
                    privacy.ensure_private_dir(path)
                path.chmod.assert_not_called()

    def test_foreign_or_shared_directory_is_never_repaired_as_root(self):
        for uid, mode in [(501, 0o700), (0, 0o755)]:
            with self.subTest(uid=uid, mode=mode), patch.object(privacy, "os") as system:
                system.name = "posix"
                system.geteuid.return_value = 0
                path = Mock()
                path.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=uid)
                with self.assertRaises(PermissionError):
                    privacy.ensure_private_dir(path)
                system.chown.assert_not_called()
                system.chmod.assert_not_called()


class DisplayPrivacy(unittest.TestCase):
    def check_summary(self, rich):
        stream = io.StringIO()
        console = ui.Console(file=stream, color_system=None, width=100) if rich else None
        secret = "PRIVATE_SAMPLE"
        with patch.object(ui, "console", console), redirect_stdout(stream), redirect_stderr(stream):
            crack.print_results({"PRIVATE_ID": secret}, ["PRIVATE_ID", "SECOND_ID"])
        self.assertIn("1/2", stream.getvalue())
        self.assertNotIn("PRIVATE", stream.getvalue())

    def test_plain_summary(self):
        self.check_summary(False)

    @unittest.skipUnless(ui.HAVE_RICH, "Rich is optional")
    def test_rich_summary(self):
        self.check_summary(True)


class CleanupScope(unittest.TestCase):
    def test_never_changes_another_interface(self):
        for interfaces, protected in [
            ({"other": "monitor"}, set()),
            ({"base": "monitor", "other": "monitor"}, {"base"}),
            ({"base": "managed", "other": "monitor"}, set()),
        ]:
            with self.subTest(interfaces=interfaces), patch.object(audit, "list_ifaces", return_value=interfaces), \
                    patch.object(audit.subprocess, "run") as run, patch.object(ui, "warn"):
                audit.restore_iface("base", protected)
                run.assert_not_called()

    def test_cleanup_cannot_delete_an_interface(self):
        with patch.object(audit, "list_ifaces", return_value={"base": "monitor", "other": "monitor"}), \
                patch.object(audit.subprocess, "run") as run, patch.object(ui, "info"):
            audit.restore_iface("base")
        for call in run.call_args_list:
            args = call.args[0]
            self.assertNotIn("del", args)
            self.assertNotIn("other", args)
            self.assertIn("base", args)


if __name__ == "__main__":
    unittest.main()
