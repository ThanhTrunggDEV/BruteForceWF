"""Check Git rules against dummy files in a disposable repository."""

import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(shutil.which("git"), "Git is required for archive tests")
class DistributionPrivacy(unittest.TestCase):
    samples = (
        "wordlists/sample.txt", "captures/private.csv", "personal-backup.txt",
        "foo.potfile.bak", "device.pcapng", "session.hc22000", "console.log",
    )

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        # Do not inherit an index or worktree from a developer's Git hook.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "--template=", "-q")
        for name in (".gitignore", ".gitattributes"):
            shutil.copyfile(Path(__file__).resolve().parents[1] / name, self.root / name)
        for name in (*self.samples, "example.py"):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"synthetic\n")

    def git(self, *args):
        try:
            return subprocess.check_output(
                ["git", *args], cwd=self.root, env=self.env, stderr=subprocess.PIPE, timeout=20
            )
        except subprocess.CalledProcessError as exc:
            self.fail(exc.stderr.decode(errors="replace"))

    def test_new_sensitive_files_are_ignored(self):
        paths = self.git("check-ignore", "--", *self.samples, "example.py").decode().splitlines()
        self.assertEqual(set(paths), set(self.samples))

    def test_even_tracked_samples_are_excluded_from_archive(self):
        self.git("add", "-f", "--", ".gitattributes", *self.samples, "example.py")
        tree = self.git("write-tree").strip().decode()
        data = self.git("archive", "--format=tar", tree)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            self.assertEqual(set(archive.getnames()), {".gitattributes", "example.py"})
