"""Session utils — a session is just a workdir under the workspace. No network."""
import os
import sys
import tempfile
import time
import unittest

from llm_agent import session


class SessionUtilsTest(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()

    def test_workdir_is_stable_and_sanitized(self):
        self.assertEqual(session.workdir(self.ws, "s1"), os.path.join(self.ws, "s1"))
        self.assertTrue(session.workdir(self.ws, "../etc").startswith(os.path.join(self.ws, "---etc")))
        self.assertEqual(session.workdir("", "s1"), "")

    def test_distinct_ids_never_collide(self):
        dirs = {session.workdir(self.ws, s) for s in ("a/b", "a-b", "a b")}
        self.assertEqual(len(dirs), 3)
        self.assertEqual(session.workdir(self.ws, "a-b"), os.path.join(self.ws, "a-b"))

    def test_remove_drops_the_workdir(self):
        d = session.workdir(self.ws, "s1")
        os.makedirs(d)
        session.remove(self.ws, "s1")
        self.assertFalse(os.path.exists(d))

    def test_remove_also_drops_the_transcript(self):
        cwd = session.workdir(self.ws, "s1")
        os.makedirs(cwd)
        hist = os.path.join(self.ws, "projects")
        encoded = session.project_dir_name(cwd)
        os.makedirs(os.path.join(hist, encoded))
        session.remove(self.ws, "s1", history_root=hist)
        self.assertFalse(os.path.exists(cwd))
        self.assertFalse(os.path.exists(os.path.join(hist, encoded)))
        session.remove(self.ws, "s2", history_root=hist)

    @unittest.skipIf(sys.platform == "win32", "symlink creation needs extra privileges on Windows")
    def test_remove_drops_transcript_under_canonicalized_cwd(self):
        # macOS /tmp is a symlink: the CLI encodes the resolved cwd (/private/tmp/...)
        # in projects/, not the path the worker was configured with.
        real = os.path.join(self.ws, "real")
        link = os.path.join(self.ws, "link")
        os.makedirs(real)
        os.symlink(real, link)
        cwd = session.workdir(link, "s3")
        os.makedirs(cwd)
        hist = os.path.join(self.ws, "projects")
        canonical = session.project_dir_name(os.path.realpath(cwd))
        os.makedirs(os.path.join(hist, canonical))
        session.remove(link, "s3", history_root=hist)
        self.assertFalse(os.path.exists(os.path.join(hist, canonical)))

    def test_remove_folds_underscore_like_the_cli(self):
        cwd = session.workdir(self.ws, "team_a")
        os.makedirs(cwd)
        hist = os.path.join(self.ws, "projects")
        os.makedirs(os.path.join(hist, session.project_dir_name(cwd)))
        session.remove(self.ws, "team_a", history_root=hist)
        self.assertFalse(os.path.exists(os.path.join(hist, session.project_dir_name(cwd))))

    def test_reap_drops_only_idle_workdirs(self):
        fresh = session.workdir(self.ws, "fresh")
        stale = session.workdir(self.ws, "stale")
        os.makedirs(fresh)
        os.makedirs(stale)
        old = time.time() - 1000
        os.utime(stale, (old, old))
        self.assertEqual(session.reap_workdirs(self.ws, ttl_seconds=100), 1)
        self.assertTrue(os.path.isdir(fresh))
        self.assertFalse(os.path.isdir(stale))

    def test_reap_never_drops_runtime_dirs(self):
        cfg = os.path.join(self.ws, ".claude")
        os.makedirs(os.path.join(cfg, "projects", "encoded"))
        os.makedirs(os.path.join(self.ws, ".llmagent"))
        old = time.time() - 10_000_000
        os.utime(cfg, (old, old))
        os.utime(os.path.join(self.ws, ".llmagent"), (old, old))
        self.assertEqual(session.reap_workdirs(self.ws, ttl_seconds=100), 0)
        self.assertTrue(os.path.isdir(os.path.join(cfg, "projects", "encoded")))

    def test_reap_disabled_when_ttl_zero(self):
        d = session.workdir(self.ws, "s")
        os.makedirs(d)
        os.utime(d, (0, 0))
        self.assertEqual(session.reap_workdirs(self.ws, ttl_seconds=0), 0)


if __name__ == "__main__":
    unittest.main()
