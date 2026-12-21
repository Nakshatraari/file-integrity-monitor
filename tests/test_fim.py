import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import fim

KEY = "test-key-that-is-long-enough-0123456789"


class FimTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.dir = os.path.join(self.root, "watched")
        os.makedirs(os.path.join(self.dir, "sub"))
        self._write("a.txt", "hello")
        self._write("sub/b.txt", "world")
        self.baseline = os.path.join(self.root, "baseline.json")
        # Isolate from any real key in the developer's environment.
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(fim.DEFAULT_KEY_ENV, None)

    def _write(self, rel, text):
        path = os.path.join(self.dir, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def run_cli(self, argv, env=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env or {}, clear=False):
            if not env or fim.DEFAULT_KEY_ENV not in env:
                os.environ.pop(fim.DEFAULT_KEY_ENV, None)
            with redirect_stdout(out), redirect_stderr(err):
                code = fim.main(argv)
        return code, out.getvalue(), err.getvalue()


class TestScanAndDiff(FimTestCase):
    def test_scan_finds_nested_files(self):
        hashes = fim.scan(self.dir)
        self.assertEqual(set(hashes), {"a.txt", "sub/b.txt"})
        self.assertEqual(len(hashes["a.txt"]), 64)  # SHA-256 hex length

    def test_diff_detects_all_change_kinds(self):
        baseline = fim.scan(self.dir)
        self._write("a.txt", "changed")
        self._write("c.txt", "new")
        os.remove(os.path.join(self.dir, "sub", "b.txt"))
        changes = fim.diff(baseline, fim.scan(self.dir))
        self.assertEqual(changes["modified"], ["a.txt"])
        self.assertEqual(changes["added"], ["c.txt"])
        self.assertEqual(changes["deleted"], ["sub/b.txt"])

    def test_no_changes_and_default_ignores(self):
        baseline = fim.scan(self.dir)
        self._write("junk.pyc", "bytecode")
        self._write("__pycache__/x.txt", "cache")
        changes = fim.diff(baseline, fim.scan(self.dir))
        self.assertEqual(changes, {"added": [], "deleted": [], "modified": []})

    def test_mtime_only_touch_is_not_modified(self):
        code, _, _ = self.run_cli(["baseline", self.dir, self.baseline])
        self.assertEqual(code, 0)
        path = os.path.join(self.dir, "a.txt")
        st = os.stat(path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
        code, out, _ = self.run_cli(["verify", self.dir, self.baseline, "--no-cache"])
        self.assertEqual(code, 0, out)

    def test_rename_is_delete_plus_add(self):
        baseline = fim.scan(self.dir)
        os.rename(os.path.join(self.dir, "a.txt"), os.path.join(self.dir, "renamed.txt"))
        changes = fim.diff(baseline, fim.scan(self.dir))
        self.assertEqual(changes["deleted"], ["a.txt"])
        self.assertEqual(changes["added"], ["renamed.txt"])
        self.assertEqual(changes["modified"], [])


class TestCliRoundTrip(FimTestCase):
    def test_exit_codes_clean_then_tampered(self):
        code, out, _ = self.run_cli(["baseline", self.dir, self.baseline])
        self.assertEqual(code, 0)
        self.assertIn("2 files", out)
        code, out, _ = self.run_cli(["verify", self.dir, self.baseline])
        self.assertEqual(code, 0)
        self.assertIn("OK", out)
        self._write("a.txt", "tampered")
        code, out, _ = self.run_cli(["verify", self.dir, self.baseline])
        self.assertEqual(code, 1)
        self.assertIn("MODIFIED a.txt", out)

    def test_baseline_inside_watched_dir_does_not_self_report(self):
        inside = os.path.join(self.dir, "baseline.json")
        self.assertEqual(self.run_cli(["baseline", self.dir, inside])[0], 0)
        self.assertEqual(self.run_cli(["verify", self.dir, inside])[0], 0)

    def test_missing_baseline_and_bad_directory_are_exit_2(self):
        self.assertEqual(self.run_cli(["verify", self.dir, self.baseline])[0], 2)
        self.assertEqual(
            self.run_cli(["verify", os.path.join(self.root, "nope"), self.baseline])[0], 2
        )

    def test_corrupt_baseline_is_exit_2(self):
        with open(self.baseline, "w") as fh:
            fh.write("{not json")
        code, _, err = self.run_cli(["verify", self.dir, self.baseline])
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)

    def test_legacy_v1_baseline_still_verifies(self):
        with open(self.baseline, "w") as fh:
            json.dump(fim.scan(self.dir), fh)
        self.assertEqual(self.run_cli(["verify", self.dir, self.baseline])[0], 0)
        self._write("a.txt", "tampered!")
        self.assertEqual(self.run_cli(["verify", self.dir, self.baseline])[0], 1)

    def test_quiet_and_verbose_modes(self):
        self.run_cli(["baseline", self.dir, self.baseline])
        code, out, _ = self.run_cli(["verify", self.dir, self.baseline, "--quiet"])
        self.assertEqual((code, out), (0, ""))
        code, _, err = self.run_cli(["verify", self.dir, self.baseline, "--verbose"])
        self.assertEqual(code, 0)
        self.assertIn("cache hits", err)

    def test_json_report_is_machine_readable(self):
        self.run_cli(["baseline", self.dir, self.baseline])
        self._write("a.txt", "tampered")
        self._write("new.txt", "added")
        code, out, _ = self.run_cli(["verify", self.dir, self.baseline, "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["status"], "changes")
        self.assertEqual(report["changes"]["modified"], ["a.txt"])
        self.assertEqual(report["changes"]["added"], ["new.txt"])
        self.assertEqual(report["summary"]["total_changes"], 2)
        self.assertEqual(report["signature"], {"present": False, "verified": False})


class TestSigning(FimTestCase):
    def sign_baseline(self, env=None):
        code, _, err = self.run_cli(
            ["baseline", self.dir, self.baseline, "--sign"],
            env=env or {fim.DEFAULT_KEY_ENV: KEY},
        )
        self.assertEqual(code, 0, err)

    def test_signed_baseline_verifies_with_key(self):
        self.sign_baseline()
        code, out, _ = self.run_cli(
            ["verify", self.dir, self.baseline, "--require-signature", "--json"],
            env={fim.DEFAULT_KEY_ENV: KEY},
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["signature"], {"present": True, "verified": True})

    def test_tampered_baseline_entries_fail_closed(self):
        self.sign_baseline()
        # Attacker modifies a file AND rewrites its hash in the baseline.
        self._write("a.txt", "evil")
        with open(self.baseline) as fh:
            doc = json.load(fh)
        doc["entries"]["a.txt"]["sha256"] = fim.hash_file(os.path.join(self.dir, "a.txt"))
        with open(self.baseline, "w") as fh:
            json.dump(doc, fh)
        code, out, err = self.run_cli(
            ["verify", self.dir, self.baseline, "--require-signature"],
            env={fim.DEFAULT_KEY_ENV: KEY},
        )
        self.assertEqual(code, 2)
        self.assertIn("INVALID", err)
        self.assertNotIn("OK", out)

    def test_stripped_signature_fails_when_required(self):
        self.sign_baseline()
        with open(self.baseline) as fh:
            doc = json.load(fh)
        del doc["signature"]
        with open(self.baseline, "w") as fh:
            json.dump(doc, fh)
        code, _, err = self.run_cli(
            ["verify", self.dir, self.baseline, "--require-signature"],
            env={fim.DEFAULT_KEY_ENV: KEY},
        )
        self.assertEqual(code, 2)
        self.assertIn("no signature", err)

    def test_wrong_key_fails_closed(self):
        self.sign_baseline()
        code, _, _ = self.run_cli(
            ["verify", self.dir, self.baseline, "--require-signature"],
            env={fim.DEFAULT_KEY_ENV: "wrong-key-that-is-also-long-enough"},
        )
        self.assertEqual(code, 2)

    def test_sign_without_key_is_an_error_not_silent_unsigned(self):
        code, _, err = self.run_cli(["baseline", self.dir, self.baseline, "--sign"])
        self.assertEqual(code, 2)
        self.assertIn("no key found", err)
        self.assertFalse(os.path.exists(self.baseline))

    def test_key_from_file_and_keygen(self):
        keyfile = os.path.join(self.root, "fim.key")
        code, _, _ = self.run_cli(["keygen", keyfile])
        self.assertEqual(code, 0)
        if os.name == "posix":
            self.assertEqual(os.stat(keyfile).st_mode & 0o777, 0o600)
        # Refuses to overwrite without --force.
        self.assertEqual(self.run_cli(["keygen", keyfile])[0], 2)
        code, _, err = self.run_cli(
            ["baseline", self.dir, self.baseline, "--sign", "--key-file", keyfile]
        )
        self.assertEqual(code, 0, err)
        code, _, _ = self.run_cli(
            ["verify", self.dir, self.baseline, "--key-file", keyfile]
        )
        self.assertEqual(code, 0)

    def test_explicit_key_implies_signature_required(self):
        # Unsigned baseline + explicit --key-file on verify => fail closed.
        self.run_cli(["baseline", self.dir, self.baseline])
        keyfile = os.path.join(self.root, "fim.key")
        self.run_cli(["keygen", keyfile])
        code, _, _ = self.run_cli(
            ["verify", self.dir, self.baseline, "--key-file", keyfile]
        )
        self.assertEqual(code, 2)


class TestCache(FimTestCase):
    def test_second_verify_uses_cache(self):
        self.run_cli(["baseline", self.dir, self.baseline])
        self.assertTrue(os.path.exists(fim.cache_path_for(self.baseline)))
        code, out, _ = self.run_cli(["verify", self.dir, self.baseline, "--json"])
        self.assertEqual(code, 0)
        summary = json.loads(out)["summary"]
        self.assertEqual(summary["cache_hits"], 2)
        self.assertEqual(summary["hashed"], 0)

    def test_cache_tradeoff_documented_behavior(self):
        """A same-size edit with the mtime restored is missed WITH the cache
        and caught with --no-cache. This is the documented trade-off."""
        self.run_cli(["baseline", self.dir, self.baseline])
        path = os.path.join(self.dir, "a.txt")
        st = os.stat(path)
        self._write("a.txt", "HELLO")  # same size as "hello"
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        code, _, _ = self.run_cli(["verify", self.dir, self.baseline])
        self.assertEqual(code, 0)  # cache hit: known limitation
        code, out, _ = self.run_cli(["verify", self.dir, self.baseline, "--no-cache"])
        self.assertEqual(code, 1)
        self.assertIn("MODIFIED a.txt", out)

    def test_tampered_signed_cache_is_ignored(self):
        env = {fim.DEFAULT_KEY_ENV: KEY}
        self.run_cli(["baseline", self.dir, self.baseline, "--sign"], env=env)
        cache_file = fim.cache_path_for(self.baseline)
        with open(cache_file) as fh:
            cache = json.load(fh)
        cache["entries"]["a.txt"]["sha256"] = "0" * 64  # poison attempt
        with open(cache_file, "w") as fh:
            json.dump(cache, fh)
        code, out, err = self.run_cli(
            ["verify", self.dir, self.baseline, "--require-signature", "--json"], env=env
        )
        self.assertEqual(code, 0, err)  # rehashed instead of trusting poison
        self.assertIn("ignoring cache", err)
        self.assertEqual(json.loads(out)["summary"]["hashed"], 2)


class TestSymlinks(FimTestCase):
    def setUp(self):
        super().setUp()
        self.target = self._write("real.txt", "real content")
        try:
            os.symlink("real.txt", os.path.join(self.dir, "link.txt"))
            os.symlink("missing-target", os.path.join(self.dir, "broken.txt"))
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported here")

    def test_record_policy_detects_retarget(self):
        result = fim.scan_detailed(self.dir, symlink_policy="record")
        self.assertEqual(result.entries["link.txt"]["type"], "symlink")
        self.assertEqual(result.entries["link.txt"]["target"], "real.txt")
        self.assertEqual(result.entries["broken.txt"]["target"], "missing-target")
        self.assertEqual(result.errors, [])
        os.remove(os.path.join(self.dir, "link.txt"))
        os.symlink("sub/b.txt", os.path.join(self.dir, "link.txt"))
        current = fim.scan_detailed(self.dir, symlink_policy="record")
        self.assertEqual(fim.diff_entries(result.entries, current.entries)["modified"],
                         ["link.txt"])

    def test_skip_policy(self):
        result = fim.scan_detailed(self.dir, symlink_policy="skip")
        self.assertNotIn("link.txt", result.entries)
        self.assertEqual(result.skipped_symlinks, 2)

    def test_follow_policy_hashes_target_and_reports_broken(self):
        result = fim.scan_detailed(self.dir, symlink_policy="follow")
        self.assertEqual(result.entries["link.txt"]["sha256"],
                         result.entries["real.txt"]["sha256"])
        self.assertEqual([e.kind for e in result.errors], ["broken-symlink"])
        self.assertEqual(result.errors[0].path, "broken.txt")


class TestErrorCollection(FimTestCase):
    def test_unreadable_file_collected_not_crash(self):
        real_hash = fim.hash_file

        def flaky(path, chunk_size=fim.CHUNK_SIZE):
            if path.endswith("a.txt"):
                raise PermissionError(13, "Permission denied", path)
            return real_hash(path, chunk_size)

        with mock.patch.object(fim, "hash_file", flaky):
            result = fim.scan_detailed(self.dir)
        self.assertEqual(set(result.entries), {"sub/b.txt"})
        self.assertEqual(len(result.errors), 1)
        self.assertEqual(result.errors[0].kind, "permission")

    def test_incomplete_verify_is_exit_2_unless_allowed(self):
        self.run_cli(["baseline", self.dir, self.baseline])
        real_hash = fim.hash_file

        def flaky(path, chunk_size=fim.CHUNK_SIZE):
            if path.endswith("a.txt"):
                raise PermissionError(13, "Permission denied", path)
            return real_hash(path, chunk_size)

        with mock.patch.object(fim, "hash_file", flaky):
            code, out, _ = self.run_cli(
                ["verify", self.dir, self.baseline, "--no-cache", "--json"])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["status"], "incomplete")
            code, _, _ = self.run_cli(
                ["verify", self.dir, self.baseline, "--no-cache", "--allow-errors"])
            self.assertEqual(code, 0)

    def test_baseline_refuses_incomplete_scan(self):
        with mock.patch.object(fim, "hash_file", side_effect=PermissionError("nope")):
            code, _, err = self.run_cli(["baseline", self.dir, self.baseline])
        self.assertEqual(code, 2)
        self.assertIn("incomplete baseline", err)
        self.assertFalse(os.path.exists(self.baseline))

    def test_file_changing_mid_scan_is_unstable_error(self):
        real_hash = fim.hash_file
        path = os.path.join(self.dir, "a.txt")

        def mutating(p, chunk_size=fim.CHUNK_SIZE):
            digest = real_hash(p, chunk_size)
            if p == path:
                with open(p, "a") as fh:
                    fh.write("more")  # size changes during scan
            return digest

        with mock.patch.object(fim, "hash_file", mutating):
            result = fim.scan_detailed(self.dir)
        self.assertNotIn("a.txt", result.entries)
        self.assertEqual([e.kind for e in result.errors], ["unstable"])


class TestIgnoreRules(FimTestCase):
    def test_fimignore_file_and_negation(self):
        self._write("debug.log", "log")
        self._write("keep.log", "important")
        self._write("build/out.bin", "binary")
        with open(os.path.join(self.dir, ".fimignore"), "w") as fh:
            fh.write("# comment\n*.log\n!keep.log\nbuild/\n")
        code, _, err = self.run_cli(["baseline", self.dir, self.baseline])
        self.assertEqual(code, 0, err)
        with open(self.baseline) as fh:
            entries = json.load(fh)["entries"]
        self.assertNotIn("debug.log", entries)
        self.assertIn("keep.log", entries)
        self.assertNotIn("build/out.bin", entries)

    def test_cli_ignore_flag(self):
        self._write("skip.me", "x")
        code, _, _ = self.run_cli(
            ["baseline", self.dir, self.baseline, "--ignore", "*.me"])
        self.assertEqual(code, 0)
        with open(self.baseline) as fh:
            self.assertNotIn("skip.me", json.load(fh)["entries"])


class TestParallel(FimTestCase):
    def test_parallel_matches_sequential(self):
        for i in range(12):
            self._write(f"many/file{i:02d}.bin", f"content-{i}" * 500)
        sequential = fim.scan_detailed(self.dir, workers=1)
        parallel = fim.scan_detailed(self.dir, workers=4)
        self.assertEqual(sequential.entries, parallel.entries)
        self.assertEqual(parallel.errors, [])
        self.assertEqual(parallel.hashed, len(parallel.entries))


class TestWatch(FimTestCase):
    def _watch_args(self):
        parser = fim.build_parser()
        return parser.parse_args(
            ["watch", self.dir, self.baseline, "--interval", "0.01", "--no-cache"])

    def test_watch_reports_state_changes_only(self):
        self.run_cli(["baseline", self.dir, self.baseline])
        lines = []
        sleeps = {"n": 0}

        def fake_sleep(_seconds):
            sleeps["n"] += 1
            if sleeps["n"] == 1:
                self._write("a.txt", "tampered during watch")

        code = fim.watch_loop(self._watch_args(), iterations=3,
                              sleep_fn=fake_sleep, emit=lines.append)
        self.assertEqual(code, 1)  # last check saw the change
        self.assertEqual(len(lines), 2)  # initial OK + one change report
        self.assertIn("OK", lines[0])
        self.assertIn("modified a.txt", lines[1])

    def test_watch_ctrl_c_is_clean(self):
        self.run_cli(["baseline", self.dir, self.baseline])
        lines = []

        def interrupting_sleep(_seconds):
            raise KeyboardInterrupt

        code = fim.watch_loop(self._watch_args(), iterations=None,
                              sleep_fn=interrupting_sleep, emit=lines.append)
        self.assertEqual(code, 0)
        self.assertEqual(lines[-1], "Watch stopped.")


if __name__ == "__main__":
    unittest.main()
