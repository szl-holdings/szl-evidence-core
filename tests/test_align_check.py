# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar · ORCID 0009-0001-0110-4173
"""Adversarial tests for align_check (stdlib unittest, no network)."""

import errno
import json
import os
import socket
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from szl_evidence_core import align_check as ac  # noqa: E402


def make_tree(root: Path, files: dict, symlinks: dict | None = None):
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    for rel, target in (symlinks or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.symlink_to(target)


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_manifest_deterministic_and_prefixed(self):
        a = self.root / "a"
        make_tree(a, {"x.txt": "1", "d/y.txt": "2"})
        m1 = ac.build_manifest(a)
        m2 = ac.build_manifest(a)
        self.assertEqual(m1["schema"], ac.MANIFEST_SCHEMA)
        self.assertEqual(m1["files"], m2["files"])
        self.assertEqual(list(m1["files"]), ["d/y.txt", "x.txt"])  # sorted
        m3 = ac.build_manifest(a, prefix="sub")
        self.assertEqual(sorted(m3["files"]), ["sub/d/y.txt", "sub/x.txt"])

    def test_symlink_flagged_not_followed(self):
        a = self.root / "a"
        make_tree(a, {"real.txt": "r"})
        (a / "link.txt").symlink_to("real.txt")
        m = ac.build_manifest(a)
        self.assertNotIn("link.txt", m["files"])
        self.assertEqual(m["symlinks_or_specials"], ["link.txt"])

    def test_existing_special_types_are_reported_without_opening(self):
        a = self.root / "a"
        make_tree(a, {"keep.txt": "same"})
        expected_files = ac.build_manifest(a, prefix="pkg/")["files"]
        special_modes = {
            a / "nested" / "fifo": stat.S_IFIFO,
            a / "socket": stat.S_IFSOCK,
            a / "char": stat.S_IFCHR,
            a / "nested" / "block": stat.S_IFBLK,
        }
        for path in special_modes:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        original_is_file, original_is_dir, original_open = Path.is_file, Path.is_dir, Path.open

        def special_is_file(path, *args, **kwargs):
            if path in special_modes:
                return stat.S_ISREG(special_modes[path])
            return original_is_file(path, *args, **kwargs)

        def special_is_dir(path, *args, **kwargs):
            if path in special_modes:
                return stat.S_ISDIR(special_modes[path])
            return original_is_dir(path, *args, **kwargs)

        def regular_open(path, *args, **kwargs):
            self.assertNotIn(path, special_modes, "special entries must never be opened")
            return original_open(path, *args, **kwargs)

        # Mock public classification contracts independently of pathlib's stat internals.
        with mock.patch.object(Path, "is_file", autospec=True, side_effect=special_is_file), \
                mock.patch.object(Path, "is_dir", autospec=True, side_effect=special_is_dir), \
                mock.patch.object(Path, "open", autospec=True, side_effect=regular_open):
            self.assertTrue(all(path.exists() for path in special_modes))
            manifest = ac.build_manifest(a, prefix="pkg/")

        specials = ["pkg/char", "pkg/nested/block", "pkg/nested/fifo", "pkg/socket"]
        self.assertEqual(manifest["files"], expected_files)
        self.assertEqual(manifest.get("symlinks_or_specials"), specials)
        # Matching special entries and file-set exceptions never make them acceptable.
        report = ac.align_report(manifest, manifest, extra_a_ok=specials, extra_b_ok=specials)
        self.assertFalse(report["aligned"])
        self.assertEqual(report["problems"], [
            f"{side}: symlink or special file refused: {path}"
            for side in ("a", "b") for path in specials
        ])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes are unavailable")
    def test_real_fifo_is_reported_without_opening(self):
        a = self.root / "a"
        make_tree(a, {"keep.txt": "same"})
        clean = ac.build_manifest(a, prefix="pkg")
        fifo = a / "pipe"
        os.mkfifo(fifo)
        original_open = Path.open

        def regular_open(path, *args, **kwargs):
            self.assertNotEqual(path, fifo, "opening a FIFO could block the manifest")
            return original_open(path, *args, **kwargs)

        with mock.patch.object(Path, "open", autospec=True, side_effect=regular_open):
            manifest = ac.build_manifest(a, prefix="pkg")
        self.assertEqual(manifest["files"], clean["files"])
        self.assertEqual(manifest.get("symlinks_or_specials"), ["pkg/pipe"])
        report = ac.align_report(manifest, clean, extra_a_ok=["pkg/pipe"])
        self.assertFalse(report["aligned"])
        self.assertEqual(report["problems"], ["a: symlink or special file refused: pkg/pipe"])

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "Unix sockets are unavailable")
    def test_real_unix_socket_is_reported_without_opening(self):
        a = self.root / "a"
        make_tree(a, {"keep.txt": "same"})
        clean = ac.build_manifest(a)
        socket_path = a / "sock"
        try:
            endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(endpoint.close)
            endpoint.bind(str(socket_path))
        except PermissionError as exc:
            self.skipTest(f"Unix socket creation is denied: {exc}")
        except OSError as exc:
            if exc.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.ENOTSUP):
                self.skipTest(f"Unix sockets are unsupported: {exc}")
            raise
        original_open = Path.open

        def regular_open(path, *args, **kwargs):
            self.assertNotEqual(path, socket_path, "socket entries must never be opened")
            return original_open(path, *args, **kwargs)

        with endpoint, mock.patch.object(Path, "open", autospec=True, side_effect=regular_open):
            manifest = ac.build_manifest(a)
        self.assertEqual(manifest["files"], clean["files"])
        self.assertEqual(manifest.get("symlinks_or_specials"), ["sock"])
        report = ac.align_report(manifest, clean)
        self.assertFalse(report["aligned"])
        self.assertEqual(report["problems"], ["a: symlink or special file refused: sock"])

    def test_align_clean_and_prefix_join(self):
        a, b = self.root / "a", self.root / "b"
        make_tree(a, {"README.md": "same", "src/x.py": "1"})
        make_tree(b, {"README.md": "same", "src/x.py": "1"})
        ma = ac.build_manifest(a)
        mb = ac.build_manifest(b)
        self.assertEqual(ac.align_manifests(ma, mb), [])
        # subtree-vs-whole with prefix must still align
        ma_sub = ac.build_manifest(a, prefix="pkg")
        mb_sub = ac.build_manifest(b, prefix="pkg")
        self.assertEqual(ac.align_manifests(ma_sub, mb_sub), [])
        self.assertIn("pkg/src/x.py", ma_sub["files"])

    def test_align_catches_digest_mismatch_and_missing_and_extra(self):
        a, b = self.root / "a", self.root / "b"
        make_tree(a, {"f.txt": "v1", "g.txt": "same", "a_only.txt": "x"})
        make_tree(b, {"f.txt": "v2", "g.txt": "same", "b_only.txt": "y"})
        problems = ac.align_manifests(ac.build_manifest(a), ac.build_manifest(b))
        self.assertEqual(len(problems), 3)
        self.assertTrue(any(p.startswith("digest mismatch: f.txt") for p in problems))
        self.assertIn("only in a: a_only.txt", problems)
        self.assertIn("only in b: b_only.txt", problems)

    def test_Excused_paths_still_digest_checked(self):
        a, b = self.root / "a", self.root / "b"
        make_tree(a, {"keep.txt": "1", "gen_a.txt": "one"})
        make_tree(b, {"keep.txt": "1", "gen_b.txt": "two"})
        problems = ac.align_manifests(
            ac.build_manifest(a), ac.build_manifest(b),
            extra_a_ok=["gen_a.txt"], extra_b_ok=["gen_b.txt"])
        self.assertEqual(problems, [])
        # excused but present on both sides with different bytes -> still bites
        make_tree(a, {"gen_a.txt": "CHANGED-TO-MATCH"})
        make_tree(b, {"gen_a.txt": "different"})
        problems2 = ac.align_manifests(
            ac.build_manifest(a), ac.build_manifest(b),
            extra_a_ok=["gen_a.txt"], extra_b_ok=["gen_b.txt", "gen_a.txt"])
        self.assertTrue(any("digest mismatch: gen_a.txt" in p for p in problems2))

    def test_align_symlink_on_one_side_is_a_problem(self):
        a, b = self.root / "a", self.root / "b"
        make_tree(a, {"f.txt": "1"})
        make_tree(b, {"f.txt": "1"}, symlinks={"z.txt": "f.txt"})
        problems = ac.align_manifests(ac.build_manifest(a), ac.build_manifest(b))
        self.assertTrue(any("symlink" in p for p in problems))

    def test_align_report_carries_manifest_digests(self):
        a, b = self.root / "a", self.root / "b"
        make_tree(a, {"f.txt": "1"})
        make_tree(b, {"f.txt": "1"})
        report = ac.align_report(ac.build_manifest(a), ac.build_manifest(b), name_a="gh", name_b="hf")
        self.assertTrue(report["aligned"])
        self.assertTrue(report["manifest_digest_a"].startswith("sha256:"))
        self.assertEqual(report["name_a"], "gh")


class CardLintTests(unittest.TestCase):
    def test_fine_tune_card_ok(self):
        card = "---\nlicense: apache-2.0\nbase_model: Qwen/Qwen2.5-1.5B-Instruct\ntags:\n  - qlora\n---\n# hi\n"
        lint = ac.lint_model_card(card)
        self.assertTrue(lint["ok"], lint)
        self.assertEqual(lint["findings"], [])

    def test_missing_license_is_finding(self):
        card = "---\nbase_model: Qwen/Qwen2.5-1.5B-Instruct\n---\n"
        lint = ac.lint_model_card(card)
        self.assertFalse(lint["ok"])
        self.assertEqual(lint["findings"], ["required key missing: license"])

    def test_lora_tag_without_base_model_is_finding(self):
        card = "---\nlicense: apache-2.0\ntags: adafruits lora\n---\n"
        lint = ac.lint_model_card(card)
        self.assertFalse(lint["ok"])
        self.assertTrue(any("base_model" in f for f in lint["findings"]))

    def test_no_front_matter_is_finding_not_pass(self):
        lint = ac.lint_model_card("# just markdown\n")
        self.assertFalse(lint["ok"])
        self.assertEqual(lint["findings"], ["no YAML front matter at top of card"])


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_cli_align_exit_codes(self):
        a, b = self.root / "a", self.root / "b"
        make_tree(a, {"f.txt": "1"})
        make_tree(b, {"f.txt": "1"})
        ma_path, mb_path = self.root / "ma.json", self.root / "mb.json"
        for d, out in ((a, ma_path), (b, mb_path)):
            rc = ac.main(["manifest", str(d), "--out", str(out)])
            self.assertEqual(rc, 0)
        report_path = self.root / "report.json"
        rc = ac.main(["align", str(ma_path), str(mb_path), "--out", str(report_path)])
        self.assertEqual(rc, 0)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["aligned"])
        # tamper one side -> exit 1 + problem recorded
        make_tree(b, {"f.txt": "different"})
        ac.main(["manifest", str(b), "--out", str(mb_path)])
        rc = ac.main(["align", str(ma_path), str(mb_path), "--out", str(report_path)])
        self.assertEqual(rc, 1)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertFalse(report["aligned"])
        self.assertTrue(any(p.startswith("digest mismatch: f.txt") for p in report["problems"]))

    def test_cli_lint_card_exit_codes(self):
        good = self.root / "good.md"
        good.write_text("---\nlicense: apache-2.0\n---\n# t\n", encoding="utf-8")
        self.assertEqual(ac.main(["lint-card", str(good)]), 0)
        bad = self.root / "bad.md"
        bad.write_text("# no front matter\n", encoding="utf-8")
        self.assertEqual(ac.main(["lint-card", str(bad)]), 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes are unavailable")
    def test_cli_fifo_manifest_refuses_alignment_even_when_excused(self):
        a = self.root / "a"
        make_tree(a, {"keep.txt": "same"})
        fifo = a / "pipe"
        os.mkfifo(fifo)
        manifest_path = self.root / "manifest.json"
        report_path = self.root / "report.json"
        original_open = Path.open

        def regular_open(path, *args, **kwargs):
            self.assertNotEqual(path, fifo, "opening a FIFO could block the CLI")
            return original_open(path, *args, **kwargs)

        with mock.patch.object(Path, "open", autospec=True, side_effect=regular_open):
            self.assertEqual(ac.main([
                "manifest", str(a), "--prefix", "pkg/", "--out", str(manifest_path),
            ]), 0)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("symlinks_or_specials"), ["pkg/pipe"])
        with mock.patch("sys.stderr"):
            rc = ac.main([
                "align", str(manifest_path), str(manifest_path),
                "--extra-a-ok", "pkg/pipe", "--extra-b-ok", "pkg/pipe",
                "--out", str(report_path),
            ])
        self.assertEqual(rc, 1)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertFalse(report["aligned"])
        self.assertEqual(report["problems"], [
            "a: symlink or special file refused: pkg/pipe",
            "b: symlink or special file refused: pkg/pipe",
        ])


if __name__ == "__main__":
    unittest.main()
