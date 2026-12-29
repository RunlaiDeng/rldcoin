"""Offline regression checks for the guest's two locked Cargo Git sources."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
BUILD = runpy.run_path(str(ROOT / "methods/guest_build.py"))


class GuestStaging(unittest.TestCase):
    def test_exact_sources_including_path_derive(self):
        packages = tomllib.loads((ROOT / "methods/guest/Cargo.lock").read_text())["package"]
        git = [p for p in packages if p.get("source", "").startswith("git+")]
        self.assertEqual(sorted(p["name"] for p in git),
                         ["crypto-bigint", "curve25519-dalek", "curve25519-dalek-derive"])
        stage = BUILD["stage_patches"]
        with patch.dict(stage.__globals__, stage_commit=lambda *args: staged.append(args)):
            staged = []
            stage(ROOT, packages)
            self.assertEqual(staged, [(ROOT, cache, rev) for _, cache, rev, _ in BUILD["PATCHES"]])
            staged.clear()
            for invalid in (git[:-1], git + [git[0]], git + [dict(git[0], name="unexpected")],
                            [dict(git[0], source=git[0]["source"][:-1]), *git[1:]],
                            [dict(git[0], version="9.9.9"), *git[1:]]):
                with self.assertRaises(ValueError):
                    stage(ROOT, invalid)
            self.assertFalse(staged)

    def test_only_the_requested_tree_is_staged(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cache = home / "git/db/example"
            cache.mkdir(parents=True)

            def git(cwd, *args, data=""):
                env = dict(PATH=os.defpath, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                           GIT_ALLOW_PROTOCOL="", GIT_AUTHOR_NAME="Test", GIT_COMMITTER_NAME="Test",
                           GIT_AUTHOR_EMAIL="test@example.invalid", GIT_COMMITTER_EMAIL="test@example.invalid")
                return subprocess.check_output(["git", *args], cwd=cwd, env=env, text=True,
                                               input=data).strip()

            git(cache, "init", "--bare", "--quiet", "--template=")
            blob = git(cache, "hash-object", "-w", "--stdin", data="locked")
            tree = git(cache, "mktree", data=f"100644 blob {blob}\tCargo.toml\n")
            parent = git(cache, "commit-tree", tree, "-m", "previous")
            rev = git(cache, "commit-tree", tree, "-p", parent, "-m", "pinned")
            git(cache, "update-ref", "HEAD", parent)
            git(cache, "config", "remote.origin.url", "https://example.invalid")
            checkout = home / "git/checkouts/example" / rev[:7]
            checkout.mkdir(parents=True)
            (checkout / "Cargo.toml").write_text("unlocked")
            stage = BUILD["stage_commit"]
            with patch.dict(stage.__globals__, WORK=home / "build"):
                stage(home, "example", rev)
            staged = home / "build/cargo-home/git/db/example"
            self.assertEqual(git(staged, "rev-parse", "HEAD"), rev)
            self.assertEqual(git(staged, "rev-list", "--all"), rev)
            self.assertEqual(git(staged, "show", "HEAD:Cargo.toml"), "locked")
            self.assertEqual(git(staged, "remote"), "")
            self.assertFalse((home / "build/cargo-home/git/checkouts").exists())


if __name__ == "__main__":
    unittest.main()
