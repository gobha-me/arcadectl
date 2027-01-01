#!/usr/bin/env python3
# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0

"""Offline regression fixtures for the unbundled Factorio layer check."""

import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


CHECKER = Path(__file__).with_name("verify-factorio-layers.py")


def add(archive, name, data=b"", kind=tarfile.REGTYPE, target=""):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    member.type = kind
    member.linkname = target
    archive.addfile(member, io.BytesIO(data))


def layer(*names):
    contents = io.BytesIO()
    with tarfile.open(fileobj=contents, mode="w") as archive:
        add(archive, "./factorio/", kind=tarfile.DIRTYPE)
        add(archive, "opt/factorio", kind=tarfile.SYMTYPE,
            target="/opt/factorio-runtime/install/factorio")
        add(archive, "usr/share/doc/factoriotools-factorio/copyright", b"license fixture")
        add(archive, "var/log/apt/eipp.log.xz", b"Debian fixture")
        for name in names:
            add(archive, name, b"" if Path(name).name.startswith(".wh.") else b"fixture")
    return contents.getvalue()


class LayerCheck(unittest.TestCase):
    def check(self, layers, image_layers):
        with tempfile.TemporaryDirectory() as directory:
            saved = Path(directory) / "image.tar"
            with tarfile.open(saved, "w") as archive:
                for name, contents in layers.items():
                    add(archive, name, contents)
                manifest = [{"Layers": names} for names in image_layers]
                add(archive, "manifest.json", json.dumps(manifest).encode())
            return subprocess.run([sys.executable, str(CHECKER), str(saved)],
                                  capture_output=True, text=True, check=False)

    def test_clean_variants_with_shared_layers(self):
        base = "base/layer.tar"
        upper = "blobs/sha256/upper"
        result = self.check({base: layer(), upper: layer("tmp/.wh.unrelated")},
                            [[base], [base, upper]])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("images=2 layers=2", result.stdout)

    def test_forbidden_paths(self):
        for path in (
            "./tmp/factorio_headless_x64_2.1.28.tar.xz",
            "var/cache/download-headless.tar.xz",
            "/opt/factorio-runtime/install/headless.tar.xz",
            "opt/factorio",
            "opt/factorio/bin/x64/factorio",
            "opt/factorio/data/base/info.json",
            "usr/local/bin/factorio",
            "factorio/saves/world.zip",
            "opt/factorio-payload",
        ):
            with self.subTest(path=path):
                result = self.check({"clean": layer(), "bad": layer(path)}, [["clean"], ["bad"]])
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"layer 'bad': forbidden Factorio path {path!r}", result.stderr)

    def test_lower_layer_survives_whiteout_and_opaque_directory(self):
        path = "tmp/headless.tar.xz"
        result = self.check({"lower": layer(path),
                             "upper": layer("tmp/.wh.headless.tar.xz", "tmp/.wh..wh..opq")},
                            [["lower", "upper"]])
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"layer 'lower': forbidden Factorio path {path!r}", result.stderr)

    def test_incomplete_archives_fail(self):
        for contents, error in ((b"invalid tar", "could not be opened"),
                                (layer()[:512] + b"x" * 1024, "missing tar end markers")):
            with self.subTest(error=error):
                result = self.check({"bad": contents}, [["bad"]])
                self.assertEqual(result.returncode, 1)
                self.assertIn(error, result.stderr)

        result = self.check({"clean": layer()}, [["clean", "missing"]])
        self.assertEqual(result.returncode, 1)
        self.assertIn("layer 'missing' is missing", result.stderr)


if __name__ == "__main__":
    unittest.main()
