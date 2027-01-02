#!/usr/bin/env python3
# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0

"""Offline regression fixtures for the unbundled Factorio layer check."""

import bz2
import gzip
import io
import json
import lzma
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


CHECKER = Path(__file__).with_name("verify-factorio-layers.py")
TAG_A = "127.0.0.1:5000/gobha-me/arcadectl-factorio:lifecycle-a"
TAG_B = "127.0.0.1:5000/gobha-me/arcadectl-factorio:lifecycle-b"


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


def image(*layers, tags=None, config="config.json"):
    return {"Config": config, "RepoTags": tags, "Layers": list(layers)}


class LayerCheck(unittest.TestCase):
    def check(self, layers, manifest, *, configs=None, required_tags=()):
        if configs is None:
            configs = {"config.json": b'{"os":"linux","architecture":"amd64"}'}
        with tempfile.TemporaryDirectory() as directory:
            saved = Path(directory) / "image.tar"
            with tarfile.open(saved, "w") as archive:
                for name, contents in layers.items():
                    add(archive, name, contents)
                for name, contents in configs.items():
                    add(archive, name, contents)
                add(archive, "manifest.json", json.dumps(manifest).encode())
            command = [sys.executable, str(CHECKER), str(saved)]
            for tag in required_tags:
                command.extend(("--require-tag", tag))
            return subprocess.run(command, capture_output=True, text=True, check=False)

    def test_clean_variants_with_shared_layers(self):
        base = "base/layer.tar"
        upper = "blobs/sha256/upper"
        result = self.check({base: layer(), upper: gzip.compress(layer("tmp/.wh.unrelated"))},
                            [image(base, tags=[TAG_A]), image(base, upper, tags=[TAG_B])],
                            required_tags=[TAG_A, TAG_B])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("images=2 layers=2", result.stdout)

    def test_missing_exact_tag(self):
        for tags in ([TAG_A], [TAG_A, TAG_B + "-other"], [TAG_A, TAG_B.upper()]):
            with self.subTest(tags=tags):
                result = self.check({"clean": layer()}, [image("clean", tags=tags)],
                                    required_tags=[TAG_A, TAG_B])
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"missing required image tags: {TAG_B}", result.stderr)

    def test_unrequired_images_also_need_a_valid_config(self):
        manifest = [image("clean", tags=[TAG_A]), image("clean", config="other.json")]
        for contents, error in (
            (None, "is missing"),
            (b'{"os":', "is not valid JSON"),
            (b'{"value":NaN}', "is not valid JSON"),
            (b'[]', "must be a JSON object"),
        ):
            with self.subTest(contents=contents):
                configs = {"config.json": b'{"os":"linux"}'}
                if contents is not None:
                    configs["other.json"] = contents
                result = self.check({"clean": layer()}, manifest, configs=configs, required_tags=[TAG_A])
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"config 'other.json' {error}", result.stderr)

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
                result = self.check({"clean": layer(), "bad": layer(path)},
                                    [image("clean"), image("bad")])
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"layer 'bad': forbidden Factorio path {path!r}", result.stderr)

    def test_lower_layer_survives_whiteout_and_opaque_directory(self):
        path = "tmp/headless.tar.xz"
        result = self.check({"lower": layer(path),
                             "upper": layer("tmp/.wh.headless.tar.xz", "tmp/.wh..wh..opq")},
                            [image("lower", "upper")])
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"layer 'lower': forbidden Factorio path {path!r}", result.stderr)

    def test_incomplete_archives_fail(self):
        for contents, error in ((b"invalid tar", "could not be opened"),
                                (layer()[:512] + b"x" * 1024, "missing tar end markers")):
            with self.subTest(error=error):
                result = self.check({"bad": contents}, [image("bad")])
                self.assertEqual(result.returncode, 1)
                self.assertIn(error, result.stderr)

        result = self.check({"clean": layer()}, [image("clean", "missing")])
        self.assertEqual(result.returncode, 1)
        self.assertIn("layer 'missing' is missing", result.stderr)

    def test_gzip_stream_must_be_complete(self):
        good = gzip.compress(layer())
        for contents, error in (
            (good[:-8], "end-of-stream marker"),
            (good[:-1], "end-of-stream marker"),
            (good[:-8] + bytes([good[-8] ^ 1]) + good[-7:], "CRC check failed"),
            (good + gzip.compress(b"")[:-1], "end-of-stream marker"),
            (good + b"trailing garbage", "Not a gzipped file"),
            (gzip.compress(layer() + b"trailing data"), "nonzero data after tar end markers"),
        ):
            with self.subTest(error=error):
                result = self.check({"bad": contents}, [image("bad")])
                self.assertEqual(result.returncode, 1)
                self.assertIn(error, result.stderr)

    def test_other_layer_encodings_are_refused(self):
        for compress in (bz2.compress, lzma.compress):
            with self.subTest(compress=compress):
                result = self.check({"bad": compress(layer())}, [image("bad")])
                self.assertEqual(result.returncode, 1)
                self.assertIn("supported layer formats: tar and gzip", result.stderr)


if __name__ == "__main__":
    unittest.main()
