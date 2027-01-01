#!/usr/bin/env python3
# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0

"""Check required tags, image configs, and layers in a Docker image save archive."""

import argparse
from contextlib import nullcontext
import gzip
import json
import posixpath
import sys
import tarfile
import zlib


def forbidden(member):
    path = posixpath.normpath("/" + member.name.lstrip("/"))
    if path in ("/factorio", "/opt/factorio-runtime") and member.isdir():
        return False
    if path == "/opt/factorio" and member.issym():
        return member.linkname != "/opt/factorio-runtime/install/factorio"

    components = path.lower().split("/")
    name = components[-1]
    if name.startswith(".wh.") and member.isfile() and member.size == 0:
        return False

    if any(
        part == "factorio" or part.startswith(("factorio-", "factorio_", "factorio."))
        for part in components
    ):
        return True
    return ("factorio" in name or "headless" in name) and (
        ".tar." in name
        or name.endswith((".tar", ".tgz", ".tbz2", ".txz", ".zip", ".xz", ".gz", ".bz2", ".zst", ".7z"))
    )


def require_tar_end(archive):
    # tarfile can stop iterating on a bad header after a valid header.
    archive.fileobj.seek(archive.offset)
    end = bytes(2 * tarfile.BLOCKSIZE)
    if archive.fileobj.read(len(end)) != end:
        raise ValueError("missing tar end markers")
    # Read through EOF to validate compression trailers and reject hidden data.
    while padding := archive.fileobj.read(1024 * 1024):
        if padding.strip(b"\0"):
            raise ValueError("nonzero data after tar end markers")


def reject_json_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def check_config(saved, members, name):
    if not isinstance(name, str) or name not in members or not members[name].isfile():
        raise ValueError(f"config {name!r} is missing or is not a regular archive member")
    with saved.extractfile(members[name]) as contents:
        try:
            config = json.load(contents, parse_constant=reject_json_constant)
        except (ValueError, RecursionError) as error:
            raise ValueError(f"config {name!r} is not valid JSON: {error}") from error
    if not isinstance(config, dict):
        raise ValueError(f"config {name!r} must be a JSON object")


def check_layer(contents):
    is_gzip = contents.read(2) == b"\x1f\x8b"
    contents.seek(0)
    # Enable only formats whose complete streams we check below.
    stream = gzip.GzipFile(fileobj=contents) if is_gzip else nullcontext(contents)
    with stream as decoded:
        try:
            layer = tarfile.open(fileobj=decoded, mode="r:")
        except tarfile.ReadError as error:
            encoding = "gzip" if is_gzip else "uncompressed"
            raise ValueError(
                f"could not be opened as {encoding} tar (supported layer formats: tar and gzip): {error}"
            ) from error
        with layer:
            # Inspect each layer directly so upper-layer whiteouts cannot hide it.
            for member in layer:
                if forbidden(member):
                    raise ValueError(f"forbidden Factorio path {member.name!r}")
            require_tar_end(layer)


def check_layers(filename, required_tags=()):
    try:
        saved = tarfile.open(filename, "r:")
    except tarfile.ReadError as error:
        raise ValueError(f"could not be opened as an uncompressed Docker save tar: {error}") from error
    with saved:
        members = {member.name: member for member in saved}
        require_tar_end(saved)
        if len(members) != len(saved.members):
            raise ValueError("duplicate members in image archive")

        manifest_member = members.get("manifest.json")
        if manifest_member is None or not manifest_member.isfile():
            raise ValueError("image archive needs a regular manifest.json")
        with saved.extractfile(manifest_member) as manifest_file:
            manifest = json.load(manifest_file)
        if not isinstance(manifest, list) or not manifest:
            raise ValueError("expected a nonempty Docker save manifest")

        layers = {}
        tags = set()
        for image in manifest:
            image_layers = image.get("Layers") if isinstance(image, dict) else None
            if not isinstance(image_layers, list) or not image_layers:
                raise ValueError("manifest image has no layers")
            check_config(saved, members, image.get("Config"))
            image_tags = image.get("RepoTags")
            if image_tags is not None:
                if not isinstance(image_tags, list) or not all(isinstance(tag, str) for tag in image_tags):
                    raise ValueError("manifest image RepoTags must be a list of strings or null")
                tags.update(image_tags)
            for layer in image_layers:
                if not isinstance(layer, str) or layer not in members or not members[layer].isfile():
                    raise ValueError(f"layer {layer!r} is missing or is not a regular archive member")
                layers[layer] = members[layer]

        missing_tags = sorted(set(required_tags) - tags)
        if missing_tags:
            raise ValueError(f"missing required image tags: {', '.join(missing_tags)}")

        for name, layer_member in layers.items():
            try:
                with saved.extractfile(layer_member) as contents:
                    check_layer(contents)
            except (ValueError, tarfile.TarError, OSError, EOFError, zlib.error) as error:
                raise ValueError(f"layer {name!r}: {error}") from error

    print(f"Unbundled Factorio layer check passed: images={len(manifest)} layers={len(layers)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image_tar", help="uncompressed tar produced by docker image save")
    parser.add_argument("--require-tag", action="append", default=[], metavar="TAG",
                        help="require this exact RepoTags entry (repeat for each image tag)")
    args = parser.parse_args()
    try:
        check_layers(args.image_tar, args.require_tag)
    except (ValueError, tarfile.TarError, OSError, EOFError) as error:
        print(f"Unbundled Factorio layer check failed: {error}", file=sys.stderr)
        sys.exit(1)
