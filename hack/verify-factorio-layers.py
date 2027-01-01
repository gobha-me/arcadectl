#!/usr/bin/env python3
# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0

"""Check the layers referenced by a Docker image save archive."""

import argparse
import json
import posixpath
import sys
import tarfile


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


def check_layers(filename):
    with tarfile.open(filename, "r:") as saved:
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
        for image in manifest:
            image_layers = image.get("Layers") if isinstance(image, dict) else None
            if not isinstance(image_layers, list) or not image_layers:
                raise ValueError("manifest image has no layers")
            for layer in image_layers:
                if not isinstance(layer, str) or layer not in members or not members[layer].isfile():
                    raise ValueError(f"layer {layer!r} is missing or is not a regular archive member")
                layers[layer] = members[layer]

        for name, layer_member in layers.items():
            try:
                # Inspect each layer directly so upper-layer whiteouts cannot hide it.
                with saved.extractfile(layer_member) as contents:
                    with tarfile.open(fileobj=contents, mode="r:*") as layer:
                        for member in layer:
                            if forbidden(member):
                                raise ValueError(f"forbidden Factorio path {member.name!r}")
                        require_tar_end(layer)
            except (ValueError, tarfile.TarError, OSError, EOFError) as error:
                raise ValueError(f"layer {name!r}: {error}") from error

    print(f"Unbundled Factorio layer check passed: images={len(manifest)} layers={len(layers)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image_tar", help="uncompressed tar produced by docker image save")
    args = parser.parse_args()
    try:
        check_layers(args.image_tar)
    except (ValueError, tarfile.TarError, OSError, EOFError) as error:
        print(f"Unbundled Factorio layer check failed: {error}", file=sys.stderr)
        sys.exit(1)
