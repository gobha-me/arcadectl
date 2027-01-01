#!/usr/bin/env python3
# Copyright 2027 gobha-me
# SPDX-License-Identifier: Apache-2.0

"""Check only the approved GHCR repository, before and after the Docker push."""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import sys
from urllib.parse import urlencode


HOST = "ghcr.io"
REPOSITORY = "gobha-me/arcadectl-factorio"
IMAGE_MANIFESTS = (
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
ACCEPT = ", ".join((*IMAGE_MANIFESTS, "application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json"))
MAX_RESPONSE = 1024 * 1024


def get(path, headers):
    # Keep credentials on the fixed HTTPS origin. Redirects remain errors.
    connection = http.client.HTTPSConnection(HOST, timeout=20)
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read(MAX_RESPONSE + 1)
        if len(body) > MAX_RESPONSE:
            raise ValueError("registry response exceeded the size limit")
        return response.status, response.headers, body
    finally:
        connection.close()


def manifest(version):
    auth = base64.b64encode(f"{os.environ['GITHUB_ACTOR']}:{os.environ['GH_TOKEN']}".encode())
    query = urlencode({"service": HOST, "scope": f"repository:{REPOSITORY}:pull,push"})
    status, _, body = get(f"/token?{query}", {"Authorization": f"Basic {auth.decode('ascii')}"})
    if status != 200:
        raise ValueError("registry authentication failed")
    token = json.loads(body).get("token")
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        raise ValueError("registry returned no usable token")
    return get(f"/v2/{REPOSITORY}/manifests/{version}",
               {"Authorization": f"Bearer {token}", "Accept": ACCEPT})


def require_absent(status, _headers, body):
    if status == 200:
        raise ValueError("version tag already exists")
    if status != 404:
        raise ValueError("unable to establish version tag absence")
    errors = json.loads(body)["errors"]
    if (not isinstance(errors, list) or len(errors) != 1
            or errors[0]["code"] not in ("MANIFEST_UNKNOWN", "NAME_UNKNOWN")):
        raise ValueError("registry did not explicitly report a missing tag or repository")


def verify_pushed(status, headers, body, image_id):
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    if status != 200 or headers.get("Docker-Content-Digest") != digest:
        raise ValueError("unable to verify the pushed manifest digest")
    data = json.loads(body)
    if (data["schemaVersion"] != 2 or data["mediaType"] not in IMAGE_MANIFESTS
            or not isinstance(data["layers"], list) or not data["layers"]
            or data["config"]["digest"] != image_id):
        raise ValueError("pushed manifest does not identify the scanned image config")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("absent", "verify"))
    parser.add_argument("version")
    parser.add_argument("image_id", nargs="?")
    args = parser.parse_args()
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", args.version):
        parser.error("version must be X.Y.Z")
    if args.operation == "verify" and not re.fullmatch(r"sha256:[0-9a-f]{64}", args.image_id or ""):
        parser.error("verify requires the scanned image ID")
    try:
        response = manifest(args.version)
        if args.operation == "absent":
            require_absent(*response)
        else:
            print(verify_pushed(*response, args.image_id))
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        # The response may contain credentials or untrusted registry diagnostics.
        sys.exit("GHCR manifest check refused publication evidence for the fixed version tag")


if __name__ == "__main__":
    main()
