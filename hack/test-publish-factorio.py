#!/usr/bin/env python3
# Copyright 2027 gobha-me
# SPDX-License-Identifier: Apache-2.0

"""Offline publication guard tests. Docker, gh, curl, and registry IO are stubs."""

import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CONFIG = b'{"synthetic":true}'
IMAGE_ID = "sha256:" + hashlib.sha256(CONFIG).hexdigest()
BASE_LAYER = "sha256:" + "a" * 64
WRAPPER_LAYER = "sha256:" + "b" * 64
WUBE_SHA = "5f207455970c4cfb9eee40c258c08122c7544a2b1f2bcf9d02bb94d901c33cbb"
CHECKSUM_ROW = f"{WUBE_SHA}  factorio-headless_linux_2.1.28.tar.xz"
LOCAL_TAG = "localhost/arcadectl-factorio-review:2.1.28"
PUBLISHED_TAG = "ghcr.io/gobha-me/arcadectl-factorio:2.1.28"
PUBLISHED_DIGEST = "sha256:" + "d" * 64
PUSH_ARGS = ["image", "push", "--platform", "linux/amd64", PUBLISHED_TAG]
REGISTRY = runpy.run_path(str(ROOT / "hack/factorio-ghcr-manifest.py"))


def add_file(archive, name, data):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    archive.addfile(member, io.BytesIO(data))


def make_image(path, forbidden):
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as archive:
        add_file(archive, "opt/factorio/bin/x64/factorio" if forbidden else "arcadectl/readiness", b"inert")
    config = IMAGE_ID.removeprefix("sha256:") + ".json"
    with tarfile.open(path, "w") as archive:
        add_file(archive, "manifest.json", json.dumps([
            {"Config": config, "RepoTags": [LOCAL_TAG], "Layers": ["layer.tar"]},
        ]).encode())
        add_file(archive, config, CONFIG)
        add_file(archive, "layer.tar", layer.getvalue())


def stub(tool, args):
    readiness = ROOT / "images/factorio/readiness-rcon.py"
    syntax_check = 'import sys, tokenize; compile(tokenize.open(sys.argv[1]).read(), sys.argv[1], "exec")'
    if tool == "python3" and args == ["-c", syntax_check, str(readiness)]:
        compile(readiness.read_bytes(), str(readiness), "exec")
        return

    case = os.environ["FIXTURE_CASE"]
    with (Path(os.environ["RUNNER_TEMP"]) / "calls").open("a") as log:
        print(tool, *args, file=log)

    if tool == "curl" and args[-1] == "https://factorio.com/download/sha256sums/":
        if case == "checksum-unavailable":
            sys.exit(22)
        print(CHECKSUM_ROW.replace(WUBE_SHA, "0" * 64) if case == "checksum-mismatch" else CHECKSUM_ROW)
        if case == "checksum-duplicate":
            print(CHECKSUM_ROW)
        return

    if tool == "gh" and args[:3] == ["api", "--hostname", "github.com"]:
        if args[3] == "repos/gobha-me/arcadectl/branches/main":
            print("0" * 40 if case == "stale-main" else os.environ["GITHUB_SHA"])
            return
        if args[3] == "repos/gobha-me/arcadectl/actions/runs/457":
            print(json.dumps({"id": 457, "head_sha": os.environ["GITHUB_SHA"], "head_branch": "main",
                              "path": ".github/workflows/ci.yml", "run_attempt": 1,
                              "status": "completed", "conclusion": "failure" if case == "red-ci" else "success"}))
            return

    if tool == "python3":
        if args[0] == "hack/verify-factorio-layers.py":
            sys.argv = args
            runpy.run_path(str(ROOT / args[0]), run_name="__main__")
            return
        if args[0] == "hack/factorio-ghcr-manifest.py" and args[2] == "2.1.28":
            if args[1] == "absent":
                sys.exit(1 if case == "tag-exists" else 0)
            if args[1:] == ["verify", "2.1.28", IMAGE_ID]:
                print(PUBLISHED_DIGEST)
                return

    if tool == "docker":
        if args[0] in ("pull", "buildx", "logout"):
            return
        if args[:2] == ["image", "inspect"]:
            template = args[3]
            if template == "{{json .RootFS.Layers}}":
                print(json.dumps([BASE_LAYER]))
            elif template == "{{.Id}}":
                print(IMAGE_ID)
            elif template == "{{json .}}":
                layers = [BASE_LAYER, WRAPPER_LAYER] if case != "wrong-base" else [WRAPPER_LAYER]
                print(json.dumps({"Id": IMAGE_ID, "Os": "linux", "Architecture": "amd64",
                                  "RootFS": {"Layers": layers}, "Config": {"User": "845:845",
                                  "Labels": {"factorio.version": "2.1.28"}, "Env": ["VERSION=2.1.28"],
                                  "Entrypoint": ["/arcadectl/runtime-entrypoint.sh"]}}))
            else:
                raise AssertionError(template)
            return
        if args[:2] == ["image", "save"]:
            make_image(args[3], case == "forbidden-layer")
            return
        if args[0] == "run" and args[args.index("--input") + 1] == "/candidate.tar":
            if args[args.index("--format") + 1] == "cyclonedx":
                print(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "synthetic"}],
                                  "metadata": {"component": {"properties": [
                                      {"name": "aquasecurity:trivy:ImageID", "value": IMAGE_ID},
                                  ]}}}))
                return
            findings = [{"Severity": "HIGH"}] if case in ("high", "silent-high") else []
            os_family = "unknown" if case == "no-os-results" else "debian"
            print(json.dumps({"Metadata": {"ImageID": IMAGE_ID, "OS": {"Family": os_family}},
                              "Results": [{"Class": "os-pkgs", "Packages": [{"Name": "synthetic"}],
                                           "Vulnerabilities": findings}]}))
            sys.exit(1 if case == "high" else 0)
        if args[0] == "login" and args[-1] == "--password-stdin":
            assert sys.stdin.read() == "offline-test-placeholder"
            return
        if args == ["image", "tag", IMAGE_ID, PUBLISHED_TAG] or args == PUSH_ARGS:
            return

    raise AssertionError(f"Unexpected command: {tool} {args!r}")


class PublicationTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.temp = Path(scratch.name)
        tools = self.temp / "bin"
        tools.mkdir()
        for tool in ("docker", "gh", "curl", "python3"):
            script = tools / tool
            script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{Path(__file__).resolve()}" --stub {tool} "$@"\n')
            script.chmod(0o700)
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        self.env = {"PATH": f"{tools}:{os.defpath}", "GITHUB_REPOSITORY": "gobha-me/arcadectl",
                    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                    "GITHUB_REF_PROTECTED": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_ARCH": "X64",
                    "GITHUB_SHA": head, "WORKFLOW_SHA": head, "APPROVED_SHA": head, "CI_RUN_ID": "457",
                    "GITHUB_ACTOR": "offline-fixture", "RUNNER_TEMP": scratch.name,
                    "GITHUB_STEP_SUMMARY": str(self.temp / "summary"), "FIXTURE_CASE": "ok"}

    def execute(self, phase, ok=True, **overrides):
        env = self.env | overrides
        if phase == "publish":
            env["GH_TOKEN"] = "offline-test-placeholder"
        result = subprocess.run(["bash", "hack/publish-factorio.sh", phase], env=env, cwd=ROOT,
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)

    def calls(self):
        path = self.temp / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def test_wrong_ref_or_source_approval_never_contacts_provider(self):
        for overrides in ({"GITHUB_REF": "refs/heads/topic"}, {"RUNNER_ENVIRONMENT": "self-hosted"},
                          {"APPROVED_SHA": ""}, {"WORKFLOW_SHA": "0" * 40}, {"CI_RUN_ID": ""}):
            with self.subTest(overrides=overrides):
                self.execute("verify-main", ok=False, **overrides)
                self.assertEqual(self.calls(), [])

    def test_invalid_upstream_checksum_precedes_build(self):
        for case in ("checksum-mismatch", "checksum-duplicate", "checksum-unavailable"):
            with self.subTest(case=case):
                self.execute("prepare", ok=False, FIXTURE_CASE=case)
                self.assertTrue(all(call.startswith("curl ") for call in self.calls()))

    def test_bad_base_blocks_archive(self):
        self.execute("prepare", ok=False, FIXTURE_CASE="wrong-base")
        self.assertFalse(any("docker image save " in call for call in self.calls()))

    def test_forbidden_layer_blocks_scan(self):
        self.execute("prepare", ok=False, FIXTURE_CASE="forbidden-layer")
        self.assertFalse(any(call.startswith("docker run ") for call in self.calls()))

    def test_high_scan_exit_blocks_even_if_publish_is_invoked(self):
        self.execute("prepare", ok=False, FIXTURE_CASE="high")
        self.execute("publish", ok=False)
        self.assertFalse(any(call.startswith("docker login ") for call in self.calls()))

    def test_green_scanner_with_findings_is_refused(self):
        self.execute("prepare", ok=False, FIXTURE_CASE="silent-high")

    def test_missing_os_inventory_is_refused(self):
        self.execute("prepare", ok=False, FIXTURE_CASE="no-os-results")

    def test_stale_main_red_ci_and_existing_tag_block_push(self):
        self.execute("prepare")
        for case in ("stale-main", "red-ci", "tag-exists"):
            with self.subTest(case=case):
                self.execute("publish", ok=False, FIXTURE_CASE=case)
                self.assertFalse(any(call.startswith("docker image push ") for call in self.calls()))

    def test_archive_change_after_scan_blocks_push(self):
        self.execute("prepare")
        with (self.temp / "factorio-work/image.tar").open("ab") as saved:
            saved.write(b"different")
        self.execute("publish", ok=False)
        self.assertFalse(any(call.startswith("docker login ") for call in self.calls()))

    def test_one_build_and_same_archive_checked_before_publication(self):
        self.execute("prepare")
        self.execute("publish")
        calls = self.calls()
        builds = [call for call in calls if call.startswith("docker buildx build ")]
        self.assertEqual(len(builds), 1)
        self.assertIn("--build-arg BUILDKIT_SYNTAX=docker.io/docker/dockerfile:1.8"
                      "@sha256:e87caa74dcb7d46cd820352bfea12591f3dba3ddc4285e19c7dcd13359f7cefd ", builds[0])
        scans = [call for call in calls if call.startswith("docker run ")]
        self.assertEqual(len(scans), 2)
        self.assertTrue(all(f"src={self.temp}/factorio-work/image.tar,dst=/candidate.tar,readonly" in call
                            for call in scans))
        self.assertIn("--severity HIGH,CRITICAL --exit-code 1", scans[1])
        push = calls.index(" ".join(["docker", *PUSH_ARGS]))
        self.assertLess(calls.index(scans[1]), push)
        self.assertIn("manifest.py absent 2.1.28", calls[push - 1])
        self.assertIn("manifest.py verify 2.1.28", calls[push + 1])
        self.assertIn(PUBLISHED_DIGEST, (self.temp / "summary").read_text())


class RegistryTests(unittest.TestCase):
    def test_only_explicit_registry_absence_passes(self):
        check = REGISTRY["require_absent"]
        missing = b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}'
        check(404, {}, missing)
        check(404, {}, b'{"errors":[{"code":"NAME_UNKNOWN"}]}')
        for status, body in ((200, b"{}"), (401, missing), (403, missing), (429, missing),
                             (500, missing), (302, missing), (404, b"not json"),
                             (404, b'{"errors":[{"code":"DENIED"}]}')):
            with self.subTest(status=status, body=body), self.assertRaises(ValueError):
                check(status, {}, body)

    def test_readback_binds_manifest_bytes_and_scanned_config(self):
        verify = REGISTRY["verify_pushed"]
        body = json.dumps({"schemaVersion": 2, "mediaType": REGISTRY["IMAGE_MANIFESTS"][0],
                           "config": {"digest": IMAGE_ID}, "layers": [{"digest": BASE_LAYER}]}).encode()
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        headers = {"Docker-Content-Digest": digest}
        self.assertEqual(verify(200, headers, body, IMAGE_ID), digest)
        with self.assertRaises(ValueError):
            verify(200, headers, body + b"\n", IMAGE_ID)
        with self.assertRaises(ValueError):
            verify(200, headers, body, BASE_LAYER)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--stub"]:
        stub(sys.argv[2], sys.argv[3:])
    else:
        unittest.main()
