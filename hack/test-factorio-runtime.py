#!/usr/bin/env python3
# Copyright 2027 gobha-me
# SPDX-License-Identifier: Apache-2.0

import hashlib
import io
import os
import re
import runpy
import shutil
import socket
import stat
import struct
import subprocess
import tarfile
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "images/factorio"

FACTORIO_FIXTURE = """#!/usr/bin/python3 -I
import os
import signal
import sys
from pathlib import Path

world = Path(os.environ["TEST_WORLD"])
scratch = Path(os.environ["TEST_SCRATCH"])
save = world / "saves/_autosave1.zip"
args = sys.argv[1:]

def option(name):
    return args[args.index(name) + 1]

if "--create" in args:
    assert Path(option("--create")) == save
    assert Path(option("--map-gen-settings")) == world / "config/map-gen-settings.json"
    assert Path(option("--map-settings")) == world / "config/map-settings.json"
    assert Path(option("--mod-directory")) == world / "mods"
    assert not (scratch / "install/rcon-password").exists()
    save.write_bytes(b"fixture save")
    raise SystemExit(0)

assert "--start-server-load-latest" in args and save.is_file()
assert option("--rcon-bind") == os.environ["TEST_BIND"]
assert "--rcon-port" not in args
assert option("--port") == "34197"
assert Path(option("--server-settings")) == world / "config/server-settings.json"
assert Path(option("--server-settings")).read_bytes() == b'{"name":"Fixture","visibility":{"public":false,"lan":false}}'
if option("--rcon-password").encode() + b"\\n" != (scratch / "install/rcon-password").read_bytes():
    raise SystemExit(2)
if "rcon_password" in os.environ:
    raise SystemExit(3)

def terminate(signum, frame):
    with save.open("ab") as file:
        file.write(b" saved on SIGTERM")
    raise SystemExit(0)

signal.signal(signal.SIGTERM, terminate)
marker = scratch / "started.tmp"
marker.write_text(str(os.getpid()))
marker.replace(scratch / "started")
signal.pause()
"""


class LauncherTest(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory(prefix="factorio-runtime-test-"))
        self.root = Path(self.temp)
        self.world = self.root / "world"
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        (self.world / "config").mkdir(parents=True)
        self.settings = self.world / "config/server-settings.json"
        self.rendered = b'{"name":"Fixture","visibility":{"public":false,"lan":false}}'
        self.settings.write_bytes(self.rendered)
        (self.world / "saves").mkdir()
        (self.world / "saves/interrupted.tmp.zip").touch()
        self.password = self.scratch / "install/rcon-password"
        self.save = self.world / "saves/_autosave1.zip"
        self.started = self.scratch / "started"

        tree = self.root / "archive/factorio"
        (tree / "data").mkdir(parents=True)
        for kind in ("server-settings", "map-gen-settings", "map-settings"):
            (tree / f"data/{kind}.example.json").write_text('{"example":true}\n')
        (tree / "bin/x64").mkdir(parents=True)
        self.executable(tree / "bin/x64/factorio", FACTORIO_FIXTURE)
        archive = self.root / "fixture.tar.xz"
        with tarfile.open(archive, "w:xz") as output:
            output.add(tree, arcname="factorio")

        self.executable(self.root / "dlc", "#!/bin/bash\n[[ -d \"$MODS\" ]]\n")
        self.executable(self.root / "curl", "#!/bin/bash\nexec cat -- \"$TEST_ARCHIVE\"\n")
        self.command = [str(self.root / "bootstrap")]
        self.env = {
            "PATH": f"{self.root}:/usr/bin:/bin",
            "TEST_ARCHIVE": str(archive),
            "TEST_WORLD": str(self.world),
            "TEST_SCRATCH": str(self.scratch),
            "TEST_BIND": "127.0.0.1:27123",
            "RCON_PORT": "27123",
            "PORT": "34197",
            # An inherited shell variable must not export the generated value.
            "rcon_password": "fixture-inherited-value",
        }
        for name in ("saves", "config", "mods", "scenarios", "script-output"):
            self.env[name.upper().replace("-", "")] = str(self.world / name)

        substitutions = {
            "/opt/factorio-runtime": str(self.scratch),
            "/opt/factorio/": str(self.scratch / "install/factorio") + "/",
            "/factorio/": str(self.world) + "/",
            "/docker-dlc.sh": str(self.root / "dlc"),
            "/arcadectl/launch-factorio.sh": str(self.root / "launcher"),
        }
        paths = re.compile("|".join(map(re.escape, substitutions)))
        for source, destination in (
            ("runtime-entrypoint.sh", "bootstrap"), ("launch-factorio.sh", "launcher")
        ):
            contents = (SOURCE / source).read_text()
            contents = paths.sub(lambda match: substitutions[match[0]], contents)
            if destination == "bootstrap":
                contents = re.sub(
                    r"(?m)^readonly sha256=.*$",
                    f"readonly sha256={hashlib.sha256(archive.read_bytes()).hexdigest()}",
                    contents,
                )
            self.executable(self.root / destination, contents)

    @staticmethod
    def executable(path, contents):
        path.write_text(contents)
        path.chmod(0o700)

    def launch_and_stop(self):
        self.started.unlink(missing_ok=True)
        with subprocess.Popen(
            self.command, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ) as process:
            try:
                deadline = time.monotonic() + 5
                while not self.started.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(self.started.is_file(), "launcher did not start the fixture")
                self.assertEqual(int(self.started.read_text()), process.pid)
                self.assertEqual(stat.S_IMODE(self.password.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(self.password.stat().st_mode), 0o600)
                password = self.password.read_bytes()
                self.assertTrue(re.fullmatch(rb"[0-9a-f]{64}\n", password), "invalid password format")
                self.assertFalse((self.scratch / "install/headless.tar.xz").exists())
                self.assertEqual(self.settings.read_bytes(), self.rendered)
                for entry in self.world.rglob("*"):
                    if entry.is_file():
                        self.assertFalse(password.rstrip() in entry.read_bytes(), "password leaked to world")
                process.terminate()
                stdout, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0)
                self.assertFalse(stdout or stderr, "launcher or fixture emitted unexpected output")
                return password
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_fresh_password_loopback_settings_and_sigterm(self):
        first = self.launch_and_stop()
        self.assertEqual(self.save.read_bytes(), b"fixture save saved on SIGTERM")
        self.assertFalse((self.world / "saves/interrupted.tmp.zip").exists())
        legacy = self.world / "config/rconpw"
        self.assertFalse(legacy.exists())
        legacy.write_text("legacy-fixture-value\n")
        self.env.pop("RCON_PORT")
        self.env["TEST_BIND"] = "127.0.0.1:27015"
        second = self.launch_and_stop()
        self.assertTrue(first != second, "reused RCON password")
        self.assertEqual(legacy.read_text(), "legacy-fixture-value\n")
        self.assertEqual(self.save.read_bytes(), b"fixture save" + 2 * b" saved on SIGTERM")

    def test_changed_archive_fails_before_extraction_and_launch(self):
        with Path(self.env["TEST_ARCHIVE"]).open("ab") as file:
            file.write(b"altered")
        result = subprocess.run(self.command, env=self.env, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertTrue(b"SHA-256 verification failed" in result.stderr)
        self.assertFalse(result.stdout)
        self.assertFalse(self.password.exists() or self.save.exists() or self.started.exists())
        self.assertFalse((self.scratch / "install").exists())

    def test_extra_arguments_cannot_override_bind_or_appear_in_output(self):
        candidate = b"unexpected-argument-canary"
        result = subprocess.run(
            [*self.command, "--rcon-bind", candidate.decode()],
            env=self.env, capture_output=True, timeout=5
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(candidate in result.stdout + result.stderr, "printed a rejected argument")
        self.assertFalse(self.password.exists() or self.save.exists() or self.started.exists())


class ReadinessTest(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory(prefix="factorio-readiness-test-"))
        self.password = Path(temp) / "password"
        self.password.write_bytes(b"a" * 64 + b"\n")
        self.module = runpy.run_path(str(SOURCE / "readiness-rcon.py"))
        self.ready = self.module["ready"]
        self.ready.__globals__["PASSWORD_FILE"] = self.password

    def check_reply(self, reply, expected, port="27123"):
        output = io.StringIO()
        with (
            patch.dict(os.environ, {"RCON_PORT": port}),
            patch.object(socket, "socket") as mock_socket,
            redirect_stdout(output),
            redirect_stderr(output),
        ):
            connection = mock_socket.return_value.__enter__.return_value
            connection.recv.side_effect = [bytes((value,)) for value in reply] + [b""]
            self.assertIs(self.ready(), expected)
            mock_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
            connection.connect.assert_called_once_with(("127.0.0.1", int(port or "27015")))
            packet = struct.pack("<iii", 74, 1, 3) + b"a" * 64 + b"\0\0"
            self.assertTrue(connection.sendall.call_args.args == (packet,), "invalid auth request")
        self.assertFalse(output.getvalue(), "readiness printed protocol or connection details")

    def test_auth_response_with_and_without_empty_value(self):
        accepted = struct.pack("<iii2s", 10, 1, 2, b"\0\0")
        empty = struct.pack("<iii2s", 10, 1, 0, b"\0\0")
        self.check_reply(accepted, True, port="")
        self.check_reply(empty + accepted, True)

    def test_rejects_wrong_password_wrong_packet_and_bare_tcp(self):
        cases = {
            "auth denied": struct.pack("<iii2s", 10, -1, 2, b"\0\0"),
            "wrong request ID": struct.pack("<iii2s", 10, 7, 2, b"\0\0"),
            "invalid size": struct.pack("<i", 4097),
            "empty TCP connection": b"",
        }
        for name, reply in cases.items():
            with self.subTest(name=name):
                self.check_reply(reply, False)

    def test_missing_password_fails_silently_without_a_socket(self):
        self.password.unlink()
        with patch.object(socket, "socket") as mock_socket:
            self.assertIs(self.ready(), False)
            mock_socket.assert_not_called()


class AssetPinTest(unittest.TestCase):
    def test_full_verifier_rejects_modified_pins(self):
        with tempfile.TemporaryDirectory(prefix="factorio-asset-test-") as temp:
            tree = Path(temp)
            for name in ("hack", "images", "licenses"):
                shutil.copytree(ROOT / name, tree / name)
            for name in (".dockerignore", "Dockerfile", "Dockerfile.api", "internal/platform/kube/materialize.sh"):
                target = tree / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, target)

            verifier = ["bash", str(tree / "hack/verify-runtime-assets.sh")]
            subprocess.run(verifier, check=True, capture_output=True, timeout=30)
            pins = {
                "images/factorio/Dockerfile.unbundled": (
                    "version=\"2.1.28\"",
                    "VERSION=2.1.28",
                    "trixie-20261218-slim@sha256:110eb7",
                    "factorio-docker.git#0099d8",
                    "RUN echo \"d6ee01",
                ),
                "images/factorio/runtime-entrypoint.sh": (
                    "https://factorio.com/get-download/2.1.28/headless/linux64",
                    "sha256=5f2074",
                ),
                "images/factorio/Dockerfile": ("factorio@sha256:4ec5fe", "RUN echo \"d6ee01"),
                "images/minio-fixture/Dockerfile": ("ADD --checksum=sha256:455219", "/tar.gz/9e49d5"),
                "hack/test-kind-lifecycle.sh": ("kind_version=v0.33.0", "kindest/node:v1.37.0@sha256:a1ed56"),
            }
            for name, values in pins.items():
                target = tree / name
                contents = target.read_text()
                for value in values:
                    with self.subTest(file=name, pin=value):
                        self.assertEqual(contents.count(value), 1)
                        # Change a single digit, including for digest pins, to keep the pin shape.
                        index = max(index for index, char in enumerate(value) if char.isdigit())
                        digit = str((int(value[index]) + 1) % 10)
                        changed = value[:index] + digit + value[index + 1:]
                        self.assertNotEqual(changed, value)
                        target.write_text(contents.replace(value, changed, 1))
                        try:
                            result = subprocess.run(verifier, capture_output=True, timeout=30)
                            self.assertEqual(result.returncode, 1)
                        finally:
                            target.write_text(contents)


if __name__ == "__main__":
    unittest.main(verbosity=2)
