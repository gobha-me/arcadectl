#!/usr/bin/python3 -I
# Copyright 2027 gobha-me
# SPDX-License-Identifier: Apache-2.0

import os
import re
import socket
import struct
import time
from pathlib import Path


PASSWORD_FILE = Path("/opt/factorio-runtime/install/rcon-password")
PACKET_HEADER = struct.Struct("<ii")
PACKET_SIZE = struct.Struct("<i")
REQUEST_ID = 1


def receive(connection, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        connection.settimeout(remaining)
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return data


def ready():
    try:
        with PASSWORD_FILE.open("rb") as file:
            password = file.read(66)
        if not re.fullmatch(rb"[0-9a-f]{64}\n", password):
            return False
        port = os.environ.get("RCON_PORT") or "27015"
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            return False

        # Authenticate within the Kubernetes exec probe's one-second budget.
        timeout = 0.5
        deadline = time.monotonic() + timeout
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(("127.0.0.1", int(port)))
            request = PACKET_HEADER.pack(REQUEST_ID, 3) + password[:-1] + b"\0\0"
            connection.settimeout(max(0, deadline - time.monotonic()))
            connection.sendall(PACKET_SIZE.pack(len(request)) + request)

            # An empty SERVERDATA_RESPONSE_VALUE can precede the auth response.
            for _ in range(2):
                size, = PACKET_SIZE.unpack(receive(connection, PACKET_SIZE.size, deadline))
                if size != 10:
                    return False
                response = receive(connection, size, deadline)
                if response[-2:] != b"\0\0":
                    return False
                request_id, kind = PACKET_HEADER.unpack_from(response)
                if kind == 2:
                    return request_id == REQUEST_ID
                if kind != 0 or request_id != REQUEST_ID:
                    return False
    except (OSError, EOFError):
        pass
    return False


if __name__ == "__main__":
    raise SystemExit(0 if ready() else 1)
