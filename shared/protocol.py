"""Wire protocol: a 4-byte big-endian length prefix + JSON header, optionally
followed by a raw binary payload whose length is given inside the header.

Kept deliberately simple (one command per exchange) since this is a
point-to-point personal file transfer tool, not a general RPC framework.
"""

import json
import os
import struct

CHUNK_SIZE = 65536


def send_msg(sock, header: dict, payload: bytes = b"", progress_cb=None) -> None:
    header_bytes = json.dumps(header).encode("utf-8")
    sock.sendall(struct.pack(">I", len(header_bytes)))
    sock.sendall(header_bytes)
    if not payload:
        return
    total = len(payload)
    sent = 0
    view = memoryview(payload)
    while sent < total:
        end = min(sent + CHUNK_SIZE, total)
        sock.sendall(view[sent:end])
        sent = end
        if progress_cb:
            progress_cb(sent, total)


def recv_exact(sock, n: int, progress_cb=None) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(CHUNK_SIZE, n - len(buf)))
        if not chunk:
            raise ConnectionError("Connection closed unexpectedly")
        buf.extend(chunk)
        if progress_cb:
            progress_cb(len(buf), n)
    return bytes(buf)


def recv_header(sock) -> dict:
    length_bytes = recv_exact(sock, 4)
    length = struct.unpack(">I", length_bytes)[0]
    header_bytes = recv_exact(sock, length)
    return json.loads(header_bytes.decode("utf-8"))


def safe_filename(name: str) -> str:
    """Strip any path components so a client can never write/read outside storage_dir."""
    name = os.path.basename(str(name).replace("\\", "/"))
    if not name or name in (".", ".."):
        raise ValueError(f"Invalid filename: {name!r}")
    return name
