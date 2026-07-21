"""Network + encryption logic for the Windows client (no UI code here).

Each operation opens its own short-lived authenticated connection:
connect -> HMAC challenge/response auth -> one command -> BYE -> close.
That keeps the GUI layer free of connection-state bookkeeping.
"""

import socket
from pathlib import Path

from shared import protocol
from shared.crypto_utils import compute_challenge_response, decrypt_bytes, encrypt_bytes


class CryptpassError(Exception):
    pass


def _connect_and_auth(host: str, port: int, password: str, timeout: float = 10.0) -> socket.socket:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        raise CryptpassError(f"Could not connect to {host}:{port} ({e})") from e
    sock.settimeout(None)

    header = protocol.recv_header(sock)
    if header.get("cmd") != "CHALLENGE":
        sock.close()
        raise CryptpassError(f"Unexpected server response: {header}")

    nonce = bytes.fromhex(header["nonce"])
    response = compute_challenge_response(password, nonce)
    protocol.send_msg(sock, {"cmd": "AUTH", "response": response})

    result = protocol.recv_header(sock)
    if result.get("cmd") != "AUTH_OK":
        sock.close()
        raise CryptpassError("Authentication failed: wrong password or server rejected the connection.")
    return sock


def _bye(sock: socket.socket) -> None:
    try:
        protocol.send_msg(sock, {"cmd": "BYE"})
    except OSError:
        pass
    finally:
        sock.close()


def list_files(host: str, port: int, password: str) -> list:
    sock = _connect_and_auth(host, port, password)
    try:
        protocol.send_msg(sock, {"cmd": "LIST"})
        result = protocol.recv_header(sock)
        if result.get("cmd") != "LIST_RESULT":
            raise CryptpassError(f"Unexpected response: {result}")
        return result["files"]
    finally:
        _bye(sock)


def upload_file(host: str, port: int, password: str, local_path: str, progress_cb=None) -> None:
    p = Path(local_path)
    plaintext = p.read_bytes()
    filename = p.name
    blob = encrypt_bytes(plaintext, password, aad=filename.encode("utf-8"))

    sock = _connect_and_auth(host, port, password)
    try:
        protocol.send_msg(
            sock,
            {"cmd": "UPLOAD", "filename": filename, "size": len(blob)},
            blob,
            progress_cb=progress_cb,
        )
        result = protocol.recv_header(sock)
        if result.get("cmd") != "UPLOAD_OK":
            raise CryptpassError(f"Server rejected upload: {result}")
    finally:
        _bye(sock)


def download_file(host: str, port: int, password: str, remote_name: str, save_path: str, progress_cb=None) -> None:
    sock = _connect_and_auth(host, port, password)
    try:
        protocol.send_msg(sock, {"cmd": "DOWNLOAD", "filename": remote_name})
        header = protocol.recv_header(sock)
        if header.get("cmd") == "ERROR":
            raise CryptpassError(header.get("message", "Download failed"))
        if header.get("cmd") != "DOWNLOAD_RESULT":
            raise CryptpassError(f"Unexpected response: {header}")
        size = int(header["size"])
        blob = protocol.recv_exact(sock, size, progress_cb=progress_cb)
        plaintext = decrypt_bytes(blob, password, aad=remote_name.encode("utf-8"))
        Path(save_path).write_bytes(plaintext)
    finally:
        _bye(sock)
