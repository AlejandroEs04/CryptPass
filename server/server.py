#!/usr/bin/env python3
"""Cryptpass server: CLI-only, listens for encrypted file uploads/downloads.

Run on the Ubuntu machine:
    python3 server/server.py --config server/config.json

The server never sees plaintext file contents or the encryption key: files
arrive and leave as already-encrypted blobs. It only uses the shared
password to authenticate incoming connections (HMAC challenge-response).
"""

import argparse
import json
import logging
import os
import socket
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared import protocol
from shared.crypto_utils import verify_challenge_response

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("cryptpass-server")


def load_config(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def handle_client(conn: socket.socket, addr, password: str, storage_dir: Path) -> None:
    peer = f"{addr[0]}:{addr[1]}"
    try:
        nonce = os.urandom(16)
        protocol.send_msg(conn, {"cmd": "CHALLENGE", "nonce": nonce.hex()})

        auth_header = protocol.recv_header(conn)
        if auth_header.get("cmd") != "AUTH" or not verify_challenge_response(
            password, nonce, auth_header.get("response", "")
        ):
            protocol.send_msg(conn, {"cmd": "AUTH_FAIL"})
            log.warning("Authentication failed from %s", peer)
            return

        protocol.send_msg(conn, {"cmd": "AUTH_OK"})
        log.info("Authenticated %s", peer)

        while True:
            header = protocol.recv_header(conn)
            cmd = header.get("cmd")

            if cmd == "BYE":
                break

            elif cmd == "LIST":
                files = []
                for p in sorted(storage_dir.glob("*.enc")):
                    st = p.stat()
                    files.append({
                        "name": p.stem,
                        "size": st.st_size,
                        "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                    })
                protocol.send_msg(conn, {"cmd": "LIST_RESULT", "files": files})

            elif cmd == "UPLOAD":
                try:
                    name = protocol.safe_filename(header["filename"])
                    size = int(header["size"])
                except (KeyError, ValueError) as e:
                    protocol.send_msg(conn, {"cmd": "ERROR", "message": str(e)})
                    continue
                data = protocol.recv_exact(conn, size)
                dest = storage_dir / f"{name}.enc"
                tmp = storage_dir / f"{name}.enc.tmp"
                tmp.write_bytes(data)
                tmp.replace(dest)
                log.info("Received %s (%d bytes) from %s", name, size, peer)
                protocol.send_msg(conn, {"cmd": "UPLOAD_OK"})

            elif cmd == "DOWNLOAD":
                try:
                    name = protocol.safe_filename(header["filename"])
                except (KeyError, ValueError) as e:
                    protocol.send_msg(conn, {"cmd": "ERROR", "message": str(e)})
                    continue
                src = storage_dir / f"{name}.enc"
                if not src.is_file():
                    protocol.send_msg(conn, {"cmd": "ERROR", "message": "File not found"})
                    continue
                data = src.read_bytes()
                protocol.send_msg(conn, {"cmd": "DOWNLOAD_RESULT", "size": len(data)}, data)
                log.info("Sent %s (%d bytes) to %s", name, len(data), peer)

            else:
                protocol.send_msg(conn, {"cmd": "ERROR", "message": f"Unknown command: {cmd}"})

    except (ConnectionError, json.JSONDecodeError, OSError) as e:
        log.info("Connection with %s ended: %s", peer, e)
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Cryptpass server (Ubuntu, CLI)")
    parser.add_argument("--config", default=str(Path(__file__).resolve().parent / "config.json"),
                         help="Path to server config.json")
    parser.add_argument("--port", type=int, help="Override port from config")
    parser.add_argument("--bind", dest="bind_host", help="Override bind address from config")
    parser.add_argument("--storage-dir", help="Override storage directory from config")
    args = parser.parse_args()

    config_path = Path(args.config)
    if not config_path.is_file():
        log.error("Config file not found: %s", config_path)
        log.error("Copy server/config.example.json to server/config.json and edit it first.")
        sys.exit(1)

    config = load_config(config_path)
    if "password" not in config or not config["password"]:
        log.error("server/config.json must set a non-empty \"password\".")
        sys.exit(1)

    password = config["password"]
    bind_host = args.bind_host or config.get("bind_host", "0.0.0.0")
    port = args.port or config.get("port", 5050)
    storage_dir = Path(args.storage_dir or config.get("storage_dir", "storage")).resolve()
    storage_dir.mkdir(parents=True, exist_ok=True)

    if password == "changeme-please":
        log.warning("You are using the default example password! Edit server/config.json before real use.")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((bind_host, port))
        srv.listen(5)
        log.info("Cryptpass server listening on %s:%d", bind_host, port)
        log.info("Storage directory: %s", storage_dir)
        try:
            while True:
                conn, addr = srv.accept()
                t = threading.Thread(target=handle_client, args=(conn, addr, password, storage_dir), daemon=True)
                t.start()
        except KeyboardInterrupt:
            log.info("Shutting down.")


if __name__ == "__main__":
    main()
