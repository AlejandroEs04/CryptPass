# Cryptpass

Password-protected, encrypted file transfer between a Windows PC (GUI client)
and an Ubuntu server (command-line only, Python or Docker).

## Contents

- [How it works](#how-it-works)
- [Project layout](#project-layout)
- [Prerequisites](#prerequisites)
- [1. Configure](#1-configure)
- [2. Install & run the server (Ubuntu)](#2-install--run-the-server-ubuntu)
  - [Option A: Python + venv](#option-a-python--venv)
  - [Option B: systemd (persistent, Python)](#option-b-systemd-persistent-python)
  - [Option C: Docker](#option-c-docker)
- [3. Install & run the client (Windows)](#3-install--run-the-client-windows)
- [Security notes](#security-notes)

## How it works

- Files are encrypted **on the sending side** with AES-256-GCM, using a key
  derived from your shared password (PBKDF2-HMAC-SHA256, 390,000 iterations,
  random salt per file). The server only ever stores/relays encrypted bytes
  — it does not need the password to hold or forward files.
- The password also authenticates each connection via an HMAC
  challenge-response, so it is never sent over the network in the clear.
- Designed for a trusted network path (LAN, Tailscale, WireGuard, etc.) — see
  [Security notes](#security-notes) before exposing the server to the open
  internet.

## Project layout

```
Cryptpass/
  shared/                     # protocol + crypto, used by both sides
  server/                     # Ubuntu, CLI only
    server.py
    config.example.json       # template — copy to config.json and edit
    cryptpass.service.example # optional systemd unit template
  client/                     # Windows, CustomTkinter GUI
    client_gui.py
    client_core.py
    config.example.json       # template — copy to config.json and edit
  Dockerfile                  # builds the server image
  .dockerignore
  requirements-server.txt
  requirements-client.txt
```

`config.json` files (real password/host) are git-ignored on purpose — only
the `*.example.json` templates are committed to this repo.

## Prerequisites

| | Server (Ubuntu) | Client (Windows) |
|---|---|---|
| Python route | Python 3.9+, `pip` | Python 3.9+, `pip` |
| Docker route | Docker Engine | — (client has no container option; it's a desktop GUI) |

Get the code onto both machines, e.g.:

```bash
git clone <this-repo-url> Cryptpass
```

(or `scp -r`/copy the folder some other way onto the Ubuntu box, and clone/copy
it onto Windows too).

## 1. Configure

Both sides need a config file created from the provided template, with the
**same password** on each end.

**Server** — on the Ubuntu machine:

```bash
cd Cryptpass
cp server/config.example.json server/config.json
nano server/config.json
```

```json
{
  "password": "put-a-strong-shared-password-here",
  "bind_host": "0.0.0.0",
  "port": 5050,
  "storage_dir": "storage"
}
```

**Client** — on the Windows machine:

```powershell
cd Cryptpass
copy client\config.example.json client\config.json
notepad client\config.json
```

```json
{
  "host": "192.168.1.50",
  "port": 5050
}
```

Set `"host"` to the Ubuntu server's LAN/VPN IP address. The client config
intentionally has no password field — you type the password into the GUI
each session, so it's never written to disk on the Windows side.

## 2. Install & run the server (Ubuntu)

Pick one of the three options below.

### Option A: Python + venv

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-server.txt

python3 server/server.py --config server/config.json
```

Leave this running in the foreground to confirm it starts cleanly (you
should see `Cryptpass server listening on 0.0.0.0:5050`), then `Ctrl+C` it
and move to Option B or C to run it unattended — or just keep it running in
a `tmux`/`screen` session if that's enough for your use case.

Open the port in the firewall if `ufw` is active:

```bash
sudo ufw allow 5050/tcp
```

### Option B: systemd (persistent, Python)

Runs the same Python process as Option A, but as a background service that
survives reboots and restarts on crash.

```bash
cp server/cryptpass.service.example /etc/systemd/system/cryptpass.service
sudo nano /etc/systemd/system/cryptpass.service   # fill in YOUR_USERNAME and paths
sudo systemctl daemon-reload
sudo systemctl enable --now cryptpass
sudo systemctl status cryptpass
journalctl -u cryptpass -f      # live logs
```

### Option C: Docker

No local Python install needed on the server — everything runs in the
container.

```bash
docker build -t cryptpass-server .

docker run -d \
  --name cryptpass \
  --restart unless-stopped \
  -p 5050:5050 \
  -v "$(pwd)/server/config.json:/app/server/config.json:ro" \
  -v cryptpass_storage:/app/storage \
  cryptpass-server
```

- `server/config.json` is bind-mounted **read-only** so the password never
  gets baked into the image.
- `cryptpass_storage` is a named Docker volume holding the encrypted `.enc`
  files, so they survive container restarts/upgrades. Swap it for a bind
  mount (e.g. `-v /srv/cryptpass-storage:/app/storage`) to keep the files on
  the host filesystem directly.
- `--restart unless-stopped` gives you the same "survives reboot" behavior
  as Option B — use Docker or systemd, not both.
- Logs: `docker logs -f cryptpass`
- Firewall: same as Option A, `sudo ufw allow 5050/tcp`.

---

Whichever option you use, uploaded files are stored as `<name>.enc` inside
`storage/` (or the Docker volume) — they are ciphertext, unreadable without
the password.

## 3. Install & run the client (Windows)

1. Install Python 3.9+ from [python.org](https://www.python.org/) (check
   "Add python.exe to PATH" during install).
2. In PowerShell, from the project folder:

   ```powershell
   pip install -r requirements-client.txt
   ```

   (config.json was already created in [step 1](#1-configure) — if you
   skipped it, do that now.)

3. Launch the GUI:

   ```powershell
   python client\client_gui.py
   ```

4. Enter the shared password, click **Connect / Refresh List**, then use
   **Send File to Server...** or **Download Selected File...**.

## Security notes

- Built for a trusted network path (LAN/VPN). The socket connection itself
  is not TLS-wrapped; only the file contents and the auth handshake are
  protected. If you ever expose the server port directly to the open
  internet, add a TLS layer (e.g. `stunnel`, or run it over a WireGuard/
  Tailscale tunnel) rather than relying on file-level encryption alone.
- Anyone with the password can list filenames, upload, and download — there
  is no per-user access control. It's meant for one person moving files
  between their own two machines.
- Files are read fully into memory to encrypt/decrypt, so this isn't tuned
  for huge (multi-GB) files — fine for typical documents, archives, media.
- Losing the password means losing access to previously uploaded files —
  there is no recovery mechanism, by design.
- Before pushing to GitHub, double-check `git status` shows no `config.json`
  staged (only `config.example.json` should ever be tracked) — `.gitignore`
  in this repo already excludes it, but it's worth a glance the first time.
