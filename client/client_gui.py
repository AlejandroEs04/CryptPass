#!/usr/bin/env python3
"""Cryptpass Windows client: CustomTkinter GUI for encrypted file transfer.

Run:
    python client/client_gui.py
"""

import json
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from client import client_core

CONFIG_PATH = Path(__file__).resolve().parent / "config.json"

ctk.set_appearance_mode("System")
ctk.set_default_color_theme("blue")


def load_client_config() -> dict:
    if CONFIG_PATH.is_file():
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"host": "", "port": 5050}


class CryptpassApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Cryptpass - Encrypted File Transfer")
        self.geometry("760x560")
        self.minsize(680, 480)

        self.result_queue = queue.Queue()
        cfg = load_client_config()

        # --- Connection frame ---
        conn_frame = ctk.CTkFrame(self)
        conn_frame.pack(fill="x", padx=12, pady=(12, 6))

        ctk.CTkLabel(conn_frame, text="Server host:").grid(row=0, column=0, padx=6, pady=8, sticky="e")
        self.host_entry = ctk.CTkEntry(conn_frame, width=160)
        self.host_entry.insert(0, cfg.get("host", ""))
        self.host_entry.grid(row=0, column=1, padx=6, pady=8, sticky="w")

        ctk.CTkLabel(conn_frame, text="Port:").grid(row=0, column=2, padx=6, pady=8, sticky="e")
        self.port_entry = ctk.CTkEntry(conn_frame, width=70)
        self.port_entry.insert(0, str(cfg.get("port", 5050)))
        self.port_entry.grid(row=0, column=3, padx=6, pady=8, sticky="w")

        ctk.CTkLabel(conn_frame, text="Password:").grid(row=0, column=4, padx=6, pady=8, sticky="e")
        self.password_entry = ctk.CTkEntry(conn_frame, width=160, show="*")
        self.password_entry.grid(row=0, column=5, padx=6, pady=8, sticky="w")

        self.refresh_btn = ctk.CTkButton(conn_frame, text="Connect / Refresh List", command=self.on_refresh)
        self.refresh_btn.grid(row=0, column=6, padx=12, pady=8)

        # --- File list ---
        list_frame = ctk.CTkFrame(self)
        list_frame.pack(fill="both", expand=True, padx=12, pady=6)

        columns = ("name", "size", "modified")
        self.tree = ttk.Treeview(list_frame, columns=columns, show="headings", selectmode="browse")
        self.tree.heading("name", text="File name")
        self.tree.heading("size", text="Size (bytes)")
        self.tree.heading("modified", text="Modified on server")
        self.tree.column("name", width=340)
        self.tree.column("size", width=120, anchor="e")
        self.tree.column("modified", width=200, anchor="center")
        self.tree.pack(fill="both", expand=True, side="left", padx=(0, 6), pady=6)

        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(fill="y", side="right", pady=6)

        # --- Action buttons ---
        action_frame = ctk.CTkFrame(self)
        action_frame.pack(fill="x", padx=12, pady=6)

        self.send_btn = ctk.CTkButton(action_frame, text="Send File to Server...", command=self.on_send)
        self.send_btn.pack(side="left", padx=6, pady=8)

        self.download_btn = ctk.CTkButton(action_frame, text="Download Selected File...", command=self.on_download)
        self.download_btn.pack(side="left", padx=6, pady=8)

        self.progress = ctk.CTkProgressBar(action_frame)
        self.progress.set(0)
        self.progress.pack(side="left", fill="x", expand=True, padx=12, pady=8)

        # --- Log box ---
        self.log_box = ctk.CTkTextbox(self, height=120)
        self.log_box.pack(fill="x", padx=12, pady=(6, 12))
        self.log_box.configure(state="disabled")

        self.after(100, self._poll_queue)

    # ---------- helpers ----------
    def log(self, message: str) -> None:
        self.log_box.configure(state="normal")
        self.log_box.insert("end", message + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def get_connection_params(self):
        host = self.host_entry.get().strip()
        port_str = self.port_entry.get().strip()
        password = self.password_entry.get()
        if not host or not port_str or not password:
            messagebox.showwarning("Missing info", "Host, port and password are all required.")
            return None
        try:
            port = int(port_str)
        except ValueError:
            messagebox.showwarning("Invalid port", "Port must be a number.")
            return None
        return host, port, password

    def set_busy(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        self.refresh_btn.configure(state=state)
        self.send_btn.configure(state=state)
        self.download_btn.configure(state=state)

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self.result_queue.get_nowait()
                if kind == "progress":
                    done, total = payload
                    self.progress.set(done / total if total else 0)
                elif kind == "log":
                    self.log(payload)
                elif kind == "list_result":
                    self._populate_tree(payload)
                    self.set_busy(False)
                    self.progress.set(0)
                elif kind == "done":
                    self.set_busy(False)
                    self.progress.set(0)
                    self.log(payload)
                elif kind == "error":
                    self.set_busy(False)
                    self.progress.set(0)
                    messagebox.showerror("Error", payload)
                    self.log(f"Error: {payload}")
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    def _populate_tree(self, files) -> None:
        for row in self.tree.get_children():
            self.tree.delete(row)
        for f in files:
            self.tree.insert("", "end", values=(f["name"], f["size"], f["modified"]))

    def _progress_cb(self, done, total) -> None:
        self.result_queue.put(("progress", (done, total)))

    # ---------- actions ----------
    def on_refresh(self) -> None:
        params = self.get_connection_params()
        if not params:
            return
        host, port, password = params
        self.set_busy(True)
        self.log(f"Connecting to {host}:{port} ...")

        def worker():
            try:
                files = client_core.list_files(host, port, password)
                self.result_queue.put(("list_result", files))
                self.result_queue.put(("log", f"Retrieved {len(files)} file(s) from server."))
            except Exception as e:
                self.result_queue.put(("error", str(e)))

        threading.Thread(target=worker, daemon=True).start()

    def on_send(self) -> None:
        params = self.get_connection_params()
        if not params:
            return
        host, port, password = params
        path = filedialog.askopenfilename(title="Choose file to send")
        if not path:
            return
        self.set_busy(True)
        self.log(f"Encrypting and sending {Path(path).name} ...")

        def worker():
            try:
                client_core.upload_file(host, port, password, path, progress_cb=self._progress_cb)
                self.result_queue.put(("done", f"Sent {Path(path).name} successfully."))
                files = client_core.list_files(host, port, password)
                self.result_queue.put(("list_result", files))
            except Exception as e:
                self.result_queue.put(("error", str(e)))

        threading.Thread(target=worker, daemon=True).start()

    def on_download(self) -> None:
        params = self.get_connection_params()
        if not params:
            return
        host, port, password = params
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("No selection", "Select a file from the list first.")
            return
        remote_name = self.tree.item(selection[0], "values")[0]
        save_path = filedialog.asksaveasfilename(title="Save decrypted file as", initialfile=remote_name)
        if not save_path:
            return
        self.set_busy(True)
        self.log(f"Downloading and decrypting {remote_name} ...")

        def worker():
            try:
                client_core.download_file(host, port, password, remote_name, save_path, progress_cb=self._progress_cb)
                self.result_queue.put(("done", f"Saved to {save_path}"))
            except Exception as e:
                self.result_queue.put(("error", str(e)))

        threading.Thread(target=worker, daemon=True).start()


def main() -> None:
    app = CryptpassApp()
    app.mainloop()


if __name__ == "__main__":
    main()
