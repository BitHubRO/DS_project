# client.py
"""
Two‑Factor Password Manager
============================
Stores: site, username, password, and optional notes.
Features:
  - Two‑factor unlock (password + keyfile)
  - Multi‑user cloud sync (vault ID derived from public key)
  - Secure sharing of full entries
  - Random password generator
  - Breach detection (HaveIBeenPwned)
  - Copy password / show-password toggles
"""

import os
import sys
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from datetime import datetime
import random
import requests
import hashlib

from crypto_utils import (
    load_vault, save_vault,
    generate_keypair,
    encrypt_shared_entry, decrypt_shared_entry,
    check_password_pwned,
)

SERVER_URL = 'http://127.0.0.1:5000'

# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def center(win, w, h):
    win.update_idletasks()
    sw = win.winfo_screenwidth()
    sh = win.winfo_screenheight()
    win.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")

def load_keyfile(path: str) -> bytes:
    with open(path, 'r') as f:
        lines = f.readlines()
    hex_key = lines[-1].strip()
    if len(hex_key) != 64:
        raise ValueError("Keyfile corrupt: hex key must be 64 characters.")
    return bytes.fromhex(hex_key)

def create_keyfile(path: str) -> bytes:
    key = os.urandom(32)
    now = datetime.now().strftime('%H:%M, %d/%m/%Y')
    with open(path, 'w') as f:
        f.write(f"Look at this! You created your account on {now}! Time flies :>\n{key.hex()}\n")
    return key

def generate_password(length=None):
    """
    Generate a random password using current timestamp as seed.
    Length: 15–25 if None, otherwise given length.
    Characters: A‑Z, a‑z, 0‑9, !@$#
    """
    allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@$#"
    seed = int(datetime.now().timestamp() * 1_000_000)
    rng = random.Random(seed)
    if length is None:
        length = rng.randint(15, 25)
    return ''.join(rng.choice(allowed) for _ in range(length))

def vault_id_from_pubkey(pub_hex: str) -> str:
    """Derive a unique vault ID from the public key (first 16 hex chars of SHA‑256)."""
    h = hashlib.sha256(pub_hex.encode()).hexdigest()
    return h[:16]

# ─────────────────────────────────────────────
# Login Dialog
# ─────────────────────────────────────────────

class LoginDialog(tk.Toplevel):
    def __init__(self, parent, data_dir: str):
        super().__init__(parent)
        self.data_dir   = data_dir
        self.vault_file  = os.path.join(data_dir, 'vault.enc')
        self.keyfile_path = os.path.join(data_dir, 'creation.txt')
        self.result_password  = None
        self.result_keyfile   = None

        self.new_vault = not os.path.exists(self.vault_file)

        self.title("Password Manager – Unlock")
        self.resizable(False, False)
        self.grab_set()
        center(self, 450, 280)
        self._build()
        self.protocol("WM_DELETE_WINDOW", self._cancel)

    def _build(self):
        pad = dict(padx=12, pady=6)

        tk.Label(self, text="🔐  Unlock Vault",
                 font=("Segoe UI", 14, "bold")).grid(row=0, column=0,
                 columnspan=3, pady=(14, 8))

        tk.Label(self, text="Master password:").grid(row=1, column=0, sticky="e", **pad)
        self.pw_var = tk.StringVar()
        pw_entry = tk.Entry(self, textvariable=self.pw_var, show="●", width=28)
        pw_entry.grid(row=1, column=1, columnspan=2, sticky="w", **pad)
        pw_entry.focus_set()

        tk.Label(self, text="Keyfile:").grid(row=2, column=0, sticky="e", **pad)
        self.kf_var = tk.StringVar(value=self.keyfile_path)
        tk.Entry(self, textvariable=self.kf_var, width=22).grid(row=2, column=1, sticky="ew", **pad)
        tk.Button(self, text="Browse…", command=self._browse).grid(row=2, column=2, padx=(0,12))

        if self.new_vault:
            info_label = tk.Label(self, text="No vault found – a new keyfile will be created.",
                                  fg="gray", font=("Segoe UI", 8))
            info_label.grid(row=3, column=0, columnspan=3)
            btn_text, btn_cmd = "Create Vault", self._create
        else:
            btn_text, btn_cmd = "Unlock", self._unlock

        btn_frame = tk.Frame(self)
        btn_frame.grid(row=4, column=0, columnspan=3, pady=16)
        tk.Button(btn_frame, text=btn_text, width=14, command=btn_cmd,
                  bg="#2d6a4f", fg="white").pack(side="left", padx=6)
        tk.Button(btn_frame, text="Cancel", width=10,
                  command=self._cancel).pack(side="left", padx=6)

        self.columnconfigure(1, weight=1)

    def _browse(self):
        path = filedialog.askopenfilename(
            title="Select keyfile",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if path:
            self.kf_var.set(path)
            self.keyfile_path = path

    def _create(self):
        pw = self.pw_var.get().strip()
        if not pw:
            messagebox.showerror("Error", "Master password cannot be empty.", parent=self)
            return
        try:
            key = create_keyfile(self.keyfile_path)
            messagebox.showinfo("Keyfile Created",
                f"Saved to:\n{self.keyfile_path}\n\nGuard it like your life depends on it!",
                parent=self)
        except Exception as e:
            messagebox.showerror("Error", f"Could not create keyfile:\n{e}", parent=self)
            return

        vault = {"passwords": {}, "my_pub_key": None, "my_priv_key": None, "contacts": {}}
        priv, pub = generate_keypair()
        vault["my_pub_key"] = pub
        vault["my_priv_key"] = priv
        try:
            save_vault(self.vault_file, vault, pw, key)
        except Exception as e:
            messagebox.showerror("Error", f"Could not save vault:\n{e}", parent=self)
            return

        self.result_password = pw
        self.result_keyfile  = key
        self.destroy()

    def _unlock(self):
        pw = self.pw_var.get().strip()
        if not pw:
            messagebox.showerror("Error", "Enter the master password.", parent=self)
            return
        try:
            key = load_keyfile(self.kf_var.get())
        except FileNotFoundError:
            messagebox.showerror("Error", f"Keyfile not found:\n{self.kf_var.get()}", parent=self)
            return
        except Exception as e:
            messagebox.showerror("Error", f"Invalid keyfile:\n{e}", parent=self)
            return
        try:
            load_vault(self.vault_file, pw, key)   # validate
        except Exception:
            messagebox.showerror("Error",
                "Wrong password or keyfile – vault cannot be decrypted.", parent=self)
            return

        self.result_password = pw
        self.result_keyfile  = key
        self.destroy()

    def _cancel(self):
        self.destroy()


# ─────────────────────────────────────────────
# Main Application
# ─────────────────────────────────────────────

class App(tk.Tk):
    def __init__(self, data_dir: str, master_password: str, keyfile_data: bytes):
        super().__init__()
        self.data_dir        = data_dir
        self.vault_file      = os.path.join(data_dir, 'vault.enc')
        self.master_password = master_password
        self.keyfile_data    = keyfile_data
        self.vault           = load_vault(self.vault_file, master_password, keyfile_data)

        # Validate key pair
        try:
            pub_hex = self.vault.get("my_pub_key")
            priv_hex = self.vault.get("my_priv_key")
            if pub_hex and priv_hex:
                from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
                from cryptography.hazmat.primitives import serialization
                priv_obj = X25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
                derived_pub = priv_obj.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                ).hex()
                if derived_pub != pub_hex:
                    messagebox.showerror("Key Error",
                        "Your public/private key pair is corrupted.\n"
                        "Please re-create your vault or restore from backup.")
                    self.destroy()
                    return
        except Exception as e:
            messagebox.showerror("Key Error", f"Key validation failed: {e}")
            self.destroy()
            return

        # Compute vault ID from public key (used for sync)
        self.vault_id = vault_id_from_pubkey(pub_hex) if pub_hex else None

        self.title("Two‑Factor Password Manager")
        center(self, 860, 600)
        self.protocol("WM_DELETE_WINDOW", self._quit)
        self._style()
        self._build()
        self._refresh()

    # ── Styling ──────────────────────────────
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        self.configure(bg="#1e1e2e")
        s.configure("TFrame",        background="#1e1e2e")
        s.configure("TLabel",        background="#1e1e2e", foreground="#cdd6f4",
                                     font=("Segoe UI", 10))
        s.configure("TButton",       font=("Segoe UI", 9), padding=4)
        s.configure("Header.TLabel", font=("Segoe UI", 13, "bold"),
                                     foreground="#cba6f7")
        s.configure("Site.TLabel",   foreground="#89dceb", font=("Segoe UI", 10))
        s.configure("TEntry",        fieldbackground="#313244", foreground="#cdd6f4",
                                     insertcolor="#cdd6f4")
        s.configure("TLabelframe",   background="#1e1e2e", foreground="#cdd6f4")
        s.configure("TLabelframe.Label", background="#1e1e2e", foreground="#cba6f7",
                                         font=("Segoe UI", 10, "bold"))

    # ── Layout ───────────────────────────────
    def _build(self):
        # Top toolbar
        toolbar = ttk.Frame(self, padding=(10, 6))
        toolbar.pack(fill="x")

        def btn(text, cmd, color="#45475a"):
            b = tk.Button(toolbar, text=text, command=cmd,
                          bg=color, fg="white", relief="flat",
                          font=("Segoe UI", 9), padx=10, pady=4,
                          activebackground="#585b70", activeforeground="white",
                          cursor="hand2")
            b.pack(side="left", padx=3)
            return b

        btn("⬆ Sync", self._sync_dialog, "#1e66f5")
        btn("🔗 Share", self._share_dialog, "#7287fd")
        btn("🛡 Breach Check", self._breach_check, "#e64553")
        btn("👥 Contacts", self._contacts_dialog, "#40a02b")

        # Search bar
        search_frame = ttk.Frame(self, padding=(10, 4))
        search_frame.pack(fill="x")
        ttk.Label(search_frame, text="Search:").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._refresh())
        ttk.Entry(search_frame, textvariable=self.search_var, width=30).pack(side="left", padx=8)
        tk.Button(search_frame, text="＋  Add Password", command=self._add_dialog,
                  bg="#a6e3a1", fg="#1e1e2e", relief="flat", font=("Segoe UI", 9, "bold"),
                  padx=10, pady=4, cursor="hand2").pack(side="right", padx=4)

        # Password list
        list_outer = ttk.LabelFrame(self, text="  Stored Passwords  ", padding=6)
        list_outer.pack(fill="both", expand=True, padx=10, pady=(4, 10))

        # Canvas + scrollbar for scrollable list
        self.canvas = tk.Canvas(list_outer, bg="#1e1e2e", highlightthickness=0)
        sb = ttk.Scrollbar(list_outer, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.list_frame = tk.Frame(self.canvas, bg="#1e1e2e")
        self.canvas_window = self.canvas.create_window((0, 0), window=self.list_frame, anchor="nw")

        self.list_frame.bind("<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>",
            lambda e: self.canvas.itemconfig(self.canvas_window, width=e.width))
        self.canvas.bind_all("<MouseWheel>",
            lambda e: self.canvas.yview_scroll(-1*(e.delta//120), "units"))

    # ── Password list ─────────────────────────
    def _refresh(self):
        for w in self.list_frame.winfo_children():
            w.destroy()

        query = self.search_var.get().lower()
        passwords = self.vault.get("passwords", {})

        if not passwords:
            tk.Label(self.list_frame, text="No passwords stored yet.",
                     bg="#1e1e2e", fg="#6c7086",
                     font=("Segoe UI", 11)).pack(pady=30)
            return

        # Header row
        hdr = tk.Frame(self.list_frame, bg="#313244")
        hdr.pack(fill="x", padx=4, pady=(0, 2))
        for text, w in [("Site", 22), ("Username", 18), ("Password", 16), ("Actions", 14)]:
            tk.Label(hdr, text=text, width=w, bg="#313244", fg="#cba6f7",
                     font=("Segoe UI", 9, "bold"), anchor="w").pack(side="left", padx=6, pady=3)

        for site_key, entry in passwords.items():
            if query and (query not in entry.get("site", "").lower() and
                          query not in entry.get("username", "").lower()):
                continue
            self._password_row(site_key, entry)

    def _password_row(self, site_key, entry):
        display_site = entry.get("site", site_key)
        username = entry.get("username", "")
        password = entry.get("password", "")

        row = tk.Frame(self.list_frame, bg="#181825")
        row.pack(fill="x", padx=4, pady=1)

        tk.Label(row, text=display_site, width=22, bg="#181825", fg="#89dceb",
                 font=("Segoe UI", 10), anchor="w").pack(side="left", padx=6, pady=5)
        tk.Label(row, text=username, width=18, bg="#181825", fg="#f5c2e7",
                 font=("Segoe UI", 9), anchor="w").pack(side="left", padx=6)

        pwd_var = tk.StringVar(value="••••••••")
        tk.Label(row, textvariable=pwd_var, width=16, bg="#181825", fg="#a6e3a1",
                 font=("Courier New", 10), anchor="w").pack(side="left", padx=6)

        def reveal(v=pwd_var, p=password):
            v.set(p)
            self.after(3000, lambda: v.set("••••••••"))

        btn_cfg = dict(bg="#313244", fg="#cdd6f4", relief="flat", font=("Segoe UI", 9),
                       padx=6, pady=2, cursor="hand2", activebackground="#45475a")

        tk.Button(row, text="👁", command=reveal, **btn_cfg).pack(side="left", padx=2)

        # Copy password to clipboard
        def copy_pwd(p=password):
            self.clipboard_clear()
            self.clipboard_append(p)
        tk.Button(row, text="📋", command=copy_pwd, **btn_cfg).pack(side="left", padx=2)

        tk.Button(row, text="✏️", command=lambda k=site_key: self._edit_dialog(k),
                  **btn_cfg).pack(side="left", padx=2)
        tk.Button(row, text="🗑",
                  command=lambda k=site_key: self._delete(k),
                  **{**btn_cfg, "fg": "#f38ba8"}).pack(side="left", padx=2)

    # ── Add / Edit / Delete ───────────────────
    def _add_dialog(self):
        d = self._dialog("Add Password", 420, 300)

        tk.Label(d, text="Site:", bg="#1e1e2e", fg="#cdd6f4").grid(row=0, column=0, sticky="e", padx=10, pady=6)
        site_e = tk.Entry(d, width=28, bg="#313244", fg="#cdd6f4", insertbackground="white")
        site_e.grid(row=0, column=1, padx=8, pady=6)
        site_e.focus_set()

        tk.Label(d, text="Username:", bg="#1e1e2e", fg="#cdd6f4").grid(row=1, column=0, sticky="e", padx=10, pady=6)
        user_e = tk.Entry(d, width=28, bg="#313244", fg="#cdd6f4", insertbackground="white")
        user_e.grid(row=1, column=1, padx=8, pady=6)

        tk.Label(d, text="Password:", bg="#1e1e2e", fg="#cdd6f4").grid(row=2, column=0, sticky="e", padx=10, pady=6)
        pwd_frame = tk.Frame(d, bg="#1e1e2e")
        pwd_frame.grid(row=2, column=1, sticky="w")
        pwd_e = tk.Entry(pwd_frame, width=22, show="●", bg="#313244", fg="#cdd6f4", insertbackground="white")
        pwd_e.pack(side="left")

        # Show/hide toggle for password
        show_var = tk.BooleanVar(value=False)
        def toggle_show():
            pwd_e.config(show="" if show_var.get() else "●")
        tk.Checkbutton(pwd_frame, text="👁", variable=show_var, command=toggle_show,
                       bg="#313244", fg="#cdd6f4", selectcolor="#1e1e2e",
                       activebackground="#313244", activeforeground="#cdd6f4").pack(side="left", padx=2)

        # Generate button
        tk.Button(pwd_frame, text="🔄 Generate", command=lambda: (pwd_e.delete(0, "end"), pwd_e.insert(0, generate_password())),
                  bg="#89b4fa", fg="#1e1e2e", relief="flat", font=("Segoe UI", 8),
                  padx=4, pady=2, cursor="hand2").pack(side="left", padx=4)

        tk.Label(d, text="Details:", bg="#1e1e2e", fg="#cdd6f4").grid(row=3, column=0, sticky="ne", padx=10, pady=6)
        details_text = tk.Text(d, width=28, height=4, bg="#313244", fg="#cdd6f4", insertbackground="white")
        details_text.grid(row=3, column=1, padx=8, pady=6)

        def save():
            site = site_e.get().strip()
            user = user_e.get().strip()
            pwd = pwd_e.get()
            details = details_text.get("1.0", "end-1c").strip()
            if not site or not pwd:
                messagebox.showerror("Error", "Site and password are required.", parent=d)
                return
            self.vault.setdefault("passwords", {})[site] = {
                "site": site,
                "username": user,
                "password": pwd,
                "details": details,
            }
            self._save()
            self._refresh()
            d.destroy()

        tk.Button(d, text="Save", command=save, bg="#a6e3a1", fg="#1e1e2e",
                  relief="flat", width=12).grid(row=4, column=0, columnspan=2, pady=12)

    def _edit_dialog(self, site_key):
        entry = self.vault["passwords"].get(site_key)
        if not entry:
            return
        d = self._dialog(f"Edit – {entry.get('site', site_key)}", 420, 300)

        tk.Label(d, text="Site:", bg="#1e1e2e", fg="#cdd6f4").grid(row=0, column=0, sticky="e", padx=10, pady=6)
        site_e = tk.Entry(d, width=28, bg="#313244", fg="#cdd6f4", insertbackground="white")
        site_e.insert(0, entry.get("site", ""))
        site_e.grid(row=0, column=1, padx=8, pady=6)
        site_e.focus_set()

        tk.Label(d, text="Username:", bg="#1e1e2e", fg="#cdd6f4").grid(row=1, column=0, sticky="e", padx=10, pady=6)
        user_e = tk.Entry(d, width=28, bg="#313244", fg="#cdd6f4", insertbackground="white")
        user_e.insert(0, entry.get("username", ""))
        user_e.grid(row=1, column=1, padx=8, pady=6)

        tk.Label(d, text="Password:", bg="#1e1e2e", fg="#cdd6f4").grid(row=2, column=0, sticky="e", padx=10, pady=6)
        pwd_frame = tk.Frame(d, bg="#1e1e2e")
        pwd_frame.grid(row=2, column=1, sticky="w")
        pwd_e = tk.Entry(pwd_frame, width=22, show="●", bg="#313244", fg="#cdd6f4", insertbackground="white")
        pwd_e.insert(0, entry.get("password", ""))
        pwd_e.pack(side="left")

        # Show/hide toggle
        show_var = tk.BooleanVar(value=False)
        def toggle_show():
            pwd_e.config(show="" if show_var.get() else "●")
        tk.Checkbutton(pwd_frame, text="👁", variable=show_var, command=toggle_show,
                       bg="#313244", fg="#cdd6f4", selectcolor="#1e1e2e",
                       activebackground="#313244", activeforeground="#cdd6f4").pack(side="left", padx=2)

        # Generate button
        tk.Button(pwd_frame, text="🔄 Generate",
                  command=lambda: (pwd_e.delete(0, "end"), pwd_e.insert(0, generate_password())),
                  bg="#89b4fa", fg="#1e1e2e", relief="flat", font=("Segoe UI", 8),
                  padx=4, pady=2, cursor="hand2").pack(side="left", padx=4)

        tk.Label(d, text="Details:", bg="#1e1e2e", fg="#cdd6f4").grid(row=3, column=0, sticky="ne", padx=10, pady=6)
        details_text = tk.Text(d, width=28, height=4, bg="#313244", fg="#cdd6f4", insertbackground="white")
        details_text.insert("1.0", entry.get("details", ""))
        details_text.grid(row=3, column=1, padx=8, pady=6)

        def save():
            new_site = site_e.get().strip()
            user = user_e.get().strip()
            pwd = pwd_e.get()
            details = details_text.get("1.0", "end-1c").strip()
            if not new_site or not pwd:
                messagebox.showerror("Error", "Site and password are required.", parent=d)
                return
            if new_site != site_key:
                del self.vault["passwords"][site_key]
            self.vault["passwords"][new_site] = {
                "site": new_site,
                "username": user,
                "password": pwd,
                "details": details,
            }
            self._save()
            self._refresh()
            d.destroy()

        tk.Button(d, text="Save", command=save, bg="#a6e3a1", fg="#1e1e2e",
                  relief="flat", width=12).grid(row=4, column=0, columnspan=2, pady=12)

    def _delete(self, site_key):
        if messagebox.askyesno("Delete", f"Delete password for '{site_key}'?"):
            del self.vault["passwords"][site_key]
            self._save()
            self._refresh()

    # ── Sync ─────────────────────────────────
    def _sync_dialog(self):
        d = self._dialog("Sync with Cloud", 360, 180)
        tk.Label(d, text="Your vault ID (from public key):",
                 bg="#1e1e2e", fg="#cdd6f4").pack(pady=(10, 0))
        id_var = tk.StringVar(value=self.vault_id or "Not available")
        tk.Entry(d, textvariable=id_var, state="readonly", readonlybackground="#313244",
                 fg="#a6e3a1", font=("Courier New", 9), justify="center").pack(fill="x", padx=20)

        tk.Label(d, text="The server stores your encrypted vault under this ID.\n"
                         "It never sees your master password or keys.",
                 bg="#1e1e2e", fg="#6c7086", font=("Segoe UI", 8), justify="center").pack(pady=6)

        bf = tk.Frame(d, bg="#1e1e2e")
        bf.pack(pady=(4, 10))

        def upload():
            self._save()
            try:
                with open(self.vault_file, 'rb') as f:
                    r = requests.put(f'{SERVER_URL}/upload/{self.vault_id}',
                                     data=f.read(), timeout=5)
                if r.status_code == 200:
                    messagebox.showinfo("Sync", "Vault uploaded successfully.", parent=d)
                else:
                    messagebox.showerror("Sync", f"Upload failed (HTTP {r.status_code}).", parent=d)
            except Exception as e:
                messagebox.showerror("Sync", f"Connection error:\n{e}", parent=d)
            d.destroy()

        def download():
            try:
                r = requests.get(f'{SERVER_URL}/download/{self.vault_id}', timeout=5)
            except Exception as e:
                messagebox.showerror("Sync", f"Connection error:\n{e}", parent=d)
                d.destroy()
                return
            if r.status_code == 200:
                with open(self.vault_file, 'wb') as f:
                    f.write(r.content)
                try:
                    self.vault = load_vault(self.vault_file, self.master_password, self.keyfile_data)
                    self._refresh()
                    messagebox.showinfo("Sync", "Vault downloaded and decrypted.", parent=d)
                except Exception:
                    messagebox.showerror("Sync",
                        "Downloaded vault could not be decrypted.\n"
                        "Are you using the exact same master password and keyfile?", parent=d)
            elif r.status_code == 404:
                messagebox.showwarning("Sync", "No vault found on server for this ID.\n"
                                               "Upload your vault first.", parent=d)
            else:
                messagebox.showerror("Sync", f"Download failed (HTTP {r.status_code}).", parent=d)
            d.destroy()

        tk.Button(bf, text="⬆  Upload", command=upload, bg="#1e66f5", fg="white",
                  relief="flat", padx=14, pady=4).pack(side="left", padx=10)
        tk.Button(bf, text="⬇  Download", command=download, bg="#7287fd", fg="white",
                  relief="flat", padx=14, pady=4).pack(side="left", padx=10)

    # ── Breach Check ──────────────────────────
    def _breach_check(self):
        passwords = self.vault.get("passwords", {})
        if not passwords:
            messagebox.showinfo("Breach Check", "No passwords stored to check.")
            return

        d = self._dialog("Breach Check Results", 480, 320)
        tk.Label(d, text="Checking passwords against HaveIBeenPwned…",
                 bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        txt = tk.Text(d, bg="#181825", fg="#cdd6f4", relief="flat",
                      font=("Courier New", 10), state="disabled")
        txt.pack(fill="both", expand=True, padx=10, pady=4)

        def append(line):
            txt.configure(state="normal")
            txt.insert("end", line + "\n")
            txt.configure(state="disabled")
            txt.see("end")

        d.update()
        try:
            for site_key, entry in passwords.items():
                pwd = entry.get("password", "")
                count = check_password_pwned(pwd)
                display_name = entry.get("site", site_key)
                icon = (f"⚠  {display_name}: found in {count} breach(es)!"
                        if count else f"✓  {display_name}: not found in breaches")
                append(icon)
        except Exception as e:
            append(f"\nError: {e}")

        tk.Button(d, text="Close", command=d.destroy, bg="#313244", fg="white",
                  relief="flat", padx=12, pady=4).pack(pady=8)

    # ── Contacts ─────────────────────────────
    def _contacts_dialog(self):
        d = self._dialog("Manage Contacts", 500, 380)

        tk.Label(d, text="Your Contacts", bg="#1e1e2e", fg="#cba6f7",
                 font=("Segoe UI", 12, "bold")).pack(pady=(10, 4))

        # Public key display + copy
        my_key = self.vault.get("my_pub_key", "N/A")
        key_frame = tk.Frame(d, bg="#1e1e2e")
        key_frame.pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(key_frame, text="Your public key:", bg="#1e1e2e", fg="#cdd6f4",
                 font=("Segoe UI", 10)).pack(side="left")
        key_entry = tk.Entry(key_frame, width=45, bg="#181825", fg="#a6e3a1",
                             font=("Courier New", 8), relief="flat",
                             readonlybackground="#181825")
        key_entry.insert(0, my_key)
        key_entry.configure(state="readonly")
        key_entry.pack(side="left", padx=4, fill="x", expand=True)

        def copy_key():
            self.clipboard_clear()
            self.clipboard_append(my_key)
            messagebox.showinfo("Copied", "Public key copied to clipboard.", parent=d)

        tk.Button(key_frame, text="📋 Copy", command=copy_key,
                  bg="#313244", fg="white", relief="flat", padx=6,
                  activebackground="#45475a", cursor="hand2").pack(side="right", padx=4)

        # Contacts list
        cf = tk.Frame(d, bg="#1e1e2e")
        cf.pack(fill="both", expand=True, padx=12, pady=8)

        def rebuild():
            for w in cf.winfo_children():
                w.destroy()
            contacts = self.vault.get("contacts", {})
            if not contacts:
                tk.Label(cf, text="No contacts yet.", bg="#1e1e2e", fg="#6c7086").pack()
            for name, pub in contacts.items():
                row = tk.Frame(cf, bg="#181825")
                row.pack(fill="x", pady=1)
                tk.Label(row, text=name, width=16, bg="#181825", fg="#89dceb",
                         anchor="w", font=("Segoe UI", 10)).pack(side="left", padx=6, pady=4)
                tk.Label(row, text=str(pub)[:36]+"…", bg="#181825", fg="#cdd6f4",
                         font=("Courier New", 8)).pack(side="left", padx=4)
                tk.Button(row, text="Delete",
                          command=lambda n=name: delete(n),
                          bg="#e64553", fg="white", relief="flat",
                          font=("Segoe UI", 8), padx=6).pack(side="right", padx=6)

        def delete(name):
            if messagebox.askyesno("Delete", f"Remove '{name}'?", parent=d):
                del self.vault["contacts"][name]
                self._save()
                rebuild()

        rebuild()

        # Add contact
        af = tk.Frame(d, bg="#313244")
        af.pack(fill="x", padx=12, pady=(4, 12))
        tk.Label(af, text="Name:", bg="#313244", fg="#cdd6f4").pack(side="left", padx=4)
        name_e = tk.Entry(af, width=14, bg="#1e1e2e", fg="#cdd6f4", insertbackground="white")
        name_e.pack(side="left", padx=4, pady=6)
        tk.Label(af, text="Public key:", bg="#313244", fg="#cdd6f4").pack(side="left", padx=4)
        key_e = tk.Entry(af, width=24, bg="#1e1e2e", fg="#cdd6f4", insertbackground="white")
        key_e.pack(side="left", padx=4)

        def add():
            n = name_e.get().strip()
            k = key_e.get().strip()
            if not n or not k:
                messagebox.showerror("Error", "Both fields required.", parent=d)
                return
            if len(k) != 64:
                messagebox.showerror("Error", "Public key must be exactly 64 hex characters.", parent=d)
                return
            self.vault.setdefault("contacts", {})[n] = k
            self._save()
            name_e.delete(0, "end")
            key_e.delete(0, "end")
            rebuild()

        tk.Button(af, text="Add", command=add, bg="#40a02b", fg="white",
                  relief="flat", padx=10, pady=4).pack(side="left", padx=6)

    # ── Share ─────────────────────────────────
    def _share_dialog(self):
        d = self._dialog("Share a Password", 520, 380)

        tk.Label(d, text="Send an Encrypted Entry to a Contact",
                 bg="#1e1e2e", fg="#cba6f7",
                 font=("Segoe UI", 12, "bold")).pack(pady=(10, 6))

        contacts = list(self.vault.get("contacts", {}).keys())
        sites    = list(self.vault.get("passwords", {}).keys())

        top = tk.Frame(d, bg="#1e1e2e")
        top.pack(fill="x", padx=14, pady=4)

        tk.Label(top, text="Contact:", bg="#1e1e2e", fg="#cdd6f4").grid(row=0, column=0, sticky="e", padx=6, pady=4)
        contact_var = tk.StringVar(value=contacts[0] if contacts else "")
        ttk.Combobox(top, textvariable=contact_var, values=contacts,
                     state="readonly", width=20).grid(row=0, column=1, sticky="w")

        tk.Label(top, text="Site:", bg="#1e1e2e", fg="#cdd6f4").grid(row=1, column=0, sticky="e", padx=6, pady=4)
        site_var = tk.StringVar(value=sites[0] if sites else "")
        ttk.Combobox(top, textvariable=site_var, values=sites,
                     state="readonly", width=20).grid(row=1, column=1, sticky="w")

        blob_var = tk.StringVar()

        def do_share():
            c = contact_var.get()
            s = site_var.get()
            if not c or not s:
                messagebox.showerror("Error", "Select a contact and a site.", parent=d)
                return
            entry = self.vault["passwords"].get(s)
            if not entry:
                messagebox.showerror("Error", "Selected site has no entry.", parent=d)
                return
            import json
            plain = json.dumps(entry)
            try:
                enc = encrypt_shared_entry(
                    plain,
                    self.vault["contacts"][c],
                    self.vault["my_priv_key"])
                blob_var.set(enc)
            except Exception as e:
                messagebox.showerror("Error", f"Encryption failed:\n{e}", parent=d)

        tk.Button(d, text="Encrypt & Show Blob", command=do_share,
                  bg="#7287fd", fg="white", relief="flat",
                  padx=12, pady=4).pack(pady=4)

        tk.Label(d, text="Encrypted blob (copy and send to contact):",
                 bg="#1e1e2e", fg="#cdd6f4").pack(anchor="w", padx=14)

        blob_row = tk.Frame(d, bg="#1e1e2e")
        blob_row.pack(fill="x", padx=14, pady=4)
        blob_entry = tk.Entry(blob_row, textvariable=blob_var, width=55,
                              bg="#181825", fg="#a6e3a1",
                              font=("Courier New", 8), insertbackground="white")
        blob_entry.pack(side="left", fill="x", expand=True)

        def copy_blob():
            blob = blob_var.get()
            if blob:
                self.clipboard_clear()
                self.clipboard_append(blob)
                messagebox.showinfo("Copied", "Encrypted blob copied to clipboard.", parent=d)

        tk.Button(blob_row, text="📋 Copy", command=copy_blob,
                  bg="#313244", fg="white", relief="flat", padx=6,
                  activebackground="#45475a", cursor="hand2").pack(side="right", padx=4)

        ttk.Separator(d).pack(fill="x", padx=14, pady=8)

        tk.Label(d, text="Receive – paste a blob from a contact:",
                 bg="#1e1e2e", fg="#cdd6f4").pack(anchor="w", padx=14)
        recv_entry = tk.Entry(d, width=60, bg="#181825", fg="#cdd6f4",
                              font=("Courier New", 8), insertbackground="white")
        recv_entry.pack(fill="x", padx=14, pady=4)

        def do_receive():
            blob = recv_entry.get().strip()
            if not blob:
                messagebox.showerror("Error", "Paste a blob first.", parent=d)
                return
            try:
                plain = decrypt_shared_entry(blob, self.vault["my_priv_key"])
            except Exception as e:
                msg = str(e).strip()
                if "InvalidTag" in msg:
                    messagebox.showerror("Decryption failed",
                        "The blob could not be decrypted.\n\n"
                        "Possible reasons:\n"
                        "• The blob was encrypted for a different public key.\n"
                        "• The contact’s public key was changed after the blob was created.\n"
                        "• The blob is corrupted.\n\n"
                        "Ask the sender to re‑encrypt with your current public key.",
                        parent=d)
                else:
                    messagebox.showerror("Decryption failed", msg, parent=d)
                return

            import json
            try:
                entry = json.loads(plain)
            except Exception:
                messagebox.showerror("Error", "Decrypted data is not a valid entry.", parent=d)
                return

            site = entry.get("site", "unknown")
            user = entry.get("username", "")
            pwd = entry.get("password", "")
            details = entry.get("details", "")

            msg = f"Site: {site}\nUsername: {user}\nPassword: {pwd}\nNotes: {details}"
            if messagebox.askyesno("Decrypted Entry", f"New shared entry:\n\n{msg}\n\nAdd to your vault?", parent=d):
                key = site if site and site not in self.vault.get("passwords", {}) else f"shared_{site}_{user}_{len(self.vault['passwords'])}"
                self.vault.setdefault("passwords", {})[key] = entry
                self._save()
                self._refresh()

        tk.Button(d, text="Decrypt & Import", command=do_receive,
                  bg="#40a02b", fg="white", relief="flat",
                  padx=12, pady=4).pack(pady=4)

    # ── Utilities ─────────────────────────────
    def _dialog(self, title: str, w: int, h: int) -> tk.Toplevel:
        d = tk.Toplevel(self)
        d.title(title)
        d.configure(bg="#1e1e2e")
        d.resizable(False, False)
        d.transient(self)
        d.grab_set()
        center(d, w, h)
        return d

    def _save(self):
        save_vault(self.vault_file, self.vault, self.master_password, self.keyfile_data)

    def _quit(self):
        self._save()
        self.destroy()


# ─────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: python client.py <data_directory>")
        sys.exit(1)

    data_dir = sys.argv[1]
    os.makedirs(data_dir, exist_ok=True)

    login_root = tk.Tk()
    login_root.withdraw()

    login = LoginDialog(login_root, data_dir)
    login_root.wait_window(login)

    pw  = login.result_password
    key = login.result_keyfile

    login_root.destroy()

    if pw is None:
        sys.exit(0)

    app = App(data_dir, pw, key)
    app.mainloop()