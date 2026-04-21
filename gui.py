"""
gui.py
------
Full Tkinter GUI for the Secure Data Storage System.
Includes LoginWindow (register / login) and SecureStorageApp (main interface).
"""

import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from datetime import datetime

from auth.auth_manager      import login, register, get_public_key_path, get_private_key_path
from encryption.aes_encrypt import encrypt_file_data
from encryption.rsa_encrypt import encrypt_aes_key
from encryption.hash_generate import compute_sha256_bytes, verify_hash_bytes
from decryption.aes_decrypt import decrypt_file_data
from decryption.rsa_decrypt import decrypt_aes_key
from utils.file_handler import (
    read_file_bytes,
    write_file_bytes,
    get_file_size,
    safe_filename,
    get_filename,
    strip_extension,
)
from utils.metadata_manager import add_file_record, get_file_record, list_records
from utils.logger import setup_logger

logger = setup_logger()

# ── Paths ──────────────────────────────────────────────────────────────────────
ENC_FILES_DIR = os.path.join("cloud_storage", "encrypted_files")
ENC_KEYS_DIR  = os.path.join("cloud_storage", "encrypted_keys")
HASHES_DIR    = os.path.join("cloud_storage", "hashes")

# ── Colour palette ─────────────────────────────────────────────────────────────
BG_DARKEST   = "#010409"
BG_DARK      = "#0d1117"
BG_PANEL     = "#161b22"
BG_PANEL2    = "#1c2128"
BG_ENTRY     = "#21262d"
BG_BORDER    = "#30363d"

ACCENT_BLUE  = "#58a6ff"
ACCENT_CYAN  = "#39c5cf"
ACCENT_GREEN = "#3fb950"
ACCENT_RED   = "#f85149"
ACCENT_YELL  = "#e3b341"
ACCENT_PURP  = "#bc8cff"

BTN_GREEN    = "#1a7f37"
BTN_GREEN_H  = "#238636"
BTN_BLUE     = "#1158c7"
BTN_BLUE_H   = "#1f6feb"
BTN_GREY     = "#21262d"
BTN_GREY_H   = "#30363d"

TXT_PRIMARY  = "#e6edf3"
TXT_SECONDARY= "#c9d1d9"
TXT_MUTED    = "#8b949e"
TXT_SUCCESS  = "#3fb950"
TXT_ERROR    = "#f85149"
TXT_WARNING  = "#e3b341"

BORDER_COL   = "#30363d"

_SF = "Segoe UI"
_MO = "Consolas"

FONT_DISPLAY = (_SF, 20, "bold")
FONT_TITLE   = (_SF, 15, "bold")
FONT_SUBTITLE= (_SF, 11)
FONT_LABEL   = (_SF, 11, "bold")
FONT_NORMAL  = (_SF, 11)
FONT_SMALL   = (_SF, 10)
FONT_MONO    = (_MO, 10)
FONT_BTN_LG  = (_SF, 12, "bold")
FONT_BTN     = (_SF, 11, "bold")
FONT_STATUS  = (_SF, 10)


# ── Helpers ────────────────────────────────────────────────────────────────────

def _human_size(n_bytes: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n_bytes < 1024:
            return f"{n_bytes:.1f} {unit}"
        n_bytes /= 1024
    return f"{n_bytes:.1f} TB"


# ── HoverButton ────────────────────────────────────────────────────────────────

class HoverButton(tk.Button):
    def __init__(self, parent, bg_normal: str, bg_hover: str,
                 fg_normal: str = TXT_PRIMARY, fg_hover: str = "#ffffff", **kwargs):
        self._bg_n = bg_normal
        self._bg_h = bg_hover
        self._fg_n = fg_normal
        self._fg_h = fg_hover
        super().__init__(
            parent,
            bg=bg_normal, fg=fg_normal,
            activebackground=bg_hover, activeforeground=fg_hover,
            relief="flat", cursor="hand2", borderwidth=0,
            **kwargs,
        )
        self.bind("<Enter>", lambda _e: self.configure(bg=self._bg_h, fg=self._fg_h))
        self.bind("<Leave>", lambda _e: self.configure(bg=self._bg_n, fg=self._fg_n))


# ── CardFrame ──────────────────────────────────────────────────────────────────

class CardFrame(tk.Frame):
    def __init__(self, parent, accent_color: str = None,
                 inner_bg: str = BG_PANEL, **kwargs):
        super().__init__(parent, bg=BG_BORDER, **kwargs)
        self._inner = tk.Frame(self, bg=inner_bg)
        if accent_color:
            tk.Frame(self._inner, bg=accent_color, width=3).pack(side="left", fill="y")
            self._content = tk.Frame(self._inner, bg=inner_bg)
            self._content.pack(side="left", fill="both", expand=True)
        else:
            self._content = self._inner
        self._inner.pack(fill="both", expand=True, padx=1, pady=1)

    @property
    def content(self) -> tk.Frame:
        return self._content


# ══════════════════════════════════════════════════════════════════════════════
# LOGIN WINDOW
# ══════════════════════════════════════════════════════════════════════════════

class LoginWindow:
    """
    Blocking modal login / register window.
    Sets self.current_user on successful authentication.
    """

    def __init__(self, root: tk.Tk) -> None:
        self.root         = root
        self.current_user = None
        self._build_window()
        self.root.mainloop()

    def _build_window(self) -> None:
        self.root.title("🔐  Secure Storage — Login")
        self.root.geometry("460x560")
        self.root.resizable(False, False)
        self.root.configure(bg=BG_DARK)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self.root.update_idletasks()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        self.root.geometry(f"460x560+{(sw - 460) // 2}+{(sh - 560) // 2}")

        self._build_ui()

    def _build_ui(self) -> None:
        # Header
        hdr = tk.Frame(self.root, bg=BG_DARKEST, pady=22)
        hdr.pack(fill="x")
        tk.Label(hdr, text="🔐", font=("Segoe UI Emoji", 26),
                 bg=BG_DARKEST, fg=ACCENT_BLUE).pack()
        tk.Label(hdr, text="Secure Data Storage",
                 font=FONT_TITLE, bg=BG_DARKEST, fg=TXT_PRIMARY).pack(pady=(4, 0))
        tk.Label(hdr, text="Hybrid Cryptography System",
                 font=FONT_SMALL, bg=BG_DARKEST, fg=TXT_MUTED).pack()
        tk.Frame(self.root, bg=BG_BORDER, height=1).pack(fill="x")

        # Tab strip
        tab_row = tk.Frame(self.root, bg=BG_PANEL)
        tab_row.pack(fill="x")
        self._active_tab = tk.StringVar(value="login")

        self._btn_login = tk.Button(
            tab_row, text="Login", font=FONT_LABEL,
            relief="flat", cursor="hand2",
            bg=BG_DARK, fg=ACCENT_BLUE,
            activebackground=BG_DARK, activeforeground=ACCENT_BLUE,
            padx=0, pady=10, bd=0,
            command=self._show_login,
        )
        self._btn_login.pack(side="left", expand=True, fill="x")

        self._btn_register = tk.Button(
            tab_row, text="Register", font=FONT_LABEL,
            relief="flat", cursor="hand2",
            bg=BG_PANEL, fg=TXT_MUTED,
            activebackground=BG_PANEL, activeforeground=TXT_PRIMARY,
            padx=0, pady=10, bd=0,
            command=self._show_register,
        )
        self._btn_register.pack(side="right", expand=True, fill="x")
        tk.Frame(self.root, bg=BG_BORDER, height=1).pack(fill="x")

        # Form container
        self._form_frame = tk.Frame(self.root, bg=BG_DARK)
        self._form_frame.pack(fill="both", expand=True, padx=36, pady=24)
        self._build_form()

    def _build_form(self) -> None:
        for w in self._form_frame.winfo_children():
            w.destroy()

        mode = self._active_tab.get()

        # Username
        tk.Label(self._form_frame, text="Username", font=FONT_LABEL,
                 bg=BG_DARK, fg=TXT_MUTED, anchor="w").pack(fill="x", pady=(0, 4))
        self.username_var = tk.StringVar()
        uf = tk.Frame(self._form_frame, bg=BG_BORDER)
        uf.pack(fill="x")
        ui = tk.Frame(uf, bg=BG_ENTRY)
        ui.pack(fill="x", padx=1, pady=1)
        tk.Entry(ui, textvariable=self.username_var, bg=BG_ENTRY, fg=TXT_PRIMARY,
                 insertbackground=ACCENT_BLUE, relief="flat", font=FONT_MONO, bd=0
                 ).pack(fill="x", ipady=9, ipadx=10)

        # Password
        tk.Label(self._form_frame, text="Password", font=FONT_LABEL,
                 bg=BG_DARK, fg=TXT_MUTED, anchor="w").pack(fill="x", pady=(14, 4))
        self.password_var = tk.StringVar()
        pf = tk.Frame(self._form_frame, bg=BG_BORDER)
        pf.pack(fill="x")
        pi = tk.Frame(pf, bg=BG_ENTRY)
        pi.pack(fill="x", padx=1, pady=1)
        tk.Entry(pi, textvariable=self.password_var, show="●",
                 bg=BG_ENTRY, fg=TXT_PRIMARY, insertbackground=ACCENT_BLUE,
                 relief="flat", font=FONT_MONO, bd=0
                 ).pack(fill="x", ipady=9, ipadx=10)

        # Confirm password (register only)
        self.confirm_var = tk.StringVar()
        if mode == "register":
            tk.Label(self._form_frame, text="Confirm Password", font=FONT_LABEL,
                     bg=BG_DARK, fg=TXT_MUTED, anchor="w").pack(fill="x", pady=(14, 4))
            cf = tk.Frame(self._form_frame, bg=BG_BORDER)
            cf.pack(fill="x")
            ci = tk.Frame(cf, bg=BG_ENTRY)
            ci.pack(fill="x", padx=1, pady=1)
            tk.Entry(ci, textvariable=self.confirm_var, show="●",
                     bg=BG_ENTRY, fg=TXT_PRIMARY, insertbackground=ACCENT_BLUE,
                     relief="flat", font=FONT_MONO, bd=0
                     ).pack(fill="x", ipady=9, ipadx=10)

        # Feedback label
        self.feedback_var = tk.StringVar()
        self._feedback_lbl = tk.Label(
            self._form_frame, textvariable=self.feedback_var,
            font=(_SF, 10), bg=BG_DARK, fg=TXT_ERROR,
            anchor="w", wraplength=380,
        )
        self._feedback_lbl.pack(fill="x", pady=(10, 0))

        # Action button
        if mode == "login":
            btn_text, btn_cmd, bg_n, bg_h = "  Login  ", self._do_login, BTN_GREEN, BTN_GREEN_H
        else:
            btn_text, btn_cmd, bg_n, bg_h = "  Create Account  ", self._do_register, BTN_BLUE, BTN_BLUE_H

        HoverButton(
            self._form_frame,
            bg_normal=bg_n, bg_hover=bg_h,
            fg_normal="#ffffff", fg_hover="#ffffff",
            text=btn_text, command=btn_cmd,
            font=FONT_BTN, padx=24, pady=10,
        ).pack(pady=(18, 0))

    def _show_login(self) -> None:
        self._active_tab.set("login")
        self._btn_login.configure(bg=BG_DARK, fg=ACCENT_BLUE)
        self._btn_register.configure(bg=BG_PANEL, fg=TXT_MUTED)
        self._build_form()

    def _show_register(self) -> None:
        self._active_tab.set("register")
        self._btn_register.configure(bg=BG_DARK, fg=ACCENT_BLUE)
        self._btn_login.configure(bg=BG_PANEL, fg=TXT_MUTED)
        self._build_form()

    def _do_login(self) -> None:
        username = self.username_var.get().strip()
        password = self.password_var.get()
        ok, reason = login(username, password)
        if ok:
            logger.info("[AUTH] Login successful — user: %s", username)
            self.current_user = username
            self.root.destroy()
        else:
            logger.warning("[AUTH] Login failed — %s", reason)
            self.feedback_var.set(f"❌  {reason}")
            self._feedback_lbl.configure(fg=TXT_ERROR)

    def _do_register(self) -> None:
        username = self.username_var.get().strip()
        password = self.password_var.get()
        confirm  = self.confirm_var.get()
        if password != confirm:
            self.feedback_var.set("❌  Passwords do not match.")
            self._feedback_lbl.configure(fg=TXT_ERROR)
            return
        ok, reason = register(username, password)
        if ok:
            logger.info("[AUTH] New user registered — user: %s", username)
            self._show_login()
            self.feedback_var.set("✅  Account created — please log in.")
            self._feedback_lbl.configure(fg=TXT_SUCCESS)
        else:
            logger.warning("[AUTH] Registration failed — %s", reason)
            self.feedback_var.set(f"❌  {reason}")
            self._feedback_lbl.configure(fg=TXT_ERROR)

    def _on_close(self) -> None:
        self.root.destroy()


# ══════════════════════════════════════════════════════════════════════════════
# MAIN APPLICATION
# ══════════════════════════════════════════════════════════════════════════════

class SecureStorageApp:
    """Main application window — requires authenticated current_user."""

    def __init__(self, root: tk.Tk, current_user: str) -> None:
        self.root         = root
        self.current_user = current_user
        self._configure_root()
        self._apply_ttk_style()
        self._build_header()
        self._build_notebook()
        self._build_log_panel()
        self._build_status_bar()
        self._populate_records_tab()
        self._log(f"Session started — logged in as '{current_user}'.", level="INFO")

    # ── Window ────────────────────────────────────────────────────────────────

    def _configure_root(self) -> None:
        self.root.title(f"🔐  Secure Data Storage  —  {self.current_user}")
        self.root.geometry("1100x860")
        self.root.minsize(920, 720)
        self.root.configure(bg=BG_DARK)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        try:
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

        self.root.update_idletasks()
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        self.root.geometry(f"1100x860+{(sw - 1100) // 2}+{(sh - 860) // 2}")

    def _apply_ttk_style(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure("TNotebook",
                         background=BG_DARKEST, borderwidth=0, tabmargins=[0, 0, 0, 0])
        style.configure("TNotebook.Tab",
                         background=BG_DARKEST, foreground=TXT_MUTED,
                         padding=[22, 12], font=FONT_LABEL,
                         borderwidth=0, focuscolor=BG_DARKEST)
        style.map("TNotebook.Tab",
                  background=[("selected", BG_DARK), ("active", BG_PANEL)],
                  foreground=[("selected", ACCENT_BLUE), ("active", TXT_PRIMARY)])

        style.configure("TFrame",  background=BG_DARK)
        style.configure("TLabel",  background=BG_DARK, foreground=TXT_PRIMARY, font=FONT_NORMAL)

        style.configure("Encrypt.Horizontal.TProgressbar",
                         troughcolor=BG_ENTRY, background=ACCENT_GREEN,
                         borderwidth=0, thickness=5)
        style.configure("Decrypt.Horizontal.TProgressbar",
                         troughcolor=BG_ENTRY, background=ACCENT_BLUE,
                         borderwidth=0, thickness=5)

        style.configure("Records.Treeview",
                         background=BG_PANEL, foreground=TXT_SECONDARY,
                         fieldbackground=BG_PANEL, rowheight=34,
                         borderwidth=0, relief="flat", font=FONT_MONO)
        style.configure("Records.Treeview.Heading",
                         background=BG_PANEL2, foreground=ACCENT_BLUE,
                         font=FONT_LABEL, relief="flat", borderwidth=0, padding=[8, 10])
        style.map("Records.Treeview",
                  background=[("selected", BTN_BLUE_H)],
                  foreground=[("selected", "#ffffff")])

        style.configure("Dark.Vertical.TScrollbar",
                         background=BG_ENTRY, troughcolor=BG_PANEL,
                         arrowcolor=TXT_MUTED, borderwidth=0, relief="flat", width=10)
        style.map("Dark.Vertical.TScrollbar",
                  background=[("active", BG_BORDER)])

    # ── Header ────────────────────────────────────────────────────────────────

    def _build_header(self) -> None:
        hdr = tk.Frame(self.root, bg=BG_DARKEST)
        hdr.pack(fill="x", side="top")

        inner = tk.Frame(hdr, bg=BG_DARKEST)
        inner.pack(fill="x", padx=30, pady=(20, 16))

        # Left — title
        left = tk.Frame(inner, bg=BG_DARKEST)
        left.pack(side="left", fill="y")

        title_row = tk.Frame(left, bg=BG_DARKEST)
        title_row.pack(anchor="w")
        tk.Label(title_row, text="🔐", font=("Segoe UI Emoji", 22),
                 bg=BG_DARKEST, fg=ACCENT_BLUE).pack(side="left", padx=(0, 10))
        tk.Label(title_row, text="Secure Data Storage System",
                 font=FONT_DISPLAY, bg=BG_DARKEST, fg=TXT_PRIMARY).pack(side="left")
        tk.Label(left, text="AES-256-CBC  ·  RSA-2048-OAEP  ·  SHA-256 Integrity Verification",
                 font=FONT_SUBTITLE, bg=BG_DARKEST, fg=TXT_MUTED).pack(anchor="w", pady=(4, 0))

        # Right — user + key status pills
        right = tk.Frame(inner, bg=BG_DARKEST)
        right.pack(side="right", anchor="e")

        # Logged-in user pill
        self._status_pill(right, f"👤  {self.current_user}", ACCENT_BLUE, TXT_SECONDARY)

        pub_ok  = os.path.isfile(get_public_key_path(self.current_user))
        priv_ok = os.path.isfile(get_private_key_path(self.current_user))
        self._status_pill(right, f"{'🟢' if pub_ok  else '🔴'}  PUBLIC KEY",
                          ACCENT_GREEN if pub_ok  else ACCENT_RED, TXT_MUTED)
        self._status_pill(right, f"{'🟢' if priv_ok else '🔴'}  PRIVATE KEY",
                          ACCENT_GREEN if priv_ok else ACCENT_RED, TXT_MUTED)

        tk.Frame(self.root, bg=BG_BORDER, height=1).pack(fill="x")

    def _status_pill(self, parent: tk.Frame, text: str, accent: str, fg: str) -> None:
        pill  = tk.Frame(parent, bg=BG_BORDER)
        pill.pack(side="left", padx=(0, 8))
        inner = tk.Frame(pill, bg=BG_PANEL)
        inner.pack(padx=1, pady=1)
        tk.Label(inner, text=text, font=(_SF, 9, "bold"),
                 bg=BG_PANEL, fg=fg, padx=10, pady=6).pack()

    # ── Notebook ──────────────────────────────────────────────────────────────

    def _build_notebook(self) -> None:
        wrapper = tk.Frame(self.root, bg=BG_DARKEST)
        wrapper.pack(fill="both", expand=False)
        self.notebook = ttk.Notebook(wrapper)
        self.notebook.pack(fill="both", expand=True)
        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_records_tab()

    # ── ENCRYPT tab ───────────────────────────────────────────────────────────

    def _build_encrypt_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=BG_DARK)
        self.notebook.add(tab, text="   🔒  Encrypt   ")
        content = tk.Frame(tab, bg=BG_DARK)
        content.pack(fill="both", expand=True, padx=32, pady=20)

        self._section_label(content, "📂  Source File",
                            "Select the file you want to encrypt")

        fc = CardFrame(content, accent_color=ACCENT_GREEN)
        fc.pack(fill="x", pady=(8, 0))
        fi = fc.content
        fi.configure(padx=16, pady=14)

        row1 = tk.Frame(fi, bg=BG_PANEL)
        row1.pack(fill="x")
        self.enc_path_var = tk.StringVar()
        ef = tk.Frame(row1, bg=BG_BORDER)
        ef.pack(side="left", fill="x", expand=True)
        ei = tk.Frame(ef, bg=BG_ENTRY)
        ei.pack(fill="x", padx=1, pady=1)
        tk.Entry(ei, textvariable=self.enc_path_var, bg=BG_ENTRY, fg=TXT_PRIMARY,
                 insertbackground=ACCENT_BLUE, relief="flat", font=FONT_MONO, bd=0
                 ).pack(fill="x", ipady=9, ipadx=10)
        self._action_btn(row1, "  Browse…  ", self._browse_encrypt_file,
                         BTN_GREY, BTN_GREY_H, side="left", padx=(10, 0))

        self.enc_info_var = tk.StringVar(value="No file selected")
        tk.Label(fi, textvariable=self.enc_info_var, font=FONT_SMALL,
                 bg=BG_PANEL, fg=TXT_MUTED, anchor="w").pack(fill="x", pady=(8, 0))

        btn_area = tk.Frame(content, bg=BG_DARK)
        btn_area.pack(fill="x", pady=(20, 0))
        HoverButton(btn_area, bg_normal=BTN_GREEN, bg_hover=BTN_GREEN_H,
                    fg_normal="#ffffff", fg_hover="#ffffff",
                    text="  🔒   ENCRYPT FILE  ", command=self._encrypt_action,
                    font=FONT_BTN_LG, padx=30, pady=12).pack(anchor="center")

        prog_f = tk.Frame(content, bg=BG_DARK)
        prog_f.pack(fill="x", pady=(10, 0))
        self.enc_progress = ttk.Progressbar(
            prog_f, mode="indeterminate", style="Encrypt.Horizontal.TProgressbar")
        self.enc_progress.pack(fill="x")

        self._section_label(content, "📋  Encryption Result",
                            "Output paths, hash, and record details")
        rc = CardFrame(content, accent_color=ACCENT_BLUE)
        rc.pack(fill="x", pady=(8, 0))
        self.enc_result_text = tk.Text(
            rc.content, height=8, bg=BG_PANEL, fg=TXT_PRIMARY, font=FONT_MONO,
            relief="flat", state="disabled", wrap="word", bd=0,
            padx=18, pady=12, selectbackground=BTN_BLUE_H,
            spacing1=2, spacing2=1, spacing3=3,
        )
        self.enc_result_text.pack(fill="x")
        self._configure_result_tags(self.enc_result_text)

    # ── DECRYPT tab ───────────────────────────────────────────────────────────

    def _build_decrypt_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=BG_DARK)
        self.notebook.add(tab, text="   🔓  Decrypt   ")
        content = tk.Frame(tab, bg=BG_DARK)
        content.pack(fill="both", expand=True, padx=32, pady=20)

        self._section_label(content, "📂  Encrypted File",
                            "Select the .bin file from cloud_storage/encrypted_files/")
        dc = CardFrame(content, accent_color=BTN_BLUE_H)
        dc.pack(fill="x", pady=(8, 0))
        di = dc.content
        di.configure(padx=16, pady=14)

        row1 = tk.Frame(di, bg=BG_PANEL)
        row1.pack(fill="x")
        self.dec_path_var = tk.StringVar()
        df = tk.Frame(row1, bg=BG_BORDER)
        df.pack(side="left", fill="x", expand=True)
        dfi = tk.Frame(df, bg=BG_ENTRY)
        dfi.pack(fill="x", padx=1, pady=1)
        tk.Entry(dfi, textvariable=self.dec_path_var, bg=BG_ENTRY, fg=TXT_PRIMARY,
                 insertbackground=ACCENT_BLUE, relief="flat", font=FONT_MONO, bd=0
                 ).pack(fill="x", ipady=9, ipadx=10)
        self._action_btn(row1, "  Browse…  ", self._browse_decrypt_file,
                         BTN_GREY, BTN_GREY_H, side="left", padx=(10, 0))

        self._section_label(content, "📁  Output Folder",
                            "Where the decrypted file will be saved")
        oc = CardFrame(content, accent_color=ACCENT_YELL)
        oc.pack(fill="x", pady=(8, 0))
        oi = oc.content
        oi.configure(padx=16, pady=14)

        row2 = tk.Frame(oi, bg=BG_PANEL)
        row2.pack(fill="x")
        self.dec_out_var = tk.StringVar(value=os.path.abspath("input_files"))
        of = tk.Frame(row2, bg=BG_BORDER)
        of.pack(side="left", fill="x", expand=True)
        ofi = tk.Frame(of, bg=BG_ENTRY)
        ofi.pack(fill="x", padx=1, pady=1)
        tk.Entry(ofi, textvariable=self.dec_out_var, bg=BG_ENTRY, fg=TXT_PRIMARY,
                 insertbackground=ACCENT_BLUE, relief="flat", font=FONT_MONO, bd=0
                 ).pack(fill="x", ipady=9, ipadx=10)
        self._action_btn(row2, "  Browse…  ", self._browse_output_dir,
                         BTN_GREY, BTN_GREY_H, side="left", padx=(10, 0))

        btn_area = tk.Frame(content, bg=BG_DARK)
        btn_area.pack(fill="x", pady=(20, 0))
        HoverButton(btn_area, bg_normal=BTN_BLUE, bg_hover=BTN_BLUE_H,
                    fg_normal="#ffffff", fg_hover="#ffffff",
                    text="  🔓   DECRYPT FILE  ", command=self._decrypt_action,
                    font=FONT_BTN_LG, padx=30, pady=12).pack(anchor="center")

        prog_f = tk.Frame(content, bg=BG_DARK)
        prog_f.pack(fill="x", pady=(10, 0))
        self.dec_progress = ttk.Progressbar(
            prog_f, mode="indeterminate", style="Decrypt.Horizontal.TProgressbar")
        self.dec_progress.pack(fill="x")

        self._section_label(content, "📋  Decryption & Integrity Result",
                            "Hash comparison and access control status")
        rc = CardFrame(content, accent_color=ACCENT_PURP)
        rc.pack(fill="x", pady=(8, 0))
        self.dec_result_text = tk.Text(
            rc.content, height=8, bg=BG_PANEL, fg=TXT_PRIMARY, font=FONT_MONO,
            relief="flat", state="disabled", wrap="word", bd=0,
            padx=18, pady=12, selectbackground=BTN_BLUE_H,
            spacing1=2, spacing2=1, spacing3=3,
        )
        self.dec_result_text.pack(fill="x")
        self._configure_result_tags(self.dec_result_text)
        self.dec_result_text.tag_configure(
            "verify_ok",  foreground=TXT_SUCCESS, font=(_SF, 12, "bold"))
        self.dec_result_text.tag_configure(
            "verify_bad", foreground=TXT_ERROR,   font=(_SF, 12, "bold"))

    # ── RECORDS tab ───────────────────────────────────────────────────────────

    def _build_records_tab(self) -> None:
        self.records_tab = tk.Frame(self.notebook, bg=BG_DARK)
        self.notebook.add(self.records_tab, text="   📄  Records   ")

        toolbar = tk.Frame(self.records_tab, bg=BG_DARK)
        toolbar.pack(fill="x", padx=32, pady=(20, 12))

        lc = tk.Frame(toolbar, bg=BG_DARK)
        lc.pack(side="left")
        tk.Label(lc, text="Encryption Records", font=FONT_TITLE,
                 bg=BG_DARK, fg=TXT_PRIMARY).pack(anchor="w")
        tk.Label(lc, text="All files encrypted by this system — with owner, timestamp and hash",
                 font=FONT_SMALL, bg=BG_DARK, fg=TXT_MUTED).pack(anchor="w", pady=(2, 0))
        self._action_btn(toolbar, "  ⟳  Refresh  ", self._populate_records_tab,
                         BTN_GREY, BTN_GREY_H, side="right")

        tk.Frame(self.records_tab, bg=BG_BORDER, height=1).pack(fill="x", padx=32)

        tree_outer = tk.Frame(self.records_tab, bg=BG_BORDER)
        tree_outer.pack(fill="both", expand=True, padx=32, pady=16)
        tree_inner = tk.Frame(tree_outer, bg=BG_PANEL)
        tree_inner.pack(fill="both", expand=True, padx=1, pady=1)

        cols = ("owner", "original_name", "timestamp", "hash")
        self.tree = ttk.Treeview(tree_inner, columns=cols,
                                  show="headings", selectmode="browse",
                                  style="Records.Treeview")
        self.tree.heading("owner",         text="Owner")
        self.tree.heading("original_name", text="  Original Filename")
        self.tree.heading("timestamp",     text="Encrypted At")
        self.tree.heading("hash",          text="SHA-256 Hash")
        self.tree.column("owner",         width=120, anchor="center", minwidth=80)
        self.tree.column("original_name", width=200, anchor="w",      minwidth=120)
        self.tree.column("timestamp",     width=165, anchor="center", minwidth=130)
        self.tree.column("hash",          width=480, anchor="w",      minwidth=200)

        vsb = ttk.Scrollbar(tree_inner, orient="vertical",
                             command=self.tree.yview, style="Dark.Vertical.TScrollbar")
        hsb = ttk.Scrollbar(tree_inner, orient="horizontal",
                             command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")

        self.tree.tag_configure("odd",  background=BG_PANEL)
        self.tree.tag_configure("even", background=BG_PANEL2)

    def _populate_records_tab(self) -> None:
        for row in self.tree.get_children():
            self.tree.delete(row)
        records = list_records()
        for i, (rid, rec) in enumerate(records.items()):
            tag = "even" if i % 2 == 0 else "odd"
            self.tree.insert("", "end", tags=(tag,), values=(
                rec.get("owner",         "—"),
                rec.get("original_name", rid),
                rec.get("timestamp",     "—"),
                rec.get("hash",          "—"),
            ))

    # ── Log panel ─────────────────────────────────────────────────────────────

    def _build_log_panel(self) -> None:
        tk.Frame(self.root, bg=BG_BORDER, height=1).pack(fill="x")

        panel = tk.Frame(self.root, bg=BG_DARK)
        panel.pack(fill="both", expand=True, padx=32, pady=(12, 0))

        hdr = tk.Frame(panel, bg=BG_DARK)
        hdr.pack(fill="x", pady=(0, 8))
        lft = tk.Frame(hdr, bg=BG_DARK)
        lft.pack(side="left")
        tk.Label(lft, text="📜  Activity Log", font=FONT_LABEL,
                 bg=BG_DARK, fg=TXT_PRIMARY).pack(side="left")
        tk.Label(lft, text="  — live operation feed", font=FONT_SMALL,
                 bg=BG_DARK, fg=TXT_MUTED).pack(side="left")
        self._action_btn(hdr, "  Clear  ", self._clear_log, BTN_GREY, BTN_GREY_H, side="right")

        log_card = tk.Frame(panel, bg=BG_BORDER)
        log_card.pack(fill="both", expand=True)
        log_inner = tk.Frame(log_card, bg=BG_PANEL)
        log_inner.pack(fill="both", expand=True, padx=1, pady=1)

        self.log_text = tk.Text(
            log_inner, height=6, bg=BG_PANEL, fg=TXT_MUTED, font=FONT_MONO,
            relief="flat", state="disabled", wrap="none", bd=0,
            padx=16, pady=10, selectbackground=BTN_BLUE_H,
            spacing1=1, spacing2=0, spacing3=2,
        )
        log_vsb = ttk.Scrollbar(log_inner, orient="vertical",
                                 command=self.log_text.yview, style="Dark.Vertical.TScrollbar")
        log_hsb = ttk.Scrollbar(log_inner, orient="horizontal",
                                 command=self.log_text.xview)
        self.log_text.configure(yscrollcommand=log_vsb.set, xscrollcommand=log_hsb.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        log_vsb.pack(side="right", fill="y")
        log_hsb.pack(side="bottom", fill="x")

        self.log_text.tag_configure("INFO",    foreground=TXT_MUTED)
        self.log_text.tag_configure("SUCCESS", foreground=TXT_SUCCESS)
        self.log_text.tag_configure("ERROR",   foreground=TXT_ERROR)
        self.log_text.tag_configure("WARNING", foreground=TXT_WARNING)

    def _build_status_bar(self) -> None:
        tk.Frame(self.root, bg=BG_BORDER, height=1).pack(fill="x")
        self.status_var = tk.StringVar(value="●  Ready")
        bar = tk.Frame(self.root, bg=BG_DARKEST, height=30)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        tk.Frame(bar, bg=ACCENT_BLUE, width=3).pack(side="left", fill="y")
        tk.Label(bar, textvariable=self.status_var, font=FONT_STATUS,
                 bg=BG_DARKEST, fg=TXT_MUTED, anchor="w", padx=14).pack(side="left", fill="y")
        tk.Label(bar, text=f"Hybrid Cryptography System  v1.0  |  user: {self.current_user}",
                 font=(_SF, 9), bg=BG_DARKEST, fg="#3d4450",
                 anchor="e", padx=14).pack(side="right", fill="y")

    # ── Widget helpers ────────────────────────────────────────────────────────

    def _section_label(self, parent: tk.Widget, title: str, subtitle: str = "") -> None:
        outer = tk.Frame(parent, bg=BG_DARK)
        outer.pack(fill="x", pady=(18, 0))
        tk.Label(outer, text=title, font=FONT_LABEL,
                 bg=BG_DARK, fg=ACCENT_BLUE).pack(anchor="w")
        if subtitle:
            tk.Label(outer, text=subtitle, font=FONT_SMALL,
                     bg=BG_DARK, fg=TXT_MUTED).pack(anchor="w", pady=(2, 0))

    def _action_btn(self, parent, text, command, bg_n, bg_h,
                    side="top", padx=0) -> HoverButton:
        btn = HoverButton(parent, bg_normal=bg_n, bg_hover=bg_h,
                          fg_normal=TXT_PRIMARY, fg_hover="#ffffff",
                          text=text, command=command, font=FONT_BTN, padx=14, pady=8)
        btn.pack(side=side, padx=padx)
        return btn

    def _configure_result_tags(self, widget: tk.Text) -> None:
        widget.tag_configure("success", foreground=TXT_SUCCESS, font=(_SF, 11, "bold"))
        widget.tag_configure("error",   foreground=TXT_ERROR,   font=(_SF, 11, "bold"))
        widget.tag_configure("warning", foreground=TXT_WARNING)
        widget.tag_configure("muted",   foreground=TXT_MUTED)
        widget.tag_configure("label",   foreground=ACCENT_BLUE, font=(_MO, 10, "bold"))

    # ── File browsers ─────────────────────────────────────────────────────────

    def _browse_encrypt_file(self) -> None:
        path = filedialog.askopenfilename(title="Select file to encrypt",
                                          filetypes=[("All files", "*.*")])
        if path:
            self.enc_path_var.set(path)
            try:
                name = get_filename(path)
                size = get_file_size(path)
                self.enc_info_var.set(f"📄  {name}   ·   {_human_size(size)}")
            except Exception:
                self.enc_info_var.set("Could not read file info")

    def _browse_decrypt_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select encrypted file",
            filetypes=[("Binary files", "*.bin"), ("All files", "*.*")],
            initialdir=ENC_FILES_DIR,
        )
        if path:
            self.dec_path_var.set(path)

    def _browse_output_dir(self) -> None:
        directory = filedialog.askdirectory(title="Select output directory")
        if directory:
            self.dec_out_var.set(directory)

    # ── Log helpers ───────────────────────────────────────────────────────────

    def _log(self, message: str, level: str = "INFO") -> None:
        ts   = datetime.now().strftime("%H:%M:%S")
        tag  = level.upper()
        line = f"[{ts}] [{tag:<7}] {message}\n"
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line, tag)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")
        getattr(logger, tag.lower(), logger.info)(message)

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def _set_status(self, msg: str) -> None:
        self.status_var.set(f"●  {msg}" if not msg.startswith("●") else msg)
        self.root.update_idletasks()

    def _write_enc_result(self, lines: list) -> None:
        self.enc_result_text.configure(state="normal")
        self.enc_result_text.delete("1.0", "end")
        for text, tag in lines:
            self.enc_result_text.insert("end", text, tag)
        self.enc_result_text.configure(state="disabled")

    def _write_dec_result(self, lines: list) -> None:
        self.dec_result_text.configure(state="normal")
        self.dec_result_text.delete("1.0", "end")
        for text, tag in lines:
            self.dec_result_text.insert("end", text, tag)
        self.dec_result_text.configure(state="disabled")

    # ── ENCRYPT action ────────────────────────────────────────────────────────

    def _encrypt_action(self) -> None:
        filepath = self.enc_path_var.get().strip()
        if not filepath:
            messagebox.showwarning("No file", "Please select a file to encrypt.")
            return
        if not os.path.isfile(filepath):
            messagebox.showerror("Not found", f"File not found:\n{filepath}")
            return
        threading.Thread(target=self._run_encrypt, args=(filepath,), daemon=True).start()

    def _run_encrypt(self, filepath: str) -> None:
        self._set_status("⏳  Encrypting…")
        self.enc_progress.start(10)
        self._write_enc_result([("  Working…", "muted")])

        try:
            # 1. Read file
            self._log(f"Reading file: {filepath}")
            plaintext = read_file_bytes(filepath)

            # 2. SHA-256 hash of plaintext BEFORE encryption
            self._log("Computing SHA-256 hash…")
            file_hash = compute_sha256_bytes(plaintext)
            self._log(f"Hash: {file_hash[:32]}…")

            # 3. AES-256-CBC encrypt
            self._log("Encrypting with AES-256-CBC…")
            encrypted_blob, aes_key = encrypt_file_data(plaintext)

            # 4. RSA-OAEP encrypt AES key — use THIS user's public key
            self._log(f"Encrypting AES key for user '{self.current_user}'…")
            encrypted_aes_key = encrypt_aes_key(aes_key, username=self.current_user)

            # 5. Build output paths
            stem       = safe_filename(strip_extension(get_filename(filepath)))
            ts_tag     = datetime.now().strftime("%Y%m%d_%H%M%S")
            enc_path   = os.path.join(ENC_FILES_DIR, f"{stem}_{ts_tag}_enc.bin")
            key_path   = os.path.join(ENC_KEYS_DIR,  f"{stem}_{ts_tag}_key.bin")
            hash_path  = os.path.join(HASHES_DIR,    f"{stem}_{ts_tag}.sha256")

            # 6. Write artefacts
            self._log(f"Saving encrypted file → {enc_path}")
            write_file_bytes(enc_path, encrypted_blob)
            self._log(f"Saving encrypted AES key → {key_path}")
            write_file_bytes(key_path, encrypted_aes_key)
            self._log(f"Saving hash → {hash_path}")
            write_file_bytes(hash_path, file_hash.encode())

            # 7. Store metadata with owner
            self._log("Storing metadata…")
            record_id = add_file_record(
                original_name=get_filename(filepath),
                encrypted_path=enc_path,
                encrypted_key_path=key_path,
                hash_value=file_hash,
                owner=self.current_user,
            )

            # 8. Done
            self.enc_progress.stop()
            self._set_status("✅  Encryption complete")
            self._log(
                f"Encryption successful — owner: {self.current_user} | record: {record_id}",
                "SUCCESS",
            )
            self._write_enc_result([
                ("✅  Encryption Successful\n\n",     "success"),
                ("Owner          : ", "label"),
                (f"{self.current_user}\n",             ""),
                ("Original File  : ", "label"),
                (f"{get_filename(filepath)}\n",        ""),
                ("File Size      : ", "label"),
                (f"{_human_size(len(plaintext))}\n",   ""),
                ("SHA-256 Hash   : ", "label"),
                (f"{file_hash[:40]}…\n",               "muted"),
                ("Encrypted File : ", "label"),
                (f"{enc_path}\n",                      "muted"),
                ("AES Key File   : ", "label"),
                (f"{key_path}\n",                      "muted"),
                ("Record ID      : ", "label"),
                (f"{record_id}\n",                     "muted"),
            ])
            self._populate_records_tab()

        except FileNotFoundError as exc:
            self._handle_enc_error(f"File not found: {exc}")
        except PermissionError as exc:
            self._handle_enc_error(f"Permission denied: {exc}")
        except Exception as exc:
            self._handle_enc_error(str(exc))

    def _handle_enc_error(self, msg: str) -> None:
        self.enc_progress.stop()
        self._set_status("❌  Encryption failed")
        self._log(f"Encryption failed: {msg}", "ERROR")
        self._write_enc_result([("❌  Encryption Failed\n\n", "error"), (msg + "\n", "error")])

    # ── DECRYPT action ────────────────────────────────────────────────────────

    def _decrypt_action(self) -> None:
        enc_path = self.dec_path_var.get().strip()
        out_dir  = self.dec_out_var.get().strip()
        if not enc_path:
            messagebox.showwarning("No file", "Please select an encrypted file to decrypt.")
            return
        if not os.path.isfile(enc_path):
            messagebox.showerror("Not found", f"Encrypted file not found:\n{enc_path}")
            return
        if not out_dir:
            messagebox.showwarning("No output folder", "Please select an output folder.")
            return
        threading.Thread(target=self._run_decrypt,
                         args=(enc_path, out_dir), daemon=True).start()

    def _run_decrypt(self, enc_path: str, out_dir: str) -> None:
        self._set_status("⏳  Decrypting…")
        self.dec_progress.start(10)
        self._write_dec_result([("  Working…", "muted")])

        try:
            # 1. Load metadata record
            self._log(f"Looking up metadata for: {get_filename(enc_path)}")
            record = get_file_record(enc_path)
            if record is None:
                raise ValueError(
                    "No metadata record found for this file.\n"
                    "The file may not have been encrypted by this system,\n"
                    "or the metadata.json may have been deleted."
                )

            stored_hash   = record["hash"]
            original_name = record["original_name"]
            key_path      = record["encrypted_key_path"]
            file_owner    = record.get("owner", "")

            # 2. ACCESS CONTROL — only owner may decrypt
            if file_owner and self.current_user != file_owner:
                self.dec_progress.stop()
                self._set_status("🚫  Access denied")
                self._write_dec_result([
                    ("🚫  Access Denied\n\n", "error"),
                    ("This file was encrypted by ", "muted"),
                    (f"'{file_owner}'", "label"),
                    (" and can only be decrypted by its owner.\n\n", "muted"),
                    ("Current user  : ", "label"),
                    (f"'{self.current_user}'\n", "muted"),
                    ("File owner    : ", "label"),
                    (f"'{file_owner}'\n", "muted"),
                ])
                self._log(
                    f"[ACCESS DENIED] '{self.current_user}' tried to decrypt "
                    f"a file owned by '{file_owner}'.",
                    "ERROR",
                )
                return

            # 3. Read encrypted AES key
            self._log(f"Reading encrypted AES key: {key_path}")
            if not os.path.isfile(key_path):
                raise FileNotFoundError(f"Encrypted AES key not found: '{key_path}'")
            encrypted_aes_key = read_file_bytes(key_path)

            # 4. RSA-decrypt AES key with THIS user's private key
            self._log(f"Decrypting AES key for user '{self.current_user}'…")
            aes_key = decrypt_aes_key(encrypted_aes_key, username=self.current_user)

            # 5. Read + AES-decrypt the file
            self._log(f"Reading encrypted file: {enc_path}")
            encrypted_blob = read_file_bytes(enc_path)
            self._log("Decrypting with AES-256-CBC…")
            plaintext = decrypt_file_data(encrypted_blob, aes_key)

            # 6. Hash verification — ABORT if mismatch, do NOT save
            self._log("Verifying SHA-256 integrity hash…")
            actual_hash = compute_sha256_bytes(plaintext)
            hash_ok     = actual_hash.lower() == stored_hash.lower()

            if not hash_ok:
                self.dec_progress.stop()
                self._set_status("⚠️  Hash mismatch — decryption aborted")
                self._log(
                    "Hash verification FAILED ❌ — file may be tampered. "
                    "Decryption aborted, output NOT saved.",
                    "ERROR",
                )
                self._write_dec_result([
                    ("❌  Integrity Check Failed — Decryption Aborted\n\n", "error"),
                    ("Stored Hash    : ", "label"),
                    (f"{stored_hash[:48]}…\n",  "muted"),
                    ("Computed Hash  : ", "label"),
                    (f"{actual_hash[:48]}…\n\n", "muted"),
                    ("The file has been tampered with or is corrupted.\n"
                     "Decrypted output was NOT saved.\n", "error"),
                ])
                return

            # 7. Save decrypted file (only if hash matched)
            os.makedirs(out_dir, exist_ok=True)
            out_path = os.path.join(out_dir, f"decrypted_{original_name}")
            counter = 1
            base, ext = os.path.splitext(out_path)
            while os.path.exists(out_path):
                out_path = f"{base}_{counter}{ext}"
                counter += 1
            write_file_bytes(out_path, plaintext)
            self._log(f"Decrypted file saved → {out_path}")

            # 8. Done
            self.dec_progress.stop()
            self._set_status("✅  Decryption complete — File verified ✔")
            self._log(
                f"Decryption successful — hash verified ✔ | user: {self.current_user}",
                "SUCCESS",
            )
            self._write_dec_result([
                ("✅  Decryption Successful\n\n",    "success"),
                ("Decrypted By   : ", "label"),
                (f"{self.current_user}\n",            ""),
                ("Original Name  : ", "label"),
                (f"{original_name}\n",                ""),
                ("Saved To       : ", "label"),
                (f"{out_path}\n",                     "muted"),
                ("File Size      : ", "label"),
                (f"{_human_size(len(plaintext))}\n",  ""),
                ("Stored Hash    : ", "label"),
                (f"{stored_hash[:40]}…\n",            "muted"),
                ("Actual  Hash   : ", "label"),
                (f"{actual_hash[:40]}…\n\n",           "muted"),
                ("✔  File Integrity Verified — Original file is INTACT\n", "verify_ok"),
            ])

        except FileNotFoundError as exc:
            self._handle_dec_error(f"File not found: {exc}")
        except ValueError as exc:
            self._handle_dec_error(str(exc))
        except Exception as exc:
            self._handle_dec_error(str(exc))

    def _handle_dec_error(self, msg: str) -> None:
        self.dec_progress.stop()
        self._set_status("❌  Decryption failed")
        self._log(f"Decryption failed: {msg}", "ERROR")
        self._write_dec_result([("❌  Decryption Failed\n\n", "error"), (msg + "\n", "error")])

    # ── Close ─────────────────────────────────────────────────────────────────

    def _on_close(self) -> None:
        logger.info("Application closed by user '%s'.", self.current_user)
        self.root.destroy()
