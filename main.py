"""Local encrypted password vault desktop UI (Tkinter + ttkbootstrap)."""
from __future__ import annotations

import os
from pathlib import Path
from tkinter import messagebox

import ttkbootstrap as ttk
from ttkbootstrap.constants import *

from vault_core import (
    MIN_MASTER_LENGTH,
    InvalidMasterPassword,
    Vault,
    VaultError,
    delete_entry,
    estimate_entropy_bits,
    generate_password,
    search_entries,
    strength_label,
    upsert_entry,
)

DEFAULT_VAULT_PATH = Path(
    os.environ.get("PASSWORD_VAULT_PATH", str(Path(__file__).resolve().with_name("vault.json")))
)
CLIPBOARD_CLEAR_MS = 30_000


class VaultApp:
    def __init__(self, root: ttk.Window, vault_path: Path | str = DEFAULT_VAULT_PATH):
        self.root = root
        self.vault = Vault(vault_path)
        self.master_password: str | None = None
        self.entries: list[dict[str, str]] = []
        self.displayed_entries: list[dict[str, str]] = []
        self._clipboard_after_id: str | None = None

        self.root.title("Local Password Vault")
        self.root.geometry("900x740")
        self.root.minsize(760, 640)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self.container = ttk.Frame(self.root, padding=22)
        self.container.pack(fill=BOTH, expand=True)
        if self.vault.exists():
            self._show_unlock_view()
        else:
            self._show_create_view()

    def _clear_container(self) -> None:
        for child in self.container.winfo_children():
            child.destroy()

    def _set_foreground(self, label: ttk.Label, color: str) -> None:
        try:
            label.configure(foreground=color)
        except Exception:
            pass

    def _show_create_view(self) -> None:
        self._clear_container()
        self.master_password = None
        frame = ttk.Frame(self.container, padding=(60, 36, 60, 36))
        frame.pack(fill=BOTH, expand=True)

        ttk.Label(frame, text="Create your local vault", font=("Segoe UI", 24, "bold")).pack(anchor="w")
        ttk.Label(
            frame,
            text="Your credentials are encrypted on this device. Pick a master password you will remember.",
            wraplength=620,
        ).pack(anchor="w", pady=(8, 24))

        form = ttk.Labelframe(frame, text="Master password", padding=18)
        form.pack(fill=X)

        ttk.Label(form, text="Master password (at least 8 characters)").grid(row=0, column=0, sticky="w", pady=(0, 4))
        self.create_master_entry = ttk.Entry(form, show="*", width=44)
        self.create_master_entry.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        ttk.Label(form, text="Confirm master password").grid(row=2, column=0, sticky="w", pady=(0, 4))
        self.create_confirm_entry = ttk.Entry(form, show="*", width=44)
        self.create_confirm_entry.grid(row=3, column=0, sticky="ew", pady=(0, 12))
        form.columnconfigure(0, weight=1)

        self.create_status = ttk.Label(frame, text="")
        self.create_status.pack(anchor="w", pady=(12, 4))
        ttk.Label(
            frame,
            text="There is no password recovery if you forget the master password. The master password is never stored.",
            wraplength=620,
        ).pack(anchor="w", pady=(0, 16))

        button = ttk.Button(frame, text="Create encrypted vault", command=self._create_vault, bootstyle=PRIMARY)
        button.pack(anchor="w")

        self.create_confirm_entry.bind("<Return>", lambda event: self._create_vault())
        self.create_master_entry.focus_set()

    def _create_vault(self) -> None:
        master = self.create_master_entry.get()
        confirm = self.create_confirm_entry.get()
        if len(master) < MIN_MASTER_LENGTH:
            self._set_foreground(self.create_status, "#b91c1c")
            self.create_status.configure(text=f"Use at least {MIN_MASTER_LENGTH} characters for the master password.")
            return
        if master != confirm:
            self._set_foreground(self.create_status, "#b91c1c")
            self.create_status.configure(text="The two master passwords do not match.")
            return
        try:
            self.entries = self.vault.create(master)
        except VaultError as exc:
            self._set_foreground(self.create_status, "#b91c1c")
            self.create_status.configure(text=str(exc))
            return
        self.master_password = master
        self._show_vault_view()

    def _show_unlock_view(self) -> None:
        self._clear_container()
        frame = ttk.Frame(self.container, padding=(60, 36, 60, 36))
        frame.pack(fill=BOTH, expand=True)

        ttk.Label(frame, text="Unlock your vault", font=("Segoe UI", 24, "bold")).pack(anchor="w")
        ttk.Label(
            frame,
            text="Enter the master password for the encrypted vault stored on this device.",
            wraplength=620,
        ).pack(anchor="w", pady=(8, 24))

        form = ttk.Labelframe(frame, text="Master password", padding=18)
        form.pack(fill=X)
        ttk.Label(form, text="Master password").grid(row=0, column=0, sticky="w", pady=(0, 4))
        self.unlock_master_entry = ttk.Entry(form, show="*", width=44)
        self.unlock_master_entry.grid(row=1, column=0, sticky="ew")
        form.columnconfigure(0, weight=1)

        self.unlock_status = ttk.Label(frame, text="")
        self.unlock_status.pack(anchor="w", pady=(12, 10))

        ttk.Button(frame, text="Unlock vault", command=self._unlock_vault, bootstyle=PRIMARY).pack(anchor="w")
        self.unlock_master_entry.bind("<Return>", lambda event: self._unlock_vault())
        self.unlock_master_entry.focus_set()

    def _unlock_vault(self) -> None:
        master = self.unlock_master_entry.get()
        if not master:
            self._set_foreground(self.unlock_status, "#b91c1c")
            self.unlock_status.configure(text="Enter your master password.")
            return
        try:
            self.entries = self.vault.load(master)
        except InvalidMasterPassword:
            self._set_foreground(self.unlock_status, "#b91c1c")
            self.unlock_status.configure(text="Incorrect master password. Please try again.")
            self.unlock_master_entry.select_range(0, END)
            return
        except (VaultError, FileNotFoundError) as exc:
            self._set_foreground(self.unlock_status, "#b91c1c")
            self.unlock_status.configure(text=str(exc))
            return
        self.master_password = master
        self._show_vault_view()

    def _show_vault_view(self) -> None:
        self._clear_container()
        header = ttk.Frame(self.container)
        header.pack(fill=X)
        left = ttk.Frame(header)
        left.pack(side=LEFT, fill=X, expand=True)
        ttk.Label(left, text="Local Password Vault", font=("Segoe UI", 22, "bold")).pack(anchor="w")
        ttk.Label(
            left,
            text="Encrypted on this device · PBKDF2-HMAC-SHA256 + Fernet · clipboard clears after 30 seconds",
        ).pack(anchor="w", pady=(2, 0))
        ttk.Button(header, text="Lock vault", command=self._lock_vault).pack(side=RIGHT, anchor="n")
        ttk.Separator(self.container).pack(fill=X, pady=12)

        search_frame = ttk.Frame(self.container)
        search_frame.pack(fill=X, pady=(0, 8))
        ttk.Label(search_frame, text="Search saved entries").pack(side=LEFT, padx=(0, 8))
        self.search_var = ttk.StringVar(value="")
        self.search_entry = ttk.Entry(search_frame, textvariable=self.search_var)
        self.search_entry.pack(side=LEFT, fill=X, expand=True)
        self.search_entry.bind("<KeyRelease>", lambda event: self._refresh_tree())
        self.entry_count_var = ttk.StringVar(value="")
        ttk.Label(search_frame, textvariable=self.entry_count_var).pack(side=LEFT, padx=(10, 0))

        list_frame = ttk.Labelframe(self.container, text="Saved entries", padding=10)
        list_frame.pack(fill=BOTH, expand=True)
        columns = ("platform", "user_id", "password")
        self.tree = ttk.Treeview(list_frame, columns=columns, show="headings", height=8, selectmode="browse")
        self.tree.heading("platform", text="Platform")
        self.tree.heading("user_id", text="User ID")
        self.tree.heading("password", text="Password")
        self.tree.column("platform", width=240, anchor="w")
        self.tree.column("user_id", width=300, anchor="w")
        self.tree.column("password", width=160, anchor="w")
        scrollbar = ttk.Scrollbar(list_frame, orient=VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=LEFT, fill=BOTH, expand=True)
        scrollbar.pack(side=RIGHT, fill=Y)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        details = ttk.Labelframe(self.container, text="Entry details", padding=12)
        details.pack(fill=X, pady=(10, 6))
        details.columnconfigure(1, weight=1)
        details.columnconfigure(3, weight=1)

        self.platform_var = ttk.StringVar()
        self.user_var = ttk.StringVar()
        self.password_var = ttk.StringVar()
        self.show_password_var = ttk.BooleanVar(value=False)

        ttk.Label(details, text="Platform").grid(row=0, column=0, sticky="e", padx=(0, 8), pady=4)
        self.platform_entry = ttk.Entry(details, textvariable=self.platform_var, width=28)
        self.platform_entry.grid(row=0, column=1, sticky="ew", padx=(0, 14), pady=4)
        ttk.Label(details, text="User ID / email").grid(row=0, column=2, sticky="e", padx=(0, 8), pady=4)
        self.user_entry = ttk.Entry(details, textvariable=self.user_var, width=28)
        self.user_entry.grid(row=0, column=3, sticky="ew", pady=4)

        ttk.Label(details, text="Password").grid(row=1, column=0, sticky="e", padx=(0, 8), pady=4)
        self.password_entry = ttk.Entry(details, textvariable=self.password_var, show="*", width=28)
        self.password_entry.grid(row=1, column=1, sticky="ew", padx=(0, 14), pady=4)
        self.show_check = ttk.Checkbutton(
            details,
            text="Show password",
            variable=self.show_password_var,
            command=self._toggle_password_visibility,
        )
        self.show_check.grid(row=1, column=2, sticky="w", padx=(0, 14), pady=4)
        self.copy_button = ttk.Button(details, text="Copy password", command=self._copy_password)
        self.copy_button.grid(row=1, column=3, sticky="e", pady=4)

        ttk.Label(details, text="Strength").grid(row=2, column=0, sticky="e", padx=(0, 8), pady=(6, 2))
        self.strength_bar = ttk.Progressbar(details, length=220, maximum=100, value=0)
        self.strength_bar.grid(row=2, column=1, sticky="w", pady=(6, 2))
        self.strength_var = ttk.StringVar(value="Enter or generate a password")
        ttk.Label(details, textvariable=self.strength_var).grid(row=2, column=2, columnspan=2, sticky="w", padx=(0, 0), pady=(6, 2))

        self.password_var.trace_add("write", lambda *args: self._update_strength())

        generator = ttk.Labelframe(self.container, text="Password generator", padding=10)
        generator.pack(fill=X, pady=(6, 8))
        self.length_var = ttk.StringVar(value="16")
        self.upper_var = ttk.BooleanVar(value=True)
        self.lower_var = ttk.BooleanVar(value=True)
        self.digits_var = ttk.BooleanVar(value=True)
        self.symbols_var = ttk.BooleanVar(value=True)
        ttk.Label(generator, text="Length").grid(row=0, column=0, padx=(0, 6))
        ttk.Entry(generator, textvariable=self.length_var, width=5).grid(row=0, column=1, padx=(0, 12))
        ttk.Checkbutton(generator, text="Uppercase", variable=self.upper_var).grid(row=0, column=2, padx=(0, 8))
        ttk.Checkbutton(generator, text="Lowercase", variable=self.lower_var).grid(row=0, column=3, padx=(0, 8))
        ttk.Checkbutton(generator, text="Numbers", variable=self.digits_var).grid(row=0, column=4, padx=(0, 8))
        ttk.Checkbutton(generator, text="Symbols", variable=self.symbols_var).grid(row=0, column=5, padx=(0, 12))
        ttk.Button(generator, text="Generate password", command=self._generate_password, bootstyle=PRIMARY).grid(row=0, column=6)

        actions = ttk.Frame(self.container)
        actions.pack(fill=X)
        ttk.Button(actions, text="Save entry", command=self._save_entry, bootstyle=SUCCESS).pack(side=LEFT, padx=(0, 8))
        ttk.Button(actions, text="New entry", command=self._clear_form).pack(side=LEFT, padx=(0, 8))
        ttk.Button(actions, text="Delete selected", command=self._delete_selected, bootstyle=DANGER).pack(side=LEFT)

        self.status_label = ttk.Label(self.container, text="Ready")
        self.status_label.pack(anchor="w", pady=(10, 0))

        self._refresh_tree()

    def _set_status(self, message: str, error: bool = False) -> None:
        if hasattr(self, "status_label") and self.status_label.winfo_exists():
            self.status_label.configure(text=message)
            self._set_foreground(self.status_label, "#b91c1c" if error else "#0f766e")

    def _refresh_tree(self) -> None:
        query = self.search_var.get() if hasattr(self, "search_var") else ""
        self.displayed_entries = search_entries(self.entries, query)
        for row in self.tree.get_children():
            self.tree.delete(row)
        for index, entry in enumerate(self.displayed_entries):
            self.tree.insert(
                "",
                END,
                iid=str(index),
                values=(entry.get("platform", ""), entry.get("user_id", ""), "••••••••"),
            )
        self.entry_count_var.set(f"{len(self.displayed_entries)} of {len(self.entries)} entries")

    def _on_tree_select(self, event=None) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        try:
            entry = self.displayed_entries[int(selection[0])]
        except (ValueError, IndexError):
            return
        self.platform_var.set(entry.get("platform", ""))
        self.user_var.set(entry.get("user_id", ""))
        self.password_var.set(entry.get("password", ""))
        self._set_status(f"Loaded entry for {entry.get('platform', '')}.")

    def _toggle_password_visibility(self) -> None:
        self.password_entry.configure(show="" if self.show_password_var.get() else "*")

    def _update_strength(self) -> None:
        password = self.password_var.get()
        bits = estimate_entropy_bits(password)
        if not password:
            self.strength_bar.configure(value=0)
            self.strength_var.set("Enter or generate a password")
            return
        self.strength_bar.configure(value=min(bits, 100))
        if bits < 40:
            style = "danger-striped"
        elif bits < 60:
            style = "warning-striped"
        else:
            style = "success-striped"
        try:
            self.strength_bar.configure(bootstyle=style)
        except Exception:
            pass
        self.strength_var.set(f"Estimated entropy: {bits:.0f} bits · {strength_label(bits)}")

    def _schedule_clipboard_clear(self, expected: str) -> None:
        if self._clipboard_after_id is not None:
            try:
                self.root.after_cancel(self._clipboard_after_id)
            except Exception:
                pass
        self._clipboard_after_id = self.root.after(CLIPBOARD_CLEAR_MS, self._clear_clipboard_if_unchanged, expected)

    def _clear_clipboard_if_unchanged(self, expected: str) -> None:
        self._clipboard_after_id = None
        try:
            if self.root.clipboard_get() == expected:
                self.root.clipboard_clear()
                self.root.update_idletasks()
                self._set_status("Clipboard cleared.")
        except Exception:
            pass

    def _copy_value(self, value: str) -> bool:
        if not value:
            self._set_status("There is no password to copy.", error=True)
            return False
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
            self.root.update_idletasks()
        except Exception:
            self._set_status("Could not access the clipboard on this system.", error=True)
            return False
        self._schedule_clipboard_clear(value)
        self._set_status("Password copied to clipboard. It will be cleared after 30 seconds.")
        return True

    def _copy_password(self) -> None:
        self._copy_value(self.password_var.get())

    def _generate_password(self) -> None:
        try:
            length = int(self.length_var.get().strip())
        except ValueError:
            self._set_status("Password length must be a whole number.", error=True)
            return
        try:
            password = generate_password(
                length=length,
                use_upper=self.upper_var.get(),
                use_lower=self.lower_var.get(),
                use_digits=self.digits_var.get(),
                use_symbols=self.symbols_var.get(),
            )
        except ValueError as exc:
            self._set_status(str(exc), error=True)
            return
        self.password_var.set(password)
        self.show_password_var.set(True)
        self._toggle_password_visibility()
        self._copy_value(password)
        self._set_status("Strong password generated and copied. It will be cleared from the clipboard after 30 seconds.")

    def _save_entry(self) -> None:
        if not self.master_password:
            self._set_status("Unlock the vault before saving.", error=True)
            return
        try:
            updated_entries, action = upsert_entry(
                self.entries,
                self.platform_var.get(),
                self.user_var.get(),
                self.password_var.get(),
            )
            self.vault.save(self.master_password, updated_entries)
        except (ValueError, VaultError) as exc:
            self._set_status(str(exc), error=True)
            return
        self.entries = updated_entries
        self._refresh_tree()
        self._set_status(f"Entry {action}: {self.platform_var.get().strip()}.")

    def _clear_form(self) -> None:
        self.platform_var.set("")
        self.user_var.set("")
        self.password_var.set("")
        self.show_password_var.set(False)
        self._toggle_password_visibility()
        for row in self.tree.selection():
            self.tree.selection_remove(row)
        self._set_status("Ready for a new entry.")
        self.platform_entry.focus_set()

    def _delete_selected(self) -> None:
        selection = self.tree.selection()
        if not selection:
            self._set_status("Select an entry to delete first.", error=True)
            return
        try:
            entry = self.displayed_entries[int(selection[0])]
        except (ValueError, IndexError):
            return
        if not messagebox.askyesno(
            "Delete entry",
            f"Delete the saved entry for {entry.get('platform', '')} / {entry.get('user_id', '')}?",
        ):
            return
        if not self.master_password:
            self._set_status("Unlock the vault before deleting.", error=True)
            return
        updated_entries, removed = delete_entry(
            self.entries, entry.get("platform", ""), entry.get("user_id", "")
        )
        if not removed:
            self._set_status("That entry is no longer in the vault.", error=True)
            self._refresh_tree()
            return
        try:
            self.vault.save(self.master_password, updated_entries)
        except VaultError as exc:
            self._set_status(str(exc), error=True)
            return
        self.entries = updated_entries
        self._clear_form()
        self._refresh_tree()
        self._set_status("Entry deleted.")

    def _lock_vault(self) -> None:
        self.master_password = None
        self.entries = []
        self.displayed_entries = []
        self._show_unlock_view()

    def _on_close(self) -> None:
        if self._clipboard_after_id is not None:
            try:
                self.root.after_cancel(self._clipboard_after_id)
            except Exception:
                pass
        self.master_password = None
        self.root.destroy()


def main() -> None:
    root = ttk.Window(themename="flatly")
    VaultApp(root, DEFAULT_VAULT_PATH)
    root.mainloop()


if __name__ == "__main__":
    main()
