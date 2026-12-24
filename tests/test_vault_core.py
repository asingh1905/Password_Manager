"""Unit tests for Password_Manager vault_core (no GUI required)."""
from __future__ import annotations

import base64
import csv
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from vault_core import (
    InvalidMasterPassword,
    Vault,
    VaultError,
    clean_entry,
    delete_entry,
    derive_key,
    encrypt_vault,
    decrypt_vault,
    estimate_entropy_bits,
    generate_password,
    read_legacy_csv,
    search_entries,
    strength_label,
    upsert_entry,
)

TEST_ITERATIONS = 1000
TEST_MASTER = "correct horse battery staple"


class GeneratorAndStrengthTests(unittest.TestCase):
    def test_generated_password_respects_length_and_categories(self):
        password = generate_password(20, True, True, True, True)
        self.assertEqual(len(password), 20)
        self.assertRegex(password, r"[A-Z]")
        self.assertRegex(password, r"[a-z]")
        self.assertRegex(password, r"[0-9]")
        self.assertRegex(password, r"[^A-Za-z0-9]")

    def test_generated_password_with_selected_categories_only(self):
        password = generate_password(12, use_upper=False, use_lower=False, use_digits=True, use_symbols=False)
        self.assertEqual(len(password), 12)
        self.assertTrue(password.isdigit())

    def test_invalid_generator_options_raise(self):
        with self.assertRaises(ValueError):
            generate_password(3)
        with self.assertRaises(ValueError):
            generate_password(16, False, False, False, False)
        with self.assertRaises(ValueError):
            generate_password("16")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            generate_password(200)

    def test_entropy_and_labels(self):
        self.assertEqual(estimate_entropy_bits(""), 0.0)
        weak = estimate_entropy_bits("abc")
        strong = estimate_entropy_bits("Correct-Horse-9!Battery")
        self.assertLess(weak, strong)
        self.assertEqual(strength_label(20), "Weak")
        self.assertEqual(strength_label(45), "Fair")
        self.assertEqual(strength_label(70), "Good")
        self.assertEqual(strength_label(95), "Strong")


class EncryptionTests(unittest.TestCase):
    def test_roundtrip_and_no_plaintext_in_payload(self):
        entries = [{"platform": "Example", "user_id": "alice@example.com", "password": "s3cret!Value"}]
        payload = encrypt_vault(entries, TEST_MASTER, iterations=TEST_ITERATIONS)
        serialized = json.dumps(payload)
        self.assertNotIn("s3cret!Value", serialized)
        self.assertNotIn("alice@example.com", serialized)
        self.assertEqual(decrypt_vault(payload, TEST_MASTER), entries)

    def test_wrong_master_password_fails(self):
        payload = encrypt_vault([{"platform": "X", "user_id": "u", "password": "p"}], TEST_MASTER, iterations=TEST_ITERATIONS)
        with self.assertRaises(InvalidMasterPassword):
            decrypt_vault(payload, "wrong master password")

    def test_different_salts_and_keys(self):
        payload_a = encrypt_vault([], TEST_MASTER, iterations=TEST_ITERATIONS)
        payload_b = encrypt_vault([], TEST_MASTER, iterations=TEST_ITERATIONS)
        self.assertNotEqual(payload_a["salt"], payload_b["salt"])
        self.assertNotEqual(payload_a["token"], payload_b["token"])
        with self.assertRaises(VaultError):
            derive_key(TEST_MASTER, b"short", iterations=TEST_ITERATIONS)


class EntryLogicTests(unittest.TestCase):
    def test_upsert_updates_matching_case_insensitively(self):
        entries, action = upsert_entry([], "GitHub", "Alice", "one")
        self.assertEqual(action, "added")
        entries, action = upsert_entry(entries, "github", "alice", "two")
        self.assertEqual(action, "updated")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["password"], "two")

    def test_search_and_delete(self):
        entries = [
            {"platform": "GitHub", "user_id": "alice", "password": "a"},
            {"platform": "Mail", "user_id": "alice@example.com", "password": "b"},
        ]
        self.assertEqual(len(search_entries(entries, "git")), 1)
        self.assertEqual(len(search_entries(entries, "EXAMPLE")), 1)
        self.assertEqual(len(search_entries(entries, "")), 2)
        remaining, removed = delete_entry(entries, "github", "ALICE")
        self.assertTrue(removed)
        self.assertEqual(len(remaining), 1)
        _, removed_again = delete_entry(remaining, "github", "alice")
        self.assertFalse(removed_again)

    def test_clean_entry_validation(self):
        with self.assertRaises(ValueError):
            clean_entry("", "user", "pass")
        with self.assertRaises(ValueError):
            clean_entry("Site", "", "pass")
        with self.assertRaises(ValueError):
            clean_entry("Site", "user", "")
        with self.assertRaises(ValueError):
            clean_entry("x" * 201, "user", "pass")


class VaultFileTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.vault_path = Path(self.temp_dir.name) / "vault.json"
        self.vault = Vault(self.vault_path, iterations=TEST_ITERATIONS)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_create_save_reload_and_wrong_password(self):
        self.assertFalse(self.vault.exists())
        self.assertEqual(self.vault.create(TEST_MASTER), [])
        self.assertTrue(self.vault.exists())
        raw = self.vault_path.read_text(encoding="utf-8")
        self.assertNotIn(TEST_MASTER, raw)
        entries = [
            {"platform": "GitHub", "user_id": "alice", "password": "secret-password"},
            {"platform": "Mail", "user_id": "alice@example.com", "password": "mail-password"},
        ]
        self.vault.save(TEST_MASTER, entries)
        self.assertNotIn("secret-password", self.vault_path.read_text(encoding="utf-8"))
        loaded = Vault(self.vault_path, iterations=TEST_ITERATIONS).load(TEST_MASTER)
        self.assertEqual(loaded, entries)
        with self.assertRaises(InvalidMasterPassword):
            Vault(self.vault_path, iterations=TEST_ITERATIONS).load("not the master")
        payload = json.loads(self.vault_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["version"], 1)
        self.assertEqual(payload["iterations"], TEST_ITERATIONS)
        self.assertGreaterEqual(len(base64.b64decode(payload["salt"])), 16)

    def test_create_rejects_short_master_and_existing_vault(self):
        with self.assertRaises(VaultError):
            self.vault.create("short")
        self.vault.create(TEST_MASTER)
        with self.assertRaises(VaultError):
            self.vault.create(TEST_MASTER)

    def test_save_requires_unlocked_vault_context(self):
        self.vault.create(TEST_MASTER)
        fresh_vault = Vault(self.vault_path, iterations=TEST_ITERATIONS)
        with self.assertRaises(VaultError):
            fresh_vault.save(TEST_MASTER, [])

    def test_file_permissions_when_supported(self):
        self.vault.create(TEST_MASTER)
        if os.name == "posix":
            mode = stat.S_IMODE(self.vault_path.stat().st_mode)
            self.assertEqual(mode & 0o077, 0)

    def test_legacy_csv_import(self):
        csv_path = Path(self.temp_dir.name) / "Passwords.csv"
        with csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["Platform", "UserId", "Password"])
            writer.writeheader()
            writer.writerow({"Platform": "GitHub", "UserId": "alice", "Password": "pw1"})
            writer.writerow({"Platform": "Blank", "UserId": "", "Password": ""})
        entries = read_legacy_csv(csv_path)
        self.assertEqual(entries, [{"platform": "GitHub", "user_id": "alice", "password": "pw1"}])


if __name__ == "__main__":
    unittest.main()
