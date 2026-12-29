# Local Password Vault

> **Concept:** An offline Python/Tkinter desktop password vault rebuilt from a plaintext CSV prototype using PBKDF2-HMAC-SHA256 key derivation, Fernet encryption, a secrets-based generator, and auto-clearing clipboard.

A small desktop password manager built with Python, Tkinter and `ttkbootstrap`.

I started this project while learning GUI programming. The first version generated passwords and saved them to a plaintext `Passwords.csv` file. Plaintext storage was not something I wanted to keep, so I rebuilt it as a local encrypted vault: one master password unlocks the app, all saved entries are encrypted on disk, and password generation now uses Python's `secrets` module instead of `random`.

It is still a learning project and has not been independently security-audited. For critical accounts, use a mature password manager with a team behind it. This one is meant to show how the pieces fit together and to be useful offline for simple personal entries.

## What it does

- Create a local vault protected by a master password (first launch), then unlock it on later runs.
- Generate passwords from 4 to 128 characters using cryptographically secure randomness (`secrets`), with selectable uppercase, lowercase, numbers and symbols. At least one character from every selected category is guaranteed.
- Show an honest **estimated entropy** value and a simple strength label (Weak / Fair / Good / Strong), based on character length and diversity.
  - This is an estimate for random strings; it does not detect reused words or breached passwords.
- Save, update, search, reveal, copy and delete credentials (`platform`, `user ID / email`, `password`).
- Copy passwords to the clipboard and automatically clear the clipboard after 30 seconds if it still contains that copied value.
- Lock the app to return to the master-password screen without saving the master password anywhere.
- Store entries in an encrypted `vault.json` file (path can be overridden with `PASSWORD_VAULT_PATH`).

## Encryption and privacy details

- **Key derivation:** PBKDF2-HMAC-SHA256 with a random 16-byte salt and 600,000 iterations (`cryptography.hazmat`).
- **Encryption:** Fernet (AES-128-CBC + HMAC-SHA256) over the JSON entry list.
- **What is on disk:** only the encrypted token, salt, iteration count and format version. Platform names, user IDs and passwords are not stored in plaintext.
- **Master password:** never stored; if it is forgotten, the vault cannot be decrypted. There is no recovery backdoor.
- **Atomic writes:** the vault is written to a temporary file, flushed/fsynced and moved into place; on POSIX systems the file permissions are restricted to the owner (`0600` on a best-effort basis).
- **Clipboard:** copied passwords are cleared after 30 seconds when the clipboard value still matches.
- **Scope:** local desktop use only — there is no cloud sync, browser extension, auto-fill or audited cryptographic review.

The old plaintext CSV format is no longer written by the app. If you still have a legacy `Passwords.csv`, `vault_core.read_legacy_csv()` can read it for a one-time migration; delete the CSV securely after moving entries into `vault.json`. `Passwords.csv`, `vault.json` and `*.csv` files are ignored by `.gitignore` and should never be committed.

## UI overview

The rebuilt UI is intentionally straightforward:

- A first-run screen to create the master password, or an unlock screen if a vault already exists.
- A searchable saved-entries list (passwords shown as `••••••••`).
- An entry form with platform, user ID, masked password, show/hide toggle, copy button, and entropy estimate.
- A password generator panel with length and character-type options.
- Clear status messages for saved/updated/deleted entries, copied passwords, and errors.

## Requirements

- Python 3.10+ (tested on Python 3.12)
- Tkinter (usually bundled with Python; on some Linux distributions install `python3-tk`)
- `cryptography`
- `ttkbootstrap`

Install with:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements.txt
```

## Run it

```bash
python main.py
```

Optional vault location override:

```bash
PASSWORD_VAULT_PATH=/path/to/my-vault.json python main.py
```

The app will create the vault when you set your master password. Keep a backup of `vault.json` and remember your master password — neither the app nor anyone else can recover the master password.

## Tests

The core encryption, generation and entry logic is separated from the GUI in `vault_core.py` so it can be tested without a display:

```bash
python -m unittest discover -s tests -v
```

Current test coverage includes:

- Generated passwords contain the requested length and selected character categories.
- Invalid generator settings raise clear errors.
- Entropy estimates increase with password strength.
- Encrypt/decrypt round-trip works; ciphertext does not contain the plaintext entries.
- Wrong master password raises `InvalidMasterPassword`.
- Each encryption uses a fresh random salt.
- Upsert, case-insensitive search and delete logic.
- Vault creation, save/reload, permissions and legacy CSV reading.
- Master password rules and vault file format checks.

## Project structure

```text
Password_Manager/
├── main.py                    # Tkinter/ttkbootstrap UI and app flow
├── vault_core.py              # Encryption, generator, validation, entry logic
├── tests/
│   └── test_vault_core.py     # unittest suite (no display needed)
├── requirements.txt
├── LICENSE
└── README.md
```

## What I learned / improved in this rebuild

- Replaced plaintext CSV storage with authenticated encryption and password-based key derivation.
- Replaced `random.choice` with `secrets` for security-sensitive generation.
- Stopped hardcoding placeholder email/phone defaults and removed unclear "auto-fill" buttons.
- Split cryptography and entry logic into `vault_core.py` so it can be unit tested.
- Made refresh/unlock/error states clearer and stopped showing passwords in pop-up dialogs.
- Added explicit limits on input lengths and a warning that the master password cannot be recovered.
- Kept the README honest about what the project is and is not.

## Limitations and honest notes

- This is a personal learning project, not a production password manager.
- The entropy estimate is a rough guide, not a breach check.
- No two-factor authentication, secure memory wiping, portable browser integration, or encrypted backup system.
- The master password and decrypted entries exist in process memory while unlocked.
- Clipboard clearing can fail if another app takes ownership of the clipboard; that is outside this app's control.
- If you lose the master password or the `vault.json` file, the data is unrecoverable.

## License

MIT — see [LICENSE](LICENSE).
