# Tests and checks

## Run the suite

From the project folder with Docker running:

```sh
docker compose build
docker compose run --rm --entrypoint python vault -m unittest discover -s tests -v
docker compose run --rm --user 0 --entrypoint python vault -m unittest discover -s tests -v
```

The second run includes the two-OS-user ownership test. Root is only used
for this test; normal commands run as the non-root `app` user. Tests use
temporary vaults and fictional credentials.

| Environment | Saved result |
|---|---|
| Linux, normal user | 59 passed, one root-only test skipped |
| Linux, root test run | All 60 passed |
| Windows | 49 passed, 11 platform-specific tests skipped |

## Coverage

| Test file | Main checks |
|---|---|
| `test_security.py` | Encryption, tampering, authentication, input boundaries, CRUD, and generic/unexpected error handling |
| `test_audit.py` | Private event logs, no saved secrets, log injection rejection, and logging failures |
| `test_storage.py` | Ownership, permissions, symlinks/hardlinks/FIFOs, and directory replacement |
| `test_locking.py` | Concurrent command rejection and lock release |
| `test_memory.py` | Owned-buffer cleanup, failure paths, and Linux dump restrictions |
| `test_terminal.py` | Actual hidden input, CRUD, persistence, and Ctrl+C in a Linux terminal |
| `test_clipboard.py` | Timeout/Ctrl+C cleanup, newer content preservation, unavailable backend, and clear failures |

Raw results are in [test-results/](test-results/): `linux.txt`, `windows.txt`,
`terminal.txt`, `persistence.txt`, `clipboard.txt`, and `dependencies.json`.

A separate Windows check used the actual clipboard and a temporary encrypted
vault. It verified retrieval, the full 20-second timeout, Ctrl+C, unchanged
vault bytes, and no secrets in output/logs. The master-password prompt used
fictional test input. Hidden prompts are covered by the Linux PTY tests.

## Manual demo

I ran the terminal demo with fictional credentials: create, add, list, get,
update, and delete. I checked that typing passwords stayed invisible, `get`
displayed `[hidden]`, a wrong master password was rejected, entries survived
between commands, and Ctrl+C left the vault usable.

## Dependencies

`cryptography` was updated from `48.0.1` to `50.0.2` after three unique advisories
were reported: `PYSEC-2026-3552`, `PYSEC-2026-3553`, and `PYSEC-2026-3554`. The affected
certificate/PKCS7 features are unused by this vault. The follow-up `pip-audit`
scan found no known advisories in the six checked runtime packages, including
the pinned `pyperclip` `1.11.0` clipboard dependency.
The `pip` installer and OS packages were outside that scan.

## Requirement coverage

Passing the suite verifies the checks it contains, not every requirement.

| Project requirement | Verification status |
|---|---|
| Encrypted credential storage (CRUD) | Implemented and tested (Argon2id + AES-256-GCM whole-vault encryption) |
| Master-password authentication | Verified on every command via salted Argon2id key derivation and AES-GCM tag check |
| Secure memory handling | Owned buffers wiped and failure paths tested; Linux dump controls verified; Python/native-copy limits documented |
| Full input validation and sanitization | Implemented and tested across length, type, Unicode, control chars, paths, and JSON schema/duplicates |
| Intuitive CLI without cleartext display | Hidden prompts verified via real Linux PTY; `get` shows `[hidden]`; optional local `get --copy` auto-clears |
| Per-user record access control | Tested for separate Linux OS users (`UID 10001` vs `10002`); one shared Docker UID is one identity |
| Structured logging and generic error handling | Implemented and tested; catch-all error guards prevent tracebacks; logs exclude secrets and saved fields |
| Final report with all four required sections | Complete in `docs/REPORT.md` and `docs/REPORT.pdf` with architecture diagram, CWE threat model, test tables, and IEEE references |

Password retrieval is implemented with `get --copy` on a local desktop.
Passwords are never printed. Matching clipboard text is cleared after
20 seconds or Ctrl+C; newer content is preserved. Docker has no desktop
clipboard and returns a controlled error for this optional flag.

Authentication works through salted Argon2id key derivation and AES-GCM tag
verification. No separate password hash is stored; instead, the salted KDF
derives the key and authenticated decryption verifies it. `REPORT.md` explains
this offline-vault design and the use of OS users for record ownership.

## Known limitations

Python cannot guarantee erasure of every secret copy. Memory tests verify
owned buffers and cleanup paths, not physical RAM or swap forensics. Network
filesystems, every possible race condition, and a compromised OS are outside
the scope of these checks. Clipboard history/sync, other local applications,
and forced process termination can retain copies beyond the 20-second timer.
Real clipboard integration was tested on Windows.
