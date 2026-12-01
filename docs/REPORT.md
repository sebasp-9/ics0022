# Secure Password Manager

## 1 Introduction

This project is an offline command-line password manager built for ICS0022 Secure Programming at Tallinn University of Technology [1]. A local user creates an encrypted vault protected by a master password and can add, list, view, copy, update, and delete saved logins from a terminal. The main goal is to protect stored credentials at rest and during execution while defending against common secure-programming vulnerabilities covered in the course: cryptographic misuse, improper input validation, path traversal and symlink or TOCTOU file races, weak access control, memory exposure, unsafe error handling, and sensitive logging [1], [2].

The application (`pwvault`) is written in Python 3.12 with three pinned runtime dependencies: `argon2-cffi` (`25.1.0`) for Argon2id key derivation, `cryptography` (`50.0.2`) for AES-256-GCM authenticated encryption, and `pyperclip` (`1.11.0`) for optional local desktop clipboard retrieval [3], [4], [5], [6]. Password prompts disable terminal echo, and saved passwords are never printed to standard output. Optional `get --copy` copies a password to the local desktop clipboard for 20 seconds and clears matching text automatically. Network services, browser interfaces, multi-user record sharing, synchronization, and forgotten-password recovery are outside the scope of this project.

The application, Docker/Linux test environment, automated security test suite, real terminal and clipboard checks, and dependency scan are complete and working [3]. All 60 automated unit tests pass in Linux as root (including two-OS-user ownership isolation and real pseudo-terminal checks), 59 pass as the normal non-root user (with the root-only isolation test skipped), and 49 pass natively on Windows (with 11 Linux/POSIX-specific tests skipped). Because Python manages immutable strings and native extension buffers internally, strict immediate erasure of every secret copy in physical RAM cannot be guaranteed; this limitation and the mitigating controls in place are discussed openly in Sections 2.5 and 3.4.

## 2 Implementation

The code is organized into small modules under `pwvault/` [3] (economy of mechanism): `cli.py` (CLI parsing, hidden prompts, and safe errors), `users.py` (validation, schema checks, and vault operations), `crypto.py` (Argon2id and AES-256-GCM), `storage.py` (POSIX directory handles, ownership/permissions, and atomic writes), `memory.py` (buffer wiping and Linux dump restrictions), `locking.py` (advisory OS locking), `audit.py` (JSONL audit logging), `clipboard.py` (optional timed copy), and `errors.py` (`VaultError` exit codes).

### 2.1 Architecture, trust boundaries, and program flow

Each CLI command runs as a short-lived process. On Linux, `entrypoint()` first disables core dumps and non-root process attachment. The command then validates arguments and the vault directory, acquires an exclusive advisory OS lock (`locking.exclusive()`), logs an `attempt` event, authenticates the user (complete mediation), runs one operation, logs the outcome, wipes owned secret buffers in `finally:` blocks, and exits. Figure 1 shows the components and trust boundaries.

```mermaid
flowchart TD
    T["Terminal & CLI Arguments (Untrusted): argv, stdin, hidden getpass input"]
    P["Short-lived pwvault Process (Trusted): cli.py -> users.py -> crypto.py / storage.py / audit.py / locking.py / memory.py (PR_SET_DUMPABLE=0, RLIMIT_CORE=0)"]
    C["Optional Desktop Clipboard: clipboard.py (get --copy: 20 s timer, Ctrl+C clear)"]
    F[("Local Filesystem (Assumed stealable / multi-user): vault.pvz (41-byte header + AES-256-GCM + tag), audit.jsonl, .pwvault.lock")]
    T -->|"Trust boundary 1: isatty check, validation, generic errors"| P
    P -.->|"Optional local desktop only"| C
    P <-->|"Trust boundary 2: O_NOFOLLOW, dir_fd, 0600/0700 ownership, flock, atomic replace"| F
```

Figure 1. Application components, cryptographic boundaries, and trust boundaries.

**Trust boundary 1 (Terminal to CLI process).** Command-line arguments, paths, and terminal input are treated as untrusted. `Parser.error()` overrides `argparse` errors so untrusted arguments or ANSI control sequences are never echoed back. `password_prompt()` checks `sys.stdin.isatty()` and turns `getpass.GetPassWarning` into a `VaultError`, refusing piped input or terminals that cannot disable echo [7]. Passwords are never accepted as command-line flags, avoiding shell history and process-list exposure.

**Trust boundary 2 (Process to filesystem).** The filesystem is treated as observable by other local OS users and stealable offline. Only encrypted bytes enter `vault.pvz`, while `storage.py` enforces ownership, private permissions, link rejection, and atomic replacement. `locking.py` holds a non-blocking exclusive advisory lock (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows) on a private `.pwvault.lock` file across reading, prompting, and saving [8]. Because `flock` is advisory, it serializes cooperating `pwvault` processes and does not replace OS permissions. Never unlinking the lock file keeps its inode stable across runs.

**Optional local clipboard retrieval (`clipboard.py`).** Because `get` always prints `Password: [hidden]`, `get --copy` supports local retrieval via `pyperclip` [6]. After authentication, `copy_password()` writes the password, checks the round-trip, waits 20 seconds, and clears the clipboard in a `finally:` block only if it still matches, leaving newer copied text untouched. `Ctrl+C` triggers early cleanup, and headless Docker containers return a controlled error without printing secrets or modifying the vault.

### 2.2 Authentication and encrypted storage

The vault uses Argon2id for key derivation and AES-256-GCM for authenticated encryption of the entire JSON record store [4], [5], [9]. Master passwords are never stored in plaintext, and saved credentials are encrypted rather than hashed because they must be retrieved after authentication [9].

When `users.create()` initializes a vault, it generates a 16-byte random salt (`os.urandom(16)`) and calls `crypto.derive_key()`, invoking `argon2.low_level.hash_secret_raw` with `Type.ID`, `memory_cost=65536` KiB (64 MiB), `time_cost=3`, `parallelism=4`, and `hash_len=32` (256-bit key) [4], [10]. Argon2id resists GPU and ASIC offline guessing better than older KDFs, though a stolen `vault.pvz` still allows offline dictionary guesses against a weak master password.

`crypto.encrypt()` serializes all entries (`title`, `username`, and `password`) as UTF-8 JSON into a mutable `bytearray`, generates a fresh 12-byte random nonce (`os.urandom(12)`), and packs a 41-byte big-endian header (`struct.Struct(">6sBIBB16s12s")`) holding magic (`PVLT01`), version (`1`), Argon2id parameters, salt, and nonce [5], [11]. `AESGCM(key).encrypt(nonce, plaintext, header)` encrypts the JSON and appends a 16-byte authentication tag, binding the entire 41-byte header as authenticated associated data (AAD). Every save uses a fresh nonce so nonces are never reused under the same key.

Unlike a remote server, this offline single-file vault stores no separate password-hash verifier. Instead, `crypto.unlock()` enforces file size bounds (`57` bytes to `MAX_FILE_SIZE = 2 MiB`) and rejects unsupported header magic, version, or KDF cost parameters *before* calling Argon2id, preventing denial-of-service from crafted high-cost headers. It then derives the key and verifies the AES-GCM tag before parsing JSON [5]. A wrong master password or any modification to the header, salt, nonce, ciphertext, or tag raises `InvalidTag`, producing one generic `VaultError` (`Wrong master password or modified vault. Nothing was changed.`, exit code `2`).

### 2.3 Input validation and race-resistant file access

`users.py` enforces strict type, length, and character-class checks [7]. Entry titles allow `1` to `100` printable characters, and login names and passwords allow `1` to `200` (`str.isprintable()` rejects newlines, tabs, null bytes, ANSI escapes like `\x1b[31m`, BiDi overrides like `\u202e`, and surrogates). New master passwords require `12` to `128` printable UTF-8 characters (`1` to `128` UTF-8 characters remain valid for unlocking older vaults). Passwords are never silently stripped, truncated, or normalized, and byte-level file size (`2 MiB`) is checked separately from character count. After decryption, `crypto.unique_object()` rejects duplicate JSON keys via `object_pairs_hook`, and `users.validate_items()` checks the exact entry schema (`{"username", "password"}`). User text is never passed to a shell, `eval`, file paths, or format strings.

`storage.vault_path()` rejects empty strings, paths over `4096` characters, non-printable characters, empty basenames, and `..` traversal components. On POSIX, `storage.parent_descriptor()` defeats symlink redirection and directory-rename TOCTOU races by walking from root with `os.open(..., os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)` and keeping the parent `dir_fd` [8]. `check_ancestor()` requires ancestors owned by `root` or the current UID with no group/other write bits (allowing only root-owned sticky directories like `/tmp`), and the immediate directory must belong to the current UID with `mode & 0o022 == 0`.

All subsequent operations use that pinned `dir_fd`, so renaming an ancestor cannot redirect reads or writes. `check_file()` requires singly linked regular files (`S_ISREG`, `st_nlink == 1`), owner `os.getuid()`, and mode `0600` (`mode & 0o077 == 0`). `read_posix()` opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (preventing FIFO hangs) and re-checks `os.fstat()` before reading up to `MAX_FILE_SIZE + 1` bytes [8]. `write_posix()` writes to a randomized `O_CREAT | O_EXCL | O_NOFOLLOW` temp file (`0o600`), calls `flush()` and `os.fsync()`, and publishes atomically: `init` uses `os.link()` plus `os.unlink()` so existing vaults are never overwritten, while updates re-check the target and call `os.replace(..., dir_fd=parent)` plus `os.fsync(parent)`. Temp files are removed in `finally:` on error. On Windows, `storage.py` checks symlinks and reparse points and uses atomic replacement, but relies on inherited ACLs and lacks POSIX `dir_fd` atomicity; Docker/Linux is the primary ownership and file-race environment.

### 2.4 Structured audit logging and error handling

`audit.py` appends one JSON line per event to `audit.jsonl` (opened via `storage.open_audit()` with `O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK`, mode `0600`, hardlink-rejected, and `fstat`-checked). Every record has six fixed metadata fields [12]: `timestamp` (UTC ISO-8601), `event` (`command` or `authentication`), `user` (POSIX UID or OS username), `operation` (allowlisted CLI commands), `source` (`local-terminal`), and `outcome` (`attempt`, `success`, `failure`, `cancelled`). Values outside the allowlists raise `ValueError`, blocking log forging and CRLF injection. Saved fields, passwords, keys, vault paths, and raw exception strings never reach `audit.record()`.

Before prompting or modifying data, `logged_command()` writes and `os.fsync()`s an `attempt` record; if logging fails, the command aborts with exit code `3` (fail-safe default) and leaves the vault untouched. If the final post-save log write fails, exit code `3` is returned while the earlier unmatched `attempt` record remains in the log.

`cli.py` maps expected failures to controlled `VaultError` exit codes (`1` validation/usage/cancel, `2` auth/tamper, `3` storage/KDF/audit/clipboard/system, `4` missing entry) [12]. OS errors, audit errors, process-hardening errors, and catch-all `except Exception:` handlers in `execute()`, `logged_command()`, `main()`, and `entrypoint()` return generic messages and exit code `3` without tracebacks or internal paths, while logging `"outcome": "failure"` whenever the audit log is open. No `finally:` block uses `return`, so cleanup never hides a pending exception.

### 2.5 Memory protection and process hardening

Derived 256-bit keys (`crypto.derive_key`) and serialized JSON plaintexts (`crypto.encrypt`, `crypto.unlock`) are stored in mutable `bytearray` objects and overwritten with zeros via `memory.wipe()` (`buffer[:] = b"\x00" * len(buffer)`) in `finally:` blocks across normal return, auth failure, invalid JSON/schema, `Ctrl+C`/`EOF`, clipboard errors, and audit errors. `memory.clear_items()` clears entry dictionaries, `users.py` drops master-password references after key derivation, and the OS reclaims process memory when the short-lived command exits.

On Linux, `entrypoint()` runs `memory.harden_process()` before parsing arguments or reading passwords, setting `RLIMIT_CORE` to `(0, 0)` and calling `prctl(PR_SET_DUMPABLE, 0)` via `ctypes` to block core dumps and non-privileged same-user `ptrace` attachment [13]. If either control fails, the process aborts with exit code `3`.

Even with these controls, Python cannot guarantee full physical erasure of every secret copy in RAM: `getpass.getpass()`, `str.encode()`, `json.loads()`, and C/Rust bindings (`argon2-cffi`, `cryptography`) allocate immutable objects and native buffers that application code cannot reliably overwrite, and `dict.clear()` only drops references. `RLIMIT_CORE` and `PR_SET_DUMPABLE` do not stop root memory acquisition or OS swap (Section 3.4).

## 3 Security Analysis

The security analysis combines a MITRE CWE threat model, 60 automated `unittest` cases (black-box boundary checks and white-box fault injection), Linux PTY and two-UID container isolation checks, real Windows clipboard tests, and dependency scanning.

### 3.1 Threat model (CWE and secure programming boundaries)

The threat model evaluates three local attacker profiles across Figure 1: (a) an offline attacker who copies or modifies `vault.pvz`; (b) another unprivileged local OS user attempting unauthorized vault access, symlink/hardlink/FIFO redirection, directory-swap TOCTOU races, or reading `audit.jsonl`; and (c) untrusted CLI input or concurrent/interrupted runs attempting injection, escape spoofing, lock corruption, or error/log disclosure. Root compromise, keyloggers, and malicious owner processes are outside the model (Section 3.4). Table 1 maps these threats to MITRE CWE [2] and ICS0022 security boundaries.

Table 1. Threat model mapped to MITRE CWE and ICS0022 security boundaries.

| CWE / Domain | Threat to this application | Implemented control | Verification / status |
|---|---|---|---|
| CWE-327 / CWE-328 / CWE-354 Crypto & Integrity | Offline theft of `vault.pvz`; nonce reuse; undetected header, salt, nonce, or ciphertext edits | Argon2id (`64 MiB`, `t=3`, `p=4`, 16-byte salt); whole-vault AES-256-GCM with fresh 12-byte nonce and 41-byte AAD header | Verified by round-trip, nonce, and bit-flip tests |
| CWE-287 / CWE-400 Auth & KDF Abuse | Command access without master password; DoS via crafted high-cost KDF header or huge file | Auth required on every command; fixed KDF params and `2 MiB` cap checked before `derive_key()` | Verified by per-command auth and pre-KDF tests |
| CWE-20 / CWE-78 / CWE-134 Validation & Injection | Command/format injection, terminal escapes, bad lengths, invalid JSON, or duplicate JSON keys | Type/length/`isprintable()` checks; `unique_object()` duplicate check; schema validation; no shell/eval/format; sanitized `Parser.error()` | Verified by boundary, Unicode, and payload tests |
| CWE-22 / CWE-59 / CWE-367 Path & TOCTOU Races | `..` traversal, symlink/hardlink/FIFO swap, writable ancestors, or parent rename race | `..` rejected; POSIX root walk (`O_DIRECTORY` + `O_NOFOLLOW`), pinned `dir_fd`, `check_ancestor()`, `st_nlink == 1`, `O_NONBLOCK`, `fstat` | Verified by POSIX link, FIFO, ancestor, and rename-race tests |
| CWE-284 / CWE-732 Access Control & Permissions | Another local OS user reading/replacing `vault.pvz` or reading `audit.jsonl` | `st_uid == os.getuid()` and mode `0600` on files; owner-only non-group/world-writable dir; non-root Docker UID `10001` | Verified by POSIX mode tests and two-UID (`10001` vs `10002`) test |
| CWE-362 Concurrency & Partial Writes | Concurrent runs overwriting updates; crash or `Ctrl+C` corrupting `vault.pvz` | Non-blocking advisory lock (`.pwvault.lock` via `flock`/`msvcrt`); `O_EXCL` temp file + `fsync` + atomic `os.replace()` / `os.link()` | Verified by lock, failed-replace, and PTY `Ctrl+C` tests |
| CWE-244 / CWE-316 / CWE-528 Memory & Dumps | Keys or JSON plaintext left in buffers; core dumps or same-user `ptrace` | `bytearray` wiped in `finally:`; `clear_items()`; Linux `RLIMIT_CORE=(0,0)` and `PR_SET_DUMPABLE=0`; short-lived process | Buffer cleanup and Linux controls verified; Python limit in Section 3.4 |
| CWE-209 / CWE-532 / CWE-755 Errors & Logging | Stack traces or paths leaked on error; secrets or forged lines in `audit.jsonl` | `VaultError` exit codes; catch-all `except Exception:`; fixed 6-field JSONL allowlist; fail-closed pre-op `fsync` | Verified by OS error, `TypeError`, log-injection, and audit-fail tests |
| CWE-200 / CWE-214 / CWE-549 Terminal & Clipboard | Passwords echoed, exposed in argv/history, or left on clipboard | Hidden `getpass` (`isatty()` + `GetPassWarning` error); `Password: [hidden]`; `get --copy` match-clears after 20 s or `Ctrl+C` | Verified by Linux PTY echo, unit, and Windows clipboard tests |
| CWE-1395 Vulnerable Components | Known CVEs in third-party packages | 3 pinned packages (`argon2-cffi`, `cryptography`, `pyperclip`); `pip-audit` dependency scan | `cryptography` updated `48.0.1` -> `50.0.2`; 0 advisories |

### 3.2 Automated test method and results

Automated testing uses `unittest` across seven modules under `tests/` [3] with disposable vaults, fictional credentials, and real Argon2id and AES-256-GCM calls, combining black-box boundary checks with white-box fault injection. In Docker/Linux, all 60 tests pass as root (`--user 0`, used only for the two-UID test), 59 pass as non-root `app` (`1` skip), and 49 pass on Windows (`11` POSIX/Linux skips); raw logs are in `docs/test-results/` [3]. Table 2 summarizes the tested cases and outcomes.

Table 2. Automated and manual security test cases, mitigations, and observed results.

| Threat / Area | Attack or edge case tested | Mitigation | Observed result |
|---|---|---|---|
| Encryption & tampering | Round-trip; check ciphertext for secrets; flip 1 bit in salt, nonce, ciphertext, tag; craft `2^32-1` KDF header and `>2 MiB` file | Argon2id + AES-256-GCM with 41-byte AAD header; header/size check before `derive_key()` | No plaintext in ciphertext; fresh nonces; tampering returns exit `2` with identical error; bad headers skip KDF |
| Authentication | Run `list`, `get`, `get --copy`, `add`, `update`, `delete` with wrong password; redirected stdin (`isatty=False`) | AES-GCM tag check on every command; `isatty()` + `GetPassWarning` check | Exit `2`, empty stdout, vault unchanged, `authentication: failure` logged; piped stdin refused |
| Validation & injection | Lengths `0`/`101`/`201`/`129`, Unicode, `\n`, `\t`, `\x00`, `\x1b[31m`, `\u202e`, `\ud800`; `%s%n`, `{x.__class__}`, `$(whoami)`, `' OR 1=1 --`; duplicate JSON keys | `text_field()`, `master_password()`, `unique_object()`, `validate_items()`, literal output | Invalid inputs exit `1`; shell/format strings stay literal; duplicate JSON keys and bad schemas rejected |
| File policy & TOCTOU | `../vault.pvz`, symlinks, hardlinks, FIFOs, mode `0644`/`0777`, unsafe ancestors; parent rename mid-write | `vault_path()` `..` check; `parent_descriptor()` (`O_DIRECTORY` + `O_NOFOLLOW` + `dir_fd`), `check_file()`, `O_NONBLOCK`, `fstat` | Unsafe paths, links, FIFOs, and modes rejected; write after parent rename updates original directory only |
| Per-user isolation | `storage.read()` and `storage.write()` as child UID `10002` against UID `10001`'s `0600` vault in `0700` dir | `st_uid == os.getuid()`, mode `0600`/`0700`, Linux DAC | UID `10002` read/write fail; vault unchanged; owner UID `10001` succeeds |
| Concurrency & crash | Second CLI command while locked; injected `OSError` on `os.replace()`; `init` on existing vault | Non-blocking `flock`/`msvcrt` on `.pwvault.lock`; `O_EXCL` temp + atomic `os.replace()` / `os.link()` | Second command refused before prompt; failed replace keeps old vault and deletes temp; `init` never overwrites |
| Memory & hardening | `memoryview` alias check after `wipe()`; auth/schema/audit/save/`Ctrl+C` failures; Linux `RLIMIT_CORE` & `PR_SET_DUMPABLE` | `memory.wipe()` in `finally:`, `clear_items()`, `harden_process()` | All owned key/plaintext buffers zeroed; `RLIMIT_CORE==(0,0)` and `PR_SET_DUMPABLE==0`; hardening error exits before `main()` |
| Errors & logging | Injected `OSError("private...")` and `TypeError("SECRET...")`; `list\nforged` log injection; start/end log failures; log hardlink | `VaultError` + catch-all `except Exception:`; 6-field JSONL allowlist; fail-closed pre-op `fsync` | Generic exit `3`, no tracebacks or leaked strings; secrets absent from `audit.jsonl`; forged fields and hardlinks rejected |
| Real Linux PTY & volume | Real `python -m pwvault` under `pty.fork()`, `termios.ECHO` check, CRUD + `Ctrl+C`; two-container Docker persistence | `getpass.getpass()`, `SIGINT` cleanup, `vault-data` volume | `ECHO` disabled on every prompt; secrets absent from PTY log; `Ctrl+C` safe; entries persist at mode `0600` |
| Clipboard retrieval | Mock and real Windows 20 s timeout, `Ctrl+C`, newer clipboard text, missing backend, clear failure | `copy_password()` round-trip check, match-only clear in `finally:`, `VaultError` | Timeout and `Ctrl+C` clear password; newer text kept; Docker returns controlled error; nothing printed/logged |

### 3.3 Live Docker, PTY, clipboard, and dependency evidence

In addition to unit tests, four end-to-end checks are saved in `docs/test-results/` [3]:

1. **Real Linux PTY (`test_terminal.py`, `terminal.txt`):** Runs the real CLI via `pty.fork()` without mocking `getpass`, checking `termios.tcgetattr()` to confirm echo is off on every password prompt, running a full `init` / `add` / `list` / `get` / wrong-password / `update` / `Ctrl+C` / `delete` flow across processes, and confirming no secrets appear in the PTY transcript or `audit.jsonl`.
2. **Docker volume persistence (`persistence.txt`):** Confirmed across separate non-root containers using a disposable Docker volume that saved entries survive exit, ciphertext holds no plaintext, and vault/audit files keep mode `0600`.
3. **Real Windows clipboard (`clipboard.txt`):** Tested `get --copy` against the Windows clipboard with a temporary vault and full 20-second wait, confirming timeout and `Ctrl+C` cleared the password with vault bytes unchanged and no secrets in output or logs, plus a headless Docker check confirming controlled failure.
4. **Dependency scan (`dependencies.json`):** `pip-audit` reported three advisories (`PYSEC-2026-3552`, `PYSEC-2026-3553`, `PYSEC-2026-3554`) in `cryptography 48.0.1` affecting unused certificate/PKCS7 code. Updating to `cryptography==50.0.2` cleared all advisories across all six runtime packages (`argon2-cffi`, `argon2-cffi-bindings`, `cffi`, `cryptography`, `pycparser`, `pyperclip`).

Testing also caught four bugs that were fixed during development: (1) tightening master-password rules while keeping legacy unlock support, (2) rejecting duplicate JSON object names via `object_pairs_hook`, (3) handling `FileNotFoundError` when unlinking the temporary file after a successful Linux `os.replace()`, and (4) adding catch-all `except Exception:` handlers in `cli.py` so unexpected errors never print a traceback.

### 3.4 Remaining limitations and possible improvements

Because this is a local Python course project, several limitations remain before production use:

1. **Python memory erasure and privileged attackers:** Wiping `bytearray` buffers and setting `RLIMIT_CORE=(0,0)` and `PR_SET_DUMPABLE=0` reduce exposure, but Python's immutable `str`/`bytes`, garbage collector, and native library buffers cannot be guaranteed to zero immediately in RAM or swap. Strict erasure requires a native implementation (C or Rust) using `mlock`, `explicit_bzero`/`zeroize`, and direct buffer input. Root users, keyloggers, and malicious owner processes remain outside the model.
2. **Offline authentication, rollback, and deletion:** Argon2id key derivation with AES-256-GCM tag verification avoids a separate password hash, but a stolen vault still allows offline guessing at Argon2id speed, making a strong master password essential. Rollback to an older valid vault file is undetected, deleting a record does not erase prior backups or disk blocks, and forgotten master passwords cannot be recovered.
3. **Platform, container identity, audit tamper resistance, and clipboard:** Windows uses inherited ACLs and lacks POSIX `dir_fd` / `O_NOFOLLOW` atomicity. Multiple people sharing one Docker UID (`10001`) map to one OS identity. Local `audit.jsonl` is owner-writable with no rotation or remote forwarding, and OS clipboard history, cloud sync, other local apps, or `SIGKILL` can retain copied passwords past 20 seconds.

## 4 Conclusion

This project produced a working offline CLI password manager covering the ICS0022 Secure Programming requirements: Argon2id key derivation and AES-256-GCM vault storage, strict input and schema validation, race-resistant POSIX file handling with per-user OS ownership and `0600`/`0700` permissions, exclusive advisory locking, fixed-schema JSONL audit logging with generic error handling, best-effort buffer wiping with Linux dump restrictions, and optional local clipboard retrieval without printing passwords in cleartext. All 60 automated tests pass in Linux/Docker as root (59 non-root, 49 Windows), backed by PTY, persistence, Windows clipboard, and `pip-audit` evidence.

The main lesson from building and testing `pwvault` is that different security controls protect different boundaries. Authenticated encryption protects a stolen file but not symlink redirection or concurrent updates; POSIX permissions restrict other local users while `O_NOFOLLOW` and pinned `dir_fd` handles close TOCTOU pathname races; fixed allowlists prevent log injection while catch-all error handlers prevent traceback leaks; and cleanup has to run in `finally:` blocks on every failure and interruption. Running tests in Linux containers also caught platform-specific issues (post-rename temp-file cleanup and two-UID isolation) that Windows tests alone could not exercise.

The main design trade-off was choosing Python for readable, memory-safe code while accepting its limits on immediate secret-memory erasure. Owned `bytearray` wiping, short-lived processes, and Linux `PR_SET_DUMPABLE` and `RLIMIT_CORE` limits reduce exposure in practice, but guaranteed RAM zeroization is not possible in Python alone. For a real deployment, the next priorities would be moving secret input and key handling into a native C or Rust core with `mlock` and guaranteed zeroing, adding authenticated vault-version tracking or external tamper-evident logging, and enforcing explicit Windows DACLs.

## References

[1] A. Ghasempour, *ICS0022 Secure Programming Project Instructions*, autumn 2026/2027, Tallinn University of Technology.

[2] MITRE Corporation, *Common Weakness Enumeration (CWE)*, https://cwe.mitre.org/

[3] S. Parra Pinto, *Secure Password Manager*, ICS0022 repository, https://github.com/sebasp-9/ics0022 (Code: `pwvault/`; verification: `tests/`, `docs/`).

[4] `argon2-cffi` Project, *API Reference*, version 25.1.0, https://argon2-cffi.readthedocs.io/en/stable/api.html

[5] Python Cryptographic Authority, *Authenticated encryption (AESGCM)*, `cryptography` 50.0.2 documentation, https://cryptography.io/en/stable/hazmat/primitives/aead/

[6] A. Sweigart, *Pyperclip*, version 1.11.0, cross-platform clipboard module, https://pypi.org/project/pyperclip/

[7] Python Software Foundation, *The Python Standard Library (`os`, `getpass`, `json`, `resource`, `unittest`)*, Python 3.12 documentation, https://docs.python.org/3.12/library/

[8] Linux man-pages, *open(2) / openat(2): open and possibly create a file* and *flock(2)*, https://man7.org/linux/man-pages/man2/open.2.html

[9] OWASP Foundation, *Password Storage Cheat Sheet* and *Cryptographic Storage Cheat Sheet*, OWASP Cheat Sheet Series, https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

[10] A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, RFC 9106, IETF, Sept. 2021, https://datatracker.ietf.org/doc/html/rfc9106

[11] M. Dworkin, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST Special Publication 800-38D, Nov. 2007, https://csrc.nist.gov/publications/detail/sp/800-38d/final

[12] OWASP Foundation, *Logging Cheat Sheet* and *Error Handling Cheat Sheet*, OWASP Cheat Sheet Series, https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

[13] Linux man-pages, *PR_SET_DUMPABLE(2const)* and *getrlimit(2) / setrlimit(2)*, https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html
