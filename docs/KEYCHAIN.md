# macOS Keychain access under seatbelt

To use the macOS Keychain inside a strict seatbelt (`sandbox-exec`) profile, you must allow specific Mach IPC services and filesystem paths in the Sandbox Profile Language (`.sb`) rules.

A `(deny default)` profile blocks `securityd` and `SecurityServer`. That makes `security` CLI calls, Git credential helpers and TLS certificate lookups fail.

In `sb`, the `keychain` template (opt-in, `rw` on `~/Library/Keychains`) emits the grants below. See [`TEMPLATES.md`](TEMPLATES.md).

## Example profile

```scheme
(version 1)
(deny default)

;; 1. Required Mach services for Keychain & TLS trust evaluation
(allow mach-lookup
    (global-name "com.apple.SecurityServer")
    (global-name "com.apple.securityd")
    (global-name "com.apple.trustd")
    (global-name "com.apple.ocspd")
    (global-name "com.apple.cfprefsd.daemon")
    (global-name "com.apple.xpcd")
    (global-name-prefix "com.apple.lsd."))

;; 2. Required filesystem reads for MDS and trustd databases
(allow file-read*
    (subpath "/private/var/db/mds")
    (subpath "/private/var/protected/trustd"))

;; 3. Required read/write access for user keychains and temporary cache folders
;; Note: seatbelt requires resolved paths (e.g. /Users/<name>/Library/Keychains)
(allow file-read* file-write*
    (subpath (param "USER_KEYCHAINS_DIR"))
    (subpath "/private/var/folders"))
```

## Notes

- **Resolve symlinks and variables.** Seatbelt does not expand `~` or `$TMPDIR`, and it evaluates paths after symlink resolution. Pass the resolved path with `-D USER_KEYCHAINS_DIR="/Users/<username>/Library/Keychains"` when invoking `sandbox-exec`.
- **Read-only TLS vs. full Keychain access.** If a process only verifies TLS certificates (and does not read or write login passwords or tokens), it needs only `com.apple.trustd`, `com.apple.ocspd`, and read access to `/private/var/protected/trustd` and `/private/var/db/mds`.
- **Security trade-off.** Read/write access to `~/Library/Keychains` exposes the user's login keychain database to any process in the sandbox. Keep it disabled unless the workload needs credential access.
- **Blocking Keychain access in permissive profiles.** With an `(allow default)` profile (for example in custom agent wrappers), the process can still read `~/Library/Keychains/login.keychain-db` unless you add `(deny file-read* (subpath "/Users/<username>/Library/Keychains"))`.
