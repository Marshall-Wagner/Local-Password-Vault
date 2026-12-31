# Security policy

## Reporting a vulnerability

Please don't report security problems in a public issue. Use the "Report a vulnerability" button on this
repository's Security tab instead, so the report stays private until a fix is released.

Include the app and version (Windows, Linux, Android or the browser extension), the steps to reproduce the problem,
and what an attacker could do with it. You should get an answer within a week. Confirmed problems are fixed
in a new release as soon as possible, and the report is credited unless you'd rather stay anonymous.

## Supported versions

Only the latest release gets security fixes. The Windows, Linux and Android apps and the browser extension are
released together.

## How the app protects your data

The vault file

- The master password is stretched with Argon2id using 256 MiB of memory, 4 passes and 4 lanes. That is well
  above the minimum in the OWASP Password Storage Cheat Sheet (19 MiB, 2 passes, 1 lane).
- The vault is encrypted with AES-256-GCM. Every save uses a new random nonce, and changing the master
  password also changes the salt. The file header is authenticated too, so any change to the file is detected.
- Saves go to a temporary file first and replace the vault in one step, so a crash can't leave half a file.

No network, no accounts

- The Windows, Linux and Android apps make no network connections. The Android app requests no permissions at
  all, not even internet access.
- On Linux the settings file and the vault file can only be read by your own user account.
- There are no accounts, no servers, no telemetry and no analytics. Your data stays on your own devices.

Unlocking and while unlocked

- Unlocking slows down after 3 wrong master passwords. After 5 wrong PINs, the master password is needed.
- The PIN only works while the app is running, unless you turn on the Android option to keep it after a
  restart. The PIN is then protected by the phone's hardware key store.
- The vault locks itself after a period without use.
- Copied passwords are cleared from the clipboard after a delay. On Windows they're kept out of clipboard
  history and cloud clipboard sync; on Android they're marked as sensitive, so they don't show in previews.
  On Linux they carry the marker KDE's clipboard history follows to leave passwords out.

Android

- App backups are turned off, and screenshots and screen recording are blocked by default.
- Only the app's main screen and its autofill service can be reached by other apps, and the autofill
  service only by the system.
- The app writes no logs.

Browser extension

- Only this extension can start the app's browser helper, and web pages can't talk to it.
- Logins are suggested only for their own site, using the Public Suffix List, so look-alike sites get nothing.
- Passwords and 2FA codes are sent only to frames of the page's own site, never to an embedded advert or
  another company's frame.
- Only sign-ins you really make are offered for saving. Ones faked by a script on the page are ignored.

Imports and exports

- Imported files are read in memory only, with size limits against decompression bombs.
- The encrypted .json export uses Bitwarden's password-protected format with Argon2id. The PGP .zip export
  uses OpenPGP with AES-256, like Proton Pass's own exports. Both need a passphrase of their own, which must
  differ from the master password.

Dependencies

- All libraries are pinned to exact versions. Dependabot checks them every week and proposes updates,
  including security fixes.

## Known limitations

- Secrets in memory: Python and Kotlin can't reliably erase text from memory, so the master password and the
  items you open stay in memory until they're overwritten. Locking the vault limits how long that lasts.
- The PGP .zip export stretches its passphrase with iterated SHA-256, as OpenPGP and Proton Pass do. That is
  faster to guess than Argon2id, so use a long passphrase. The encrypted .json export is the stronger choice
  when you don't need Proton Pass.
- The Windows program isn't code-signed, and the Linux packages aren't signed either. Download them only from
  this repository's Releases page, where GitHub shows each file's SHA-256 checksum.
- Linux clipboard managers other than KDE's may still save copied passwords in their history. Linux has no
  common way to keep a copied value out of every clipboard manager.
- With the Android option to keep the PIN after a restart turned on, the vault on that phone is only as strong
  as the PIN for someone who has the phone.
- The project hasn't had an independent security audit.

## Out of scope

- Someone who has your unlocked computer or phone, or malware running under your user account. No password
  manager can protect an unlocked vault from software that controls your device.
- A forgotten master password. It can't be recovered by anyone, including the developer.
