# Threat model

What Guardikey protects, against whom, and what it does not protect against. Desktop
(Windows) app, vault format v4.

## 1. Assets

| Asset | Where | Protection |
| --- | --- | --- |
| Passwords, notes, cards, identities | vault payload | AES-256-GCM with an HKDF subkey of the DEK |
| Attachments | separate encrypted files | chunked AES-256-GCM |
| Wallet keys and messenger state | separate payload sections | own subkey and associated data per section |
| DEK (vault key) | main-process memory only, while unlocked | wrapped with XChaCha20-Poly1305 under password / recovery / device KEKs |
| 2FA secrets and recovery codes | vault payload | stored as keyed hashes inside the payload |
| Local helper secrets (extension token, settings signing key, quarantine key) | small key files | OS user-bound keystore (DPAPI) |

## 2. Attackers

| Attacker | Capability | Protected? |
| --- | --- | --- |
| Someone who steals the vault file or the disk | copies the app's data folder | ✅ useless without the password, the recovery key or the same OS user account |
| The sync server (or someone who breaches it) | reads everything stored server-side | ✅ only ciphertext and an OPAQUE record; no password, no vault key |
| A network attacker | observes or alters traffic | ✅ TLS, plus authenticated encryption of every item; OPAQUE resists offline guessing |
| A malicious web page | sends requests to the local browser bridge | ✅ the bridge accepts only the extension's origin plus a token; off by default |
| A malicious file or document | enters the vault or Downloads | ✅ input shield; ⚠️ heuristic, not a guarantee |
| Another user on the same computer | access to their own profile | ✅ OS keystore secrets are bound to the user account |
| Malware running in the same user session | reads memory, calls the OS keystore, logs keys | ❌ **out of scope**; only made harder (signed settings, step-up verification, clipboard protections) |
| A person at an unlocked computer | uses the open vault | ⚠️ partly: auto-lock, and step-up verification for sensitive changes |

## 3. Trust boundaries

```
[web page] ──✗──┐
[browser extension] ──token + origin──► local bridge (loopback only) ──┐
[renderer, sandboxed] ──IPC (schema-checked, sender-checked, step-up)──► main process ──► vault / shield / audit
[files, archives, documents] ──► input shield ──┘
[network services: AI assistant, breach list, messaging] ◄── only on user action ── main process
```

- The renderer runs sandboxed with context isolation; every IPC channel has a schema and
  a required vault state, and privileged channels require a step-up ticket.
- The packaged app has Electron security fuses hardened (no `ELECTRON_RUN_AS_NODE`, no
  Node inspector arguments, ASAR-only loading).
- Updates are verified with an Ed25519-signed manifest and the installer's SHA-512, checked
  again immediately before the installer runs.

## 4. Explicitly out of scope

- Malware already running as the same user (see above). No desktop app can fully defend
  against it.
- A compromised operating system, firmware or hardware.
- Forgetting both the master password and the recovery key: the data is unrecoverable by
  design.
- Coercion of the user.

## 5. Known limits we document instead of hiding

- No independent security audit has been completed yet.
- The installer is not yet code-signed with a commercial certificate.
- Heuristic protections (input shield, phishing lists) can miss new threats.
