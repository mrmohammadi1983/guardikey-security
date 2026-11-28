# Vault cryptography

How a Guardikey vault is encrypted on the device. Version: vault format v4.

## 1. Algorithms

| Job | Algorithm | Notes |
| --- | --- | --- |
| Password → key | Argon2id (RFC 9106) | default 64 MiB, 3 passes, 1 lane; parameters stored in the vault header |
| Key wrapping | XChaCha20-Poly1305 | 192-bit random nonce, so random nonces are safe however often a key is re-wrapped |
| Bulk data and files | AES-256-GCM | hardware accelerated; files use a STREAM construction (random 32-bit prefix + 64-bit counter per chunk) |
| Key derivation | HKDF-SHA256 (RFC 5869) | per-purpose subkeys with distinct labels |
| Record fingerprints | keyed BLAKE3 | HMAC-SHA512 is accepted read-only for older (v3) vaults |
| Public-key encryption to a recipient | X25519 + ML-KEM-768 hybrid | messenger, sealed shares, Continuity, device hand-off |

All primitives come from widely used libraries (OpenSSL via Node.js, and the
`@noble` family of audited JavaScript libraries).

## 2. Key hierarchy

```
master password ──NFKC──► Argon2id(salt, m, t, p) ──HKDF──► KEK_password ─┐
recovery key ─────────────► Argon2id ──HKDF──────────────► KEK_recovery ──┼─► unwrap (XChaCha20-Poly1305)
device key (OS keystore) ─────────────────────────────────► KEK_device ───┘          │
                                                                                     ▼
                                                                    DEK (random 256-bit vault key)
                                                                                     │
                                                       HKDF with per-section labels ─┤
                                                                                     ▼
                                              AES-256-GCM: items, files, wallet, messenger (separate subkeys + AAD)
```

- The **DEK** is random and never derived from the password. Changing the password
  re-wraps the DEK; it does not re-encrypt every item.
- The DEK exists in plaintext only in the memory of the app's main process while the
  vault is unlocked. Locking clears it.
- Each section of the vault payload (items, attachments, wallet, messenger) uses its own
  HKDF subkey and its own associated data, so ciphertext cannot be moved between sections.
- Small secrets at rest outside the vault (for example a quick-unlock key) are sealed with
  the operating system's user-bound keystore (DPAPI on Windows).

## 3. Crypto agility

Every v4 header carries an `algs` record naming the algorithm for `kdf`, `wrap`, `data`
and `digest`. The reader accepts only names from a fixed allow-list:

```
kdf:    argon2id
wrap:   xchacha20poly1305
data:   aes-256-gcm
digest: blake3-keyed (hmac-sha512 read-only)
kem:    x25519-mlkem768
```

An unknown name is rejected before any decryption. A future release can add an algorithm
and migrate vaults on unlock; a tampered header cannot switch a vault to something never
implemented.

Argon2 parameters read from a header are bounded (memory capped at 256 MiB, with a floor
above the OWASP 2024 minimum) so a hostile header cannot exhaust memory on unlock.

## 4. Sync

Sync moves only sealed items: each item is encrypted on the device before upload, and the
server stores the ciphertext with a revision number. The server cannot read, merge or
alter item contents; a modified ciphertext fails authentication on the device.

## 5. Questions for reviewers

1. Is the separation of `wrap` (XChaCha20-Poly1305) and `data` (AES-256-GCM) justified,
   and are the nonce strategies safe for the stated volumes?
2. Are the Argon2id defaults and bounds reasonable for the threat model
   ([threat-model.md](threat-model.md))?
3. Does the header allow-list fully prevent downgrade by header tampering?
