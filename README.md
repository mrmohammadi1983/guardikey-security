# Guardikey security design

Public technical documentation for [Guardikey](https://guardikey.com), a zero-knowledge
password manager, self-custody crypto wallet and encrypted messenger by Apexium
Technology.

This repository explains **how Guardikey protects data**, in enough detail for a
security reviewer to check the claims. It contains documentation only, not the
application's source code.

> **Status, stated plainly:** Guardikey is pre-launch. It has **not** had an independent
> security audit yet. These documents exist so that the design can be reviewed before
> and after launch. If you find a mistake, please report it (see [SECURITY.md](SECURITY.md)).

## Contents

| Document | What it covers |
| --- | --- |
| [docs/vault-cryptography.md](docs/vault-cryptography.md) | How the vault is encrypted: Argon2id, the key hierarchy, AEAD choices, crypto agility |
| [docs/authentication.md](docs/authentication.md) | Sign-in without sending the password (OPAQUE), sessions, device approval |
| [docs/threat-model.md](docs/threat-model.md) | What we protect, from whom, and what is out of scope |
| [specs/GKDF-1.1.md](specs/GKDF-1.1.md) | Byte-level specification of the Key Drive container (encrypted vault on a USB stick) and the `.gkx` backup format |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |

## Design principles

1. **Encrypt on the device.** The server stores ciphertext only. It never receives the
   master password, the vault key or plaintext items.
2. **Only standard, publicly analysed primitives.** Argon2id, XChaCha20-Poly1305,
   AES-256-GCM, HKDF-SHA256, BLAKE3, X25519 and ML-KEM-768, from widely reviewed
   libraries. No home-made cipher or hash.
3. **Crypto agility.** Every vault header names the algorithm used for each job; the
   reader refuses anything it does not know, so algorithms can be upgraded without
   breaking old files and a tampered header cannot downgrade them.
4. **Fail closed and say so.** Corruption is reported as corruption, never as "wrong
   password"; limits are written down next to the feature they limit.

## Reviewing

The most useful review targets are listed at the end of each document. The Key Drive
specification (section 13) lists six specific questions for reviewers. Independent
implementations of the GKDF test vectors are especially welcome.

## License

Documentation in this repository is licensed under
[Creative Commons Attribution 4.0](LICENSE). "Guardikey" is a trademark of Apexium
Technology.
