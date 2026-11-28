# Authentication

How signing in to Guardikey sync works without the server ever learning the master
password.

## 1. OPAQUE

Guardikey uses **OPAQUE**, an asymmetric password-authenticated key exchange (PAKE),
through the `@cloudflare/opaque-ts` implementation on the server and on every client.

- At registration the client and server run the OPAQUE protocol; the server stores an
  OPAQUE registration record. The password is never sent, not even hashed.
- At sign-in the client proves knowledge of the password through the protocol and both
  sides derive a session key. An eavesdropper learns nothing that allows offline guessing.
- The stored record cannot be used to sign in, and offline guessing against it requires
  the server's private OPAQUE key, which never leaves the server.
- The vault itself is encrypted with keys derived on the device (see
  [vault-cryptography.md](vault-cryptography.md)); OPAQUE protects the *account*, the
  device-side encryption protects the *data*. Compromising the server gives neither the
  password nor the vault contents.

Consequence, stated honestly: the server **cannot reset a forgotten master password**.
Recovery is only possible with the recovery key created at setup.

## 2. Sessions

- Access tokens are short-lived (minutes) and bound to the account and, where present,
  to an approved device.
- Refresh tokens rotate on every use. Reusing an already-rotated refresh token is treated
  as theft and revokes the account's sessions.
- Sensitive server actions (for example remote wipe of a device) require a fresh step-up
  verification bound to the same account and device.
- Optional TOTP two-factor authentication is supported for the account.

## 3. Device approval

- Each app instance generates its own Ed25519 device key, kept on the device.
- The first device on an account is trusted at registration. A new device that signs in
  starts as **pending**: it can sign in, but it cannot sync the vault, list devices or use
  account features until an already-trusted device approves it (for example by scanning a
  pairing QR code).
- A session without a device identity does not pass the trusted-device check.
- The device list and a log of device events (approve, revoke) are visible to the account
  owner, and a trusted device can revoke any other.

## 4. Questions for reviewers

1. Is the separation between OPAQUE (account) and device-side encryption (data) sound,
   and does compromise of either alone stay contained?
2. Are the refresh-token rotation and reuse-detection rules free of races that would let a
   stolen token survive?
3. Can a pending device obtain anything beyond its own pairing status?
