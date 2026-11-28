# GKDF 1.1 — Guardikey Key Drive Format (byte-level specification)

Document version 1 (English edition, 2026-11-28). Status: **implemented in the
Guardikey desktop app; an independent second implementation and an external review
are still pending.** Until both are done this format is not final.

> Goal: an outside expert should be able to write an independent implementation that
> opens a container written by Guardikey, byte for byte, from this document alone. If
> that is not possible, the document is incomplete; please open an issue.
>
> The format introduces no new cryptography. Only the layout and the way standard
> primitives are combined are ours.

---

## 1. Conventions

- **Integers:** big-endian. `u8`, `u16`, `u32`, `u64` are unsigned.
- **`‖`** is byte concatenation. **`[a..b)`** means bytes a to b−1.
- **Fixed strings** (labels) are ASCII, exactly the length written, no terminator.
- **"Random"** means output of the operating system's secure RNG.
- **"Filler"** means random bytes that are never read; they exist so the region looks
  like noise from outside.
- **Passwords** are normalised with Unicode `NFKC`, then encoded as UTF-8. **Recovery
  keys** are normalised to upper case and `A-Z0-9` only.
- **HKDF** means raw HKDF-SHA256 per RFC 5869; `info` is exactly the string given.

## 2. Algorithms (suite 1)

| Role | Algorithm | Reference |
| --- | --- | --- |
| Password → key | Argon2id, version 0x13 | RFC 9106 |
| Encryption | XChaCha20-Poly1305 (24-byte nonce, 16-byte tag) | draft-irtf-cfrg-xchacha |
| Key derivation | HKDF-SHA256 | RFC 5869 |
| Hash / fixed keys | BLAKE3 (hash, keyed and derive_key modes) | BLAKE3 specification |

`suite_id = 0x0001`. Any other value → **reject** (`unsupported-suite`). Later
versions get a new `suite_id`; the meaning of `0x0001` never changes.

## 3. Constants

| Name | Value |
| --- | --- |
| `CHUNK` | 65536 bytes (physical size of a chunk) |
| `NONCE` | 24 |
| `TAG` | 16 |
| `PAYLOAD` | `CHUNK − NONCE − TAG` = 65496 |
| `DATA_START` | 0x100000 (1 MiB) |
| `MIN_CHUNKS` | 64 (smallest container: 5 MiB) |
| `MAX_CHUNKS` | 2³² − 1 |
| `LOCATOR_KEY` | `BLAKE3.derive_key(context = "Guardikey GKDF 1 locator", key_material = "")` (32 bytes) |
| `MASK_KEY` | `BLAKE3.derive_key(context = "Guardikey GKDF 1 mask", key_material = "")` (32 bytes) |

`LOCATOR_KEY` and `MASK_KEY` are fixed and ship in the app; anyone who reverse-engineers
the app has them. They exist only for **recognition and camouflage**, not security
(section 5).

## 4. Container layout

File size = `DATA_START + chunk_count × CHUNK`. The file is allocated in full at
creation and its size never changes.

| Offset | Length | Name | Content |
| --- | --- | --- | --- |
| `0x00000` | 32 | `drive_salt` | random, fixed for the container's lifetime |
| `0x00020` | 16 | `locator_tag` | section 5.1 |
| `0x00030` | 16 | `kdf_block_masked` | section 5.2 |
| `0x00040` | 960 | — | filler |
| `0x00400` | 1024 | `hint_area[0]` | factor hints for slot table 0 (section 7) |
| `0x00800` | 1024 | `hint_area[1]` | factor hints for slot table 1 |
| `0x00C00` | 1024 | — | filler |
| `0x01000` | 4096 | `slot_table[0]` | 8 slots × 512 bytes (section 6) |
| `0x02000` | 4096 | `slot_table[1]` | 8 slots × 512 bytes |
| `0x03000` | 53248 | — | filler |
| `0x10000` | 65536 | `superblock[0]` | first 1064 bytes meaningful, rest filler (section 8) |
| `0x20000` | 65536 | `superblock[1]` | same |
| `0x30000` | 851968 | — | reserved for later versions; filler |
| `0x100000` | `chunk_count × 65536` | `chunk[i]` | chunks (section 9) |

`drive_id = BLAKE3(drive_salt)[0..16)`: the public container id. Anyone can compute it,
but it reveals nothing beyond `drive_salt`, which is itself random.

**Why two slot tables and two superblocks:** no critical structure is ever rewritten in
place. A new version is always written elsewhere and a new superblock activates it
(section 10). Pulling the stick at any moment leaves either the previous version or the
new one.

## 5. Recognition and KDF parameters (before unlock)

### 5.1 `locator_tag`
- Normal mode: `locator_tag = BLAKE3.keyed(LOCATOR_KEY, drive_salt)[0..16)`.
- Hidden mode: `locator_tag` = 16 random bytes; the app does not recognise the
  container automatically and the user picks the file by hand.
- Auto-scan: for each file in the stick's root whose size is
  `≥ DATA_START + MIN_CHUNKS × CHUNK` and `(size − DATA_START) mod CHUNK = 0`, read only
  the first 48 bytes and check the tag. Nothing is written.
- The chance that an unrelated file is mistaken for a container is 2⁻¹²⁸; if it happens,
  only the unlock attempt fails.

### 5.2 `kdf_block`
```
mask = BLAKE3.keyed(MASK_KEY, drive_salt ‖ "kdf")[0..16)
kdf_block = kdf_block_masked XOR mask

kdf_block (16 bytes):
  [0]      u8   kdf_layout   = 0x01
  [1]      u8   m_log2       Argon2 memory = 2^m_log2 KiB
  [2]      u8   t            passes
  [3]      u8   p            parallelism
  [4..6)   u16  suite_id     = 0x0001
  [6..16)  —    reserved     must be 10 zero bytes
```
**Validation (always applied; the file is never trusted):** `kdf_layout = 1`,
`m_log2 ∈ {16, 17, 18}` (64 / 128 / 256 MiB), `2 ≤ t ≤ 8`, `1 ≤ p ≤ 4`,
`suite_id = 1`, reserved all zero. Anything else → reject **before** allocating memory.

Default at creation: `m_log2 = 16, t = 3, p = 1` (the same parameters as the Guardikey
vault). Parameters are recorded in the container, so raising the default later does not
change the format.

Honest note: the mask is **camouflage only**, so no fixed string is visible from
outside. Anyone with `MASK_KEY` can read the parameters, and that is fine: KDF
parameters are not secret.

## 6. Key slots

### 6.1 Slot structure (512 bytes)
```
[0..32)     slot_salt        random
[32..56)    nonce            random
[56..136)   sealed           XChaCha20-Poly1305(KEK_i, nonce, slot_plain, AAD_slot)  ← 64 + 16 bytes
[136..512)  —                filler
```
An empty slot is 512 fully random bytes. Full and empty slots look identical from outside.

### 6.2 `slot_plain` (64 bytes, before encryption)
```
[0]       u8   slot_layout = 0x01
[1]       u8   policy      factor bits (6.3)
[2..6)    u32  key_epoch
[6..14)   u64  created_ms
[14..46)  —    DMK         drive master key for this epoch (32 bytes)
[46..64)  —    zero
```
`AAD_slot = "GKDF1/slot" ‖ drive_id ‖ u8(table_id) ‖ u8(slot_index) ‖ kdf_block`
(the unmasked `kdf_block` is in the AAD, so changing the parameters without the key
breaks every slot).

### 6.3 Factors and `policy`
| Bit | Factor | `K_f` (32 bytes) |
| --- | --- | --- |
| 0x01 | Master password | `Argon2id(NFKC(pw), salt = drive_salt ‖ "GKDF1/pw", m, t, p, len 32)` |
| 0x02 | Confirmation password | `Argon2id(NFKC(pw2), salt = drive_salt ‖ "GKDF1/c2", …)` |
| 0x04 | Recovery key | `Argon2id(normalize(rk), salt = drive_salt ‖ "GKDF1/rk", …)` |
| 0x08 | Key file | `BLAKE3.derive_key("Guardikey GKDF 1 keyfile", file contents)`; at most 64 MiB |
| 0x10 | FIDO2 hardware key | `hmac-secret` output with `salt1 = BLAKE3(drive_salt ‖ "GKDF1/fido")` (defined; not shipped yet) |
| 0x20 | Quick unlock on this computer | 32 random bytes kept on that computer under the OS user-bound protection (Windows DPAPI) |
| 0x40, 0x80 | Reserved | a slot with these bits → reject |

Rules: every slot has at least one of `0x01` or `0x04` (there is no lock without a
password or the recovery key). A `0x04` (recovery key) slot is always **alone**. In
"leave no trace" mode bit `0x20` is forbidden.

### 6.4 KEK construction
```
ikm   = ‖ for each bit f set in policy, ascending:  u8(f) ‖ K_f
KEK_i = HKDF(ikm, salt = slot_salt_i, info = "GKDF1/slot|" ‖ drive_id ‖ u8(policy), L = 32)
```

### 6.5 Unlock
1. The user chooses the input type and enters the factors (set E).
2. For each factor in E, `K_f` is computed **once** (the expensive part: at most three
   Argon2 runs).
3. For `table_id ∈ {0,1}`, `slot_index ∈ 0..7` and every non-empty subset P of E that
   obeys the rules in 6.3: build the `KEK` and try to open. (With three factors that is
   at most 16 × 7 = 112 attempts of a few microseconds each.)
4. Each slot that opens yields `(DMK, key_epoch, table_id)`; the superblocks are then
   tried with each DMK (section 8.3).
5. If no slot opens → "wrong password" (without saying which factor was wrong). The
   failed-attempt counter lives only in the app.

## 7. Factor hint area (`hint_area`)

A FIDO2 key needs its credential ID before unlock, so that ID must be readable.
```
ks    = BLAKE3.keyed(MASK_KEY, drive_salt ‖ "hint" ‖ u8(table_id)) with 1024 bytes of XOF output
plain = hint_area[table_id] XOR ks

plain:
  [0..4)   check   = BLAKE3(drive_salt ‖ "GKDF1/hint" ‖ u8(table_id))[0..4)   (mismatch → table has no hints)
  [4]      u8      count (0 to 4)
  then count times:  u16 len (≤ 240) ‖ credential_id
  rest up to 1024: random
```
Honest note: this too is **camouflage only**; someone with the app can tell "this
container uses a hardware key". A credential ID alone opens nothing. The hints change
together with their slot table (section 10.2), so they never drift out of sync.

## 8. Superblock

### 8.1 Keys
```
k_sb     = HKDF(DMK, salt = drive_id, info = "GKDF1/k/sb|"     ‖ u32(key_epoch), 32)
k_chunk  = HKDF(DMK, salt = drive_id, info = "GKDF1/k/chunk|"  ‖ u32(key_epoch), 32)
k_anchor = HKDF(DMK, salt = drive_id, info = "GKDF1/k/anchor|" ‖ u32(key_epoch), 32)
```

### 8.2 Structure (at offset `0x10000 × (1 + sb_index)`)
```
[0..24)       nonce     random
[24..1064)    sealed    XChaCha20-Poly1305(k_sb, nonce, sb_plain(1024), AAD_sb)
[1064..65536) —         filler
AAD_sb = "GKDF1/sb" ‖ drive_id ‖ u8(sb_index)
```

`sb_plain` (1024 bytes):
| Offset | Type | Field | Notes |
| --- | --- | --- | --- |
| 0 | u16 | `format_version` | 0x0101 |
| 2 | u16 | `suite_id` | 0x0001 |
| 4 | u32 | `key_epoch` | must equal the epoch of the slot that yielded the DMK |
| 8 | u64 | `generation` | starts at 1, +1 on every commit |
| 16 | u64 | `timestamp_ms` | commit time (display only; never a security decision) |
| 24 | u32 | `chunk_count` | must match the file size |
| 28 | u8 | `slot_table_id` | active slot table (0 or 1) |
| 29 | u8 | `flags` | bit 0: hidden mode; bit 1: forced "leave no trace"; bit 2: `cleanup_pending` (10.2, 10.3); others zero |
| 30 | u16 | — | zero |
| 32 | 32 bytes | `slot_table_hash` | `BLAKE3(slot_table[slot_table_id] ‖ hint_area[slot_table_id])` |
| 64 | u32 | `meta_chunk` | index of the meta chunk (9.3); its `write_gen` always equals `generation` |
| 68 | u32 | — | zero |
| 72 | 32 bytes | `prev_sb_hash` | `BLAKE3(bytes [0..1064) of the previous generation's superblock)`; zero in generation 1 |
| 104 | 16 bytes | `vault_id` | Guardikey vault id |
| 120 | u32 | `vault_dek_epoch` | vault DEK generation (to follow DEK rotation elsewhere) |
| 124 | 32 bytes | `vault_dek` | the vault DEK (the key the vault's items are encrypted with) |
| 156 | 32 bytes | `serial_hint` | `BLAKE3(drive_id ‖ USB serial number)`; an anti-copy signal only, **not** security; zero if the serial is unavailable |
| 188 | 836 bytes | — | zero (reserved); non-zero → reject |

### 8.3 Choosing the valid superblock
For each `(DMK, key_epoch, table_id)` from 6.5 and each `sb_index ∈ {0,1}`:
1. Open with that epoch's `k_sb`. If it fails, discard this combination.
2. All of these must hold: `suite_id = 1`, `format_version = 0x0101`, `key_epoch` equals
   the slot's epoch, `slot_table_id = table_id`, `slot_table_hash` equals the real hash
   of table + hints, `chunk_count` matches the file size, reserved fields are zero.
3. Among valid superblocks, the one with the larger `generation` wins.
4. If two different epochs are valid (an interrupted key rotation), the larger epoch
   wins and the "finish rotation" step (10.3 step 6) runs **before anything else**.
5. If a slot opened but no superblock is valid → "container damaged", with the offer to
   restore from the second copy. Never "wrong password".

## 9. Chunks and data

### 9.1 Chunk structure (at `DATA_START + i × CHUNK`)
```
[0..24)        nonce   random, fresh on every write
[24..65536)    sealed  XChaCha20-Poly1305(k_chunk, nonce, chunk_plain(65496), AAD_chunk)
AAD_chunk = "GKDF1/chunk" ‖ drive_id ‖ u16(suite_id) ‖ u32(key_epoch) ‖ u32(i) ‖ u64(write_gen) ‖ u8(purpose)
```
`chunk_plain` = `u32 used_len ‖ data (used_len bytes) ‖ zeros up to 65496`, so at most
65492 data bytes per chunk.

`purpose`: `1` = meta, `2` = index, `3` = item bundle, `4` = attachment. Others reserved.

**Uniqueness rule:** within one `generation`, each chunk number is written at most once.
A chunk referenced by the current superblock is never overwritten (only free chunks are).

**Chunk reference** (`extent`, 20 bytes): `u32 chunk_index ‖ u64 write_gen ‖ u32 offset ‖ u32 len`
(offset and len within the chunk's data area).

### 9.2 Why no separate Merkle tree is needed
Every reference carries the chunk's `write_gen`, and that `write_gen` (with the chunk
number, epoch and purpose) is in the AAD. The chain of trust is:
superblock (opened with the key) → meta chunk with `write_gen = generation` → index
chunks with the `write_gen` recorded in meta → data chunks with the `write_gen` recorded
in the index. Any chunk that is moved, stale, of another type or from another container
**fails to open**. That is exactly what a Merkle tree would provide, without extra hashes,
without an extra data structure and without reading the whole tree on unlock.
**Reviewers are asked to confirm this explicitly** (section 13, question 1).

### 9.3 Meta chunk (purpose = 1)
```
u8   meta_layout = 0x01
u64  drive_rev          change counter (equivalent to the sync server's revision)
u16  index_extent_count
index_extent_count × extent   (at most 3270)
```
The meta chunk is rewritten on **every** commit.

### 9.4 Index (purpose = 2)
Index bytes are concatenated across the chunks referenced from meta (in order):
```
u8   index_layout = 0x01
u32  record_count
record_count × record:
  u8    kind          1 = item, 2 = tombstone, 3 = attachment
  u8    id_len        1..64
  ...   id            ASCII, pattern ^[A-Za-z0-9_-]{1,64}$
  u64   rev           drive_rev at the record's last change
  u64   updated_ms    item edit time (for "last edit wins")
  u32   data_len
  u16   extent_count
  extent_count × extent
```
Records are sorted and unique by `(kind, id)`; duplicates or wrong order → reject.
- **Item:** data = the item exactly as the vault already seals it for sync (UTF-8).
- **Tombstone:** data = the vault's sealed tombstone.
- **Attachment:** data = the attachment bytes **as stored in the vault** (already
  AES-256-GCM encrypted with the vault's file key). The container never sees plaintext
  files.

Honest note on "two layers": items and files in the container are encrypted once with
the vault DEK and once with `k_chunk`. This cascade is **not** "for extra security". The
inner layer is the existing sync format, carried without conversion; the outer layer
hides metadata (ids, counts, sizes).

### 9.5 Free space
No free-space list is stored. It is computed on unlock from meta and index: every
unreferenced chunk is free. New chunks are chosen **at random** among free chunks, so
the write pattern leaks less and flash wear is spread.

## 10. Write procedures

All writes go through a file opened with `O_SYNC` (Windows: `FILE_FLAG_WRITE_THROUGH`)
under an exclusive lock. "fsync" means a full flush (`FlushFileBuffers` on Windows).

### 10.1 Normal commit (every save)
1. `G' = generation + 1`.
2. New data and index chunks are written with `write_gen = G'` into free chunks.
3. A new meta chunk is written with `write_gen = G'` into a free chunk.
4. **fsync**.
5. The generation-`G'` superblock is written to `superblock[G' mod 2]` (over generation
   `G−1`, never over the current `G`), with `prev_sb_hash` = hash of superblock `G`.
6. **fsync**.

Interruption before step 6 → generation `G` stays valid. A half-written superblock does
not open and is ignored. Chunks written in steps 2–3 are unreferenced in `G`, so free.

### 10.2 Changing factors without key rotation (e.g. adding a hardware key)
1. Write the **inactive** slot table and hints (`1 − slot_table_id`) with the same DMK,
   same `key_epoch` and the new factors. Empty slots are random.
2. fsync.
3. Normal commit with the new `slot_table_id`, the new hash and `cleanup_pending = 1`.
4. After fsync: overwrite the old table and its hints with random bytes, fsync, and a
   normal commit with `cleanup_pending = 0`.

**Cleanup rule (as implemented):** every **writable** unlock (not guest / read-only)
first overwrites the **inactive** slot table and hints with random bytes, also overwrites
the other superblock if it does not open with the active epoch's key, and fsyncs. If
`cleanup_pending = 1`, a commit with `cleanup_pending = 0` follows. Between sessions
nothing legitimate lives in the inactive table, so always wiping it is safe. This matters
because the old table still opens the same DMK with the **old factors**; without this
rule, pulling the stick between steps 3 and 4 would leave the old password valid forever.

### 10.3 Key rotation (password change)
Precondition: free space ≥ size of the used chunks. Otherwise the app says up front that
a larger container or a second stick is needed. At creation the user is warned that
filling more than 45% of the container makes password changes impossible.
1. Random `DMK'`, `E' = key_epoch + 1`. If the vault rotates its DEK at the same time,
   items and files arrive re-encrypted with the new DEK and `vault_dek_epoch` increases.
2. All records are written into free chunks with `k_chunk(E')` and `write_gen = G'`,
   plus index and meta.
3. fsync.
4. The inactive slot table is written with `DMK'`, `E'` and the factors (new password)
   plus a **new** recovery key. fsync.
5. Superblock `G'` with `key_epoch = E'`, `k_sb(E')` and `cleanup_pending = 1` is written
   to `superblock[G' mod 2]`. fsync. ← from here on the new version is active.
6. **Finish rotation:** the old slot table and hints, and the other superblock
   (`superblock[G mod 2]`, still on the old epoch), are overwritten with random bytes.
   fsync. Then a normal commit with `cleanup_pending = 0`.

Pulled before step 5 → the container opens completely with the **old** password and the
rotation restarts. Pulled between step 5 and the end of step 6 → next time the active
superblock has `cleanup_pending = 1` (and 8.3 step 4 sees two epochs) and step 6 completes.

**Honest limit:** if the user changes the password and pulls the stick before step 6
ends, and **before opening it in Guardikey again** someone with the old password obtains
the stick, that person opens the **old** version (not the new data). The app shows "do
not remove the drive" until step 6 finishes; it takes seconds.

After step 6, old chunks and slots only open with the old DMK, which is no longer on the
stick. The flash controller may still keep old physical blocks; someone who desolders the
chip and recovers the old slot table sees, with the **old password**, only **old data**,
the same as an old copy would show. New data stays safe.

### 10.4 Creating a container
1. Check the file system (exFAT) and free space. FAT32 → reject with an explanation.
2. Create the file at full size and fill it chunk by chunk with random bytes, with a
   **capacity test**: every 1 MiB written carries a 32-byte mark
   (`BLAKE3(drive_salt ‖ u64 offset)` under a temporary key). Afterwards all marks are
   read back in one pass, and only then is the area overwritten with fresh random bytes.
   A missing mark → counterfeit or failing stick; creation stops.
3. Write `drive_salt`, `locator_tag`, `kdf_block`, slot table 0, hints, an empty meta
   chunk and the generation-1 superblock in `superblock[1]`. fsync.
4. Re-open the container from scratch with the factors as a test. Only if that succeeds
   is the container declared ready.

Creation can resume after interruption: progress is kept in a small file next to the
container (an offset only, no secret) and deleted at the end.

## 11. Generation anchor (anti-rollback)

- **Local:** inside the encrypted vault payload on the computer:
  `{drive_id, key_epoch, generation, timestamp_ms}`.
- **Sync server** (if the user syncs):
  ```
  anchor_id  = BLAKE3("GKDF1/anchor-id" ‖ vault_id ‖ drive_id)[0..16)
  // deliberately independent of rotating keys: an old copy from before a password
  // change must find the same server record so the rollback is detected.
  anchor_val = u32 key_epoch ‖ u64 generation ‖ u64 timestamp_ms
  anchor_tag = BLAKE3.keyed(k_anchor(key_epoch), anchor_id ‖ anchor_val)[0..16)
  ```
  The server only sees `anchor_id → anchor_val ‖ anchor_tag`: it can neither tell which
  stick it is nor forge a generation. It can serve an older anchor; that only weakens
  the protection and reveals nothing.
- **Decision:** if the container's `generation` or `key_epoch` is lower than the largest
  valid anchor → a red warning "this drive was rolled back to an older version" and a
  read-only open unless the user knowingly confirms. No anchor at all → a "first time"
  notice with `timestamp_ms` shown.

## 12. Test vectors

Vectors are generated by the reference implementation. **An independent second
implementation has not been done yet**; until then the vectors are not final.

Method: for reproducibility the RNG in tests is replaced by a deterministic function
`rand(label, n) = BLAKE3.derive_key("Guardikey GKDF 1 test vectors", label)` with n bytes
of XOF output. This function exists **only** in tests.

| # | Input | Checked output |
| --- | --- | --- |
| V1 | `drive_salt = rand("salt", 32)` | `drive_id`, `locator_tag`, kdf mask |
| V2 | V1 + `m_log2=16, t=2, p=1` | `kdf_block_masked` |
| V3 | V2 + password `"Guardikey-تست-۱"` (Persian letters and a Persian digit, to exercise NFKC) | `K_pw` |
| V4 | V3 + recovery key `"ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789"` | `K_rk` |
| V5 | V3 + `slot_salt = rand("slot0",32)` + policy 0x01 | `KEK_0` |
| V6 | V5 + `DMK = rand("dmk",32)`, `nonce = rand("n0",24)`, epoch 1, `created_ms = 1700000000000` | the 512-byte slot (filler from `rand` too) |
| V7 | V6 + policy 0x01\|0x08 with the 3-byte key file `"abc"` | `KEK` and slot |
| V8 | V6 + generation-1 superblock with fixed values | the 1064-byte superblock |
| V9 | chunk 5, write_gen 1, purpose 3, data `"hello"` | the 65536-byte chunk |
| V10 | index with 3 records (item, tombstone, attachment) | index bytes |
| V11 | full minimal container (`MIN_CHUNKS`) with 2 items after 3 commits | BLAKE3 of the whole file |
| V12 | V11 after a password change | BLAKE3 of the whole file + the old password no longer opens |

**Negative vectors (must be rejected, without crashing):**
N1 any changed byte of `drive_salt` `[0..32)` or `kdf_block` `[48..64)` (`locator_tag`
`[32..48)` is deliberately not verified: changing it only disables auto-recognition; the
container still opens when picked by hand, as in hidden mode) · N2 `m_log2 = 24` (16 GiB)
→ reject before allocating · N3 non-zero reserved bytes in `kdf_block` · N4 one changed
byte in a slot → that slot does not open · N5 two slots swapped → neither opens
(`slot_index` is in the AAD) · N6 superblock with a wrong `slot_table_hash` · N7 a chunk
with a stale `write_gen` (copied from an earlier container version) · N8 two chunks
swapped · N9 a meta chunk in place of an index chunk (wrong purpose) · N10 index with a
duplicate or unsorted record · N11 `chunk_count` inconsistent with the file size ·
N12 `suite_id = 2` · N13 both superblocks damaged → "damaged", not "wrong password" ·
N14 slot with reserved bit 0x40 · N15 policy 0x08 only (key file without password) →
reject · N16 stick pulled between steps 3 and 4 of 10.2 → next time the old password no
longer opens (cleanup rule).

## 13. Questions for external reviewers

1. Is the "reference carries `write_gen` + AAD" chain (9.2) a complete replacement for a
   Merkle tree? (Our claim: yes, given the uniqueness rule in 9.1.)
2. Is one `k_chunk` for all chunks of an epoch, with random 192-bit nonces, safe over a
   stick's lifetime (at most a few hundred million writes)? (Our claim: yes; the
   collision bound is around 2⁹⁶ writes.)
3. Does trying factor subsets (6.5) create a timing side channel that leaks the policy?
   (Argon2 cost depends on the input type, not on the slot; slot attempts are constant cost.)
4. Is keeping `vault_dek` inside the superblock (instead of a separate wrap under a
   separate key) a problem?
5. Are the finish-rotation step (10.3 step 6) and the `cleanup_pending` rule correct at
   every interruption point?
6. Does `serial_hint` (a hash of the USB serial) leak more than intended? (Whoever holds
   the container and the stick can read the serial anyway.)

## 14. Out of scope for this version

A deniable hidden volume, a portable copy of the app on the stick, resizing a container
without creating a new one.

---

## Appendix A. GKX 1 backup file format (`.gkx`)

Sections 5–8 of this document (factor keys with Argon2id, 512-byte slots, masked KDF
block) are reused unchanged.

| Offset | Content |
| --- | --- |
| 0x0000 | `salt` (32 random bytes); `archive_id = BLAKE3.derive_key("Guardikey GKX 1 archive id", salt)[0..16)` |
| 0x0020 | masked KDF block (16 bytes, as in §5.2) |
| 0x0100 | table of 4 slots × 512 bytes; slot 0 = password, slot 1 = recovery key, others random filler. Slot AAD = `slotAad(archive_id, 0x47, i, kdf_block)`. The slot's "DMK" is the archive master key (AMK). |
| up to 0x1000 | random bytes |
| 0x1000 onward | records, back to back |

**Record:** `nonce (24) ‖ (u32 len XOR mask) ‖ XChaCha20-Poly1305(payload)`, where
`mask = BLAKE3.keyed(K_len, nonce)[0..4)`.
- Keys: `K_rec = BLAKE3.derive_key("Guardikey GKX 1 record", AMK)`,
  `K_len = BLAKE3.derive_key("Guardikey GKX 1 length", AMK)`.
- Normal record AAD: `"GKX1/rec" ‖ archive_id ‖ u64 seq ‖ prev_tag (16) ‖ u32 len` (a MAC chain).
- Checkpoint record AAD: `"GKX1/cp" ‖ archive_id ‖ u32 len`; fixed 256-byte payload. Its
  place in the chain (`seq`, `prev`, `end`, `gen`) is inside the payload and checked when
  reading forward.
- Payload: `type (1) ‖ u32 json_len ‖ JSON ‖ blob`. Types: 1 ITEM, 2 ITEM_DEL, 3 FILE
  (blob = the vault's own encrypted file, unchanged), 4 FILE_DEL, 5 DEK (the vault key the
  blobs are encrypted with), 6 CHECKPOINT.

**Reading rules:**
1. Every update ends with a CHECKPOINT; changes after the last checkpoint are ignored and
   reported as "incomplete".
2. If reading forward stops early but the last 300 bytes of the file are a valid checkpoint
   with a larger `gen` → `gkx-corrupt` (damage to committed data, not an incomplete update).
3. An invalid KDF block is rejected before any Argon2 run.

**Honest limit:** truncating the file exactly to an older checkpoint yields an older but
valid backup that cannot be told apart from the file alone; the app shows the date and
version number.

A `.gkx` file never depends on the computer: it is always portable. On the creating
computer the archive key is additionally sealed with the OS user-bound protection so that
updates do not ask for the password.
