# FinGrow Sync Protocol (v1)

This document is the canonical specification for encrypted snapshot and document synchronization across the FinGrow Backend, Desktop, and Mobile clients.

## 1. Encryption & Authentication Envelope

- **Snapshot Key Derivation**: Clients derive a 256-bit profile sync key from the account passphrase and the profile's `syncSalt` using PBKDF2-HMAC-SHA256 (`600000` iterations, 32-byte key).
- **Recovery Key Wrapping**: Users can generate a client-side 256-bit random Recovery Key formatted for offline backup. The wrapped key material is stored on the server via `PUT /v1/auth/recovery-key` (`GET /v1/auth/recovery-key`) so password recovery (Email OTP + Recovery Key) can unwrap/re-wrap the sync key without losing historical encrypted snapshots.
- **Snapshot AEAD Envelope**:
  - Cipher: AES-256-GCM
  - Associated Data (AAD): `FinGrow:sync:v1:{profileId}`
  - JSON payload: `{ formatVersion: 1, iv: <base64 12 bytes>, ciphertext: <base64 ciphertext+tag> }`
- **Out-of-Snapshot Document Storage**:
  - Snapshot `documents` records carry **metadata only** (`id`, `profileId`, `title`, `category`, `fileName`, `mimeType`, `sizeBytes`, `sha256`, `storageKind`, `renewalAt`, `notes`, `localPruned`, `syncedAt`, `createdAt`, `updatedAt`). Raw `fileData` / binary attachments MUST NOT be embedded in snapshots (enforced 3 MiB backend snapshot ceiling).
  - Encrypted document bytes are uploaded/downloaded independently via `/v1/profiles/:id/documents` and `/v1/profiles/:id/documents/:docId` inside an encrypted JSON envelope (`encryptedEnvelope` / `encrypted_envelope_json`).

## 2. Dataset Shape & Canonical Collections

```json
{
  "formatVersion": 1,
  "collections": {
    "users": [],
    "profiles": [],
    "accounts": [],
    "cards": [],
    "transactions": [],
    "plans": [],
    "splitGroups": [],
    "splitExpenses": [],
    "documents": [],
    "preferences": [],
    "investments": [],
    "investmentTransactions": [],
    "valuationSnapshots": [],
    "goals": [],
    "subscriptions": [],
    "emis": [],
    "notificationCandidates": [],
    "recurringRules": [],
    "categoryBudgets": [],
    "goalBuckets": []
  }
}
```

- Both Desktop and Mobile MUST model `investments`, `investmentTransactions`, and `valuationSnapshots`.
- Any unmodelled client-specific collections (e.g., `goals`, `subscriptions`, `emis`, `notificationCandidates`, `recurringRules`, `categoryBudgets`, `goalBuckets`) MUST be preserved round-trip across snapshot syncs and never dropped on push.
- `preferences.autoLockMinutes` supports `[1, 3, 5, 10, 30]` with default `3` minutes on both Desktop and Mobile.

## 3. Three-Way Merge & Tombstones

Each client persists the encrypted last-synced `baseline` dataset and monotonic server `revision` inside its local encrypted vault/database so baselines survive app restarts and lock/unlock cycles.

Deletions are represented using tombstone records:

```json
{ "id": "<record-id>", "__deleted": true }
```

For each collection across `baseline`, `local`, and `remote`, records are matched by `String(record.id)`:

1. **Both tombstoned** (`localDeleted && remoteDeleted`): Omit the record from merged output (garbage-collected).
2. **Local tombstone vs Remote live**:
   - If `same(remote, before)`: emit `{ "id": id, "__deleted": true }` so the delete propagates.
   - Else (remote edited concurrently): keep `remote` (edit wins over delete to avoid silent financial loss).
3. **Remote tombstone vs Local live**:
   - If `same(local, before)`: omit the record (accept remote delete).
   - Else (local edited concurrently): keep `local` (edit wins over delete).
4. **Local omitted while present in `before` and `remote` unchanged**: emit `{ "id": id, "__deleted": true }`.
5. **Single-sided creation or unchanged sibling**:
   - If `local` missing: keep `remote`.
   - If `remote` missing: keep `local`.
   - If `same(local, remote)`: keep `local`.
   - If `same(local, before)`: keep `remote`.
   - If `same(remote, before)`: keep `local`.
6. **Concurrent field edits (`mergeRecord`)**:
   - Skip `'id'` and `'__deleted'`.
   - If `same(localVal, remoteVal)`: take `localVal`.
   - Else if `same(localVal, baseVal)`: take `remoteVal`.
   - Else if `same(remoteVal, baseVal)`: take `localVal`.
   - Else if key is `'balanceMinor'` or `'outstandingMinor'` and `baseVal`, `localVal`, `remoteVal` are all finite numbers:
     `mergedVal = baseVal + (localVal - baseVal) + (remoteVal - baseVal)` (additive delta).
   - Else if both `localVal` and `remoteVal` are JSON objects: shallow merge `{ ...remoteVal, ...localVal }`.
   - Else: take `localVal`.

## 4. Revision Concurrency & No-Op Suppression

- Clients upload with `PUT /v1/profiles/:id/snapshot` sending `{ expectedRevision, envelope }`.
- On HTTP `409` (`currentRevision` mismatch), clients MUST re-fetch `GET /v1/profiles/:id/snapshot`, re-run 3-way merge against the persisted `baseline`, and retry (up to 4 attempts).
- Before encrypting and uploading, clients compare canonicalized (`stableDataset`) local state against the decrypted `remote` dataset; identical datasets suppress unnecessary `PUT` requests and update local `baseline` + `revision`.
- On persistent sync failure (network, decryption error, 409 exhaustion, or 401/403), clients MUST surface a visible sync error indicator and NEVER fabricate success or silently lose local data.
