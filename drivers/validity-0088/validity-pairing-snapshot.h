/* Read-only native-session credentials; no bootstrap or persistence.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once

#include <gio/gio.h>
#include <openssl/evp.h>

typedef struct _ValidityPairingSnapshot ValidityPairingSnapshot;

typedef struct
{
  const guint8 *cert_blob;       /* 184 bytes; certificate X/Y are little-endian */
  const guint8 *device_pubkey;   /* 64 bytes; P-256 X then Y, big-endian */
  const guint8 *host_uuid;       /* 16 bytes */
  const guint8 *pair_uuid;       /* 16 bytes */
  /* Borrowed read-only key. OpenSSL operations accept non-const EVP_PKEY *,
   * but callers must not mutate or free this key. All views die with snapshot. */
  EVP_PKEY *host_key;
} ValidityPairingSnapshotView;

/* Resolve the existing store once. Caller excludes concurrent store writers;
 * this establishes local coherence, not transactionality or reader provenance.
 * Required out_snapshot is cleared on every call; free any old snapshot first.
 * Only success publishes an owned snapshot. Never creates or changes the store. */
gboolean validity_pairing_snapshot_load (ValidityPairingSnapshot **out_snapshot,
                                         GError                  **error);
ValidityPairingSnapshotView validity_pairing_snapshot_get_view (const ValidityPairingSnapshot *snapshot);
void validity_pairing_snapshot_free (ValidityPairingSnapshot *snapshot);

/* Borrow directory fd for the same canonical validator used by the loader. */
gboolean validity_pairing_snapshot_load_at (int dirfd, ValidityPairingSnapshot **out_snapshot,
                                             GError **error);
