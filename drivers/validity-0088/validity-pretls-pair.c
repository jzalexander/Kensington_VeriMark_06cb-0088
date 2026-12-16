/*
 * validity-pretls-pair.c — Linux-autonomous fresh-pair ceremony for 06CB:0088.
 *
 * Pre-TLS protocol used to obtain a fresh cert+priv from the device:
 *
 *   1. 0x06 + 660 B normal INIT_MSG4 — plaintext
 *   2. 0x5b — plaintext
 *   3. 0x06 + 6116 B clean capsule — plaintext
 *   4. 0x4f + 453 B CSR request — plaintext, contains:
 *        [5 B virgin header: 4f 00 00 00 00]
 *        [4 B TLV header:    05 00 bc 01      (tag=5, size=0x01bc=444)]
 *        [184 B cert body containing fresh host X/Y at offsets +8 and +0x4c]
 *        [4 B sig length LE]
 *        [70-72 B DER ECDSA-SHA256 signature, signed by hs_key (LE-reversed)]
 *        [zero padding to 444 B total TLV value]
 *   5. Receive 298 B response containing device-signed cert (status+len+184B body)
 *   6. 0x01 — plaintext (protocol-required repeat)
 *   7. 0x50 — plaintext; receive 926 B response containing device ECDH pubkey
 *      at offsets 534 (X) and 602 (Y), both LE
 *   8. 0x1a — plaintext
 *
 * Explicit destination provisioning returns LOCAL_CACHE_READY only after the
 * actual five-file store validates. This is not a device or TLS success claim.
 * Generated identity is durably retained before commands; failures preserve
 * partial contents and report phase plus device mutation uncertainty.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#define FP_COMPONENT "validity"

#include "drivers_api.h"
#include "validity.h"
#include "validity-protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pem.h>

/* Ceremony-local exclusive storage. Retain partial contents on failure. */
typedef struct { int parentfd, dirfd; } ValidityFreshStore;

static gboolean
fresh_io_error (GError **error, const gchar *operation)
{
  int err = errno;
  g_set_error (error, G_IO_ERROR, g_io_error_from_errno (err),
               "fresh store %s: %s", operation, g_strerror (err));
  return FALSE;
}

static gboolean
validity_pairing_fresh_store_close (ValidityFreshStore *store, GError **error)
{
  gboolean ok = TRUE;
  int fds[] = {store->dirfd, store->parentfd};
  store->dirfd = store->parentfd = -1;
  for (guint i = 0; i < G_N_ELEMENTS (fds); i++)
    if (fds[i] >= 0 && close (fds[i]) != 0 && ok)
      ok = fresh_io_error (error, "close directory");
  return ok;
}

static gboolean
validity_pairing_fresh_store_create (const gchar *destination,
                                     ValidityFreshStore *store, GError **error)
{
  *store = (ValidityFreshStore) {-1, -1};
  if (!destination || !g_path_is_absolute (destination)
      || destination[strlen (destination) - 1] == '/')
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "fresh destination must name an absolute new directory");
      return FALSE;
    }
  g_autofree gchar *parent = g_path_get_dirname (destination);
  g_autofree gchar *name = g_path_get_basename (destination);
  store->parentfd = open (parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (store->parentfd < 0) return fresh_io_error (error, "open existing parent");
  if (mkdirat (store->parentfd, name, 0700) != 0)
    return fresh_io_error (error, "exclusive directory creation");
  store->dirfd = openat (store->parentfd, name,
                         O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (store->dirfd < 0) return fresh_io_error (error, "open new directory");
  if (fchmod (store->dirfd, 0700) != 0)
    return fresh_io_error (error, "set new directory mode");
  return TRUE;
}

static gboolean
validity_pairing_fresh_store_write (ValidityFreshStore *store, const gchar *name,
                                    const guint8 *data, gsize length, GError **error)
{
  int fd = openat (store->dirfd, name,
                   O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) return fresh_io_error (error, "exclusive file creation");
  gboolean ok = fchmod (fd, 0600) == 0;
  gsize used = 0;
  while (ok && used < length)
    {
      ssize_t n = write (fd, data + used, length - used);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) { if (n == 0) errno = EIO; ok = FALSE; }
      else used += n;
    }
  if (ok) ok = fsync (fd) == 0;
  int saved_errno = errno;
  if (close (fd) != 0 && ok) { ok = FALSE; saved_errno = errno; }
  if (!ok) { errno = saved_errno; return fresh_io_error (error, name); }
  return TRUE;
}

static gboolean
validity_pairing_fresh_store_sync (ValidityFreshStore *store,
                                   gboolean include_parent, GError **error)
{
  if (fsync (store->dirfd) != 0
      || (include_parent && fsync (store->parentfd) != 0))
    return fresh_io_error (error, "sync directory");
  return TRUE;
}

/* The well-known Synaptics hardcoded password (same as python-validity
 * uses for 06CB:009A). Used to derive hs_key. */
static const guint8 PASSWORD_HARDCODED[32] = {
  0x71, 0x7c, 0xd7, 0x2d, 0x09, 0x62, 0xbc, 0x4a,
  0x28, 0x46, 0x13, 0x8d, 0xbb, 0x2c, 0x24, 0x19,
  0x25, 0x12, 0xa7, 0x64, 0x07, 0x06, 0x5f, 0x38,
  0x38, 0x46, 0x13, 0x9d, 0x4b, 0xec, 0x20, 0x33,
};

/* Compute hs_key (32 B, LE storage form per Synaptics convention). */
static gboolean
compute_hs_key (guint8 hs_key_le[32])
{
  guint8 seed[15 + 16 + 2];
  memcpy (seed, "HS_KEY_PAIR_GEN", 15);
  memcpy (seed + 15, PASSWORD_HARDCODED + 16, 16);
  seed[15 + 16 + 0] = 0xaa;
  seed[15 + 16 + 1] = 0xaa;
  return validity_tls12_prf (PASSWORD_HARDCODED, 16, NULL, 0,
                             seed, sizeof (seed), hs_key_le, 32);
}

/* Sign `data` with `pkey` using ECDSA-SHA256, return DER-encoded sig.
 * Caller frees with g_free. */
static guint8 *
ecdsa_sha256_sign_der (EVP_PKEY     *pkey,
                       const guint8 *data,
                       gsize         data_len,
                       gsize        *out_sig_len,
                       GError      **error)
{
  EVP_MD_CTX *ctx = EVP_MD_CTX_new ();
  if (!ctx) goto fail;

  if (EVP_DigestSignInit (ctx, NULL, EVP_sha256 (), NULL, pkey) != 1) goto fail;
  if (EVP_DigestSignUpdate (ctx, data, data_len) != 1) goto fail;

  gsize sig_len = 0;
  if (EVP_DigestSignFinal (ctx, NULL, &sig_len) != 1) goto fail;
  guint8 *sig = g_malloc (sig_len);
  if (EVP_DigestSignFinal (ctx, sig, &sig_len) != 1) { g_free (sig); goto fail; }

  EVP_MD_CTX_free (ctx);
  *out_sig_len = sig_len;
  return sig;

fail:
  if (ctx) EVP_MD_CTX_free (ctx);
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                       "ECDSA-SHA256 sign failed");
  return NULL;
}

/* Build the 184-byte candidate cert body (matches FUN_1800672e0). */
static void
build_cert_body (const guint8 x_le[32], const guint8 y_le[32], guint8 out[184])
{
  memset (out, 0, 184);
  /* type=0x17 LE u32 at +0, keylen=0x20 LE u32 at +4 */
  out[0] = 0x17;
  out[4] = 0x20;
  memcpy (out + 8, x_le, 32);
  memcpy (out + 76, y_le, 32);
  /* remainder stays zero */
}

/* Build the full 453-byte 0x4f wire request. Returns malloc'd buffer. */
static guint8 *
build_0x4f_request (const guint8 cert_body[184],
                    const guint8 *sig_der, gsize sig_len,
                    gsize *out_len)
{
  gsize total = 5 + 4 + 444;  /* virgin header + TLV header + 444 B value */
  guint8 *req = g_malloc0 (total);
  /* 5-byte virgin header */
  req[0] = 0x4f;
  /* req[1..4] = zeros, already set by g_malloc0 */
  /* TLV header: tag=5 LE u16, size=0x01bc LE u16 */
  req[5] = 0x05; req[6] = 0x00;
  req[7] = 0xbc; req[8] = 0x01;
  /* cert body */
  memcpy (req + 9, cert_body, 184);
  /* sig length LE u32 at offset 9+184 = 193 */
  req[193] = (guint8) (sig_len & 0xff);
  req[194] = (guint8) ((sig_len >> 8) & 0xff);
  req[195] = (guint8) ((sig_len >> 16) & 0xff);
  req[196] = (guint8) ((sig_len >> 24) & 0xff);
  /* signature at offset 197 */
  memcpy (req + 197, sig_der, sig_len);
  /* remainder of TLV value (up to offset 9+444=453) stays zero */
  *out_len = total;
  return req;
}

/* Send wire then read response. Returns malloc'd response buffer. */
static guint8 *
exchange (FpDevice *dev, const guint8 *out, gsize out_len,
          gsize *in_len, GError **error)
{
  if (!validity_usb_write (dev, out, out_len, error))
    return NULL;
  guint8 *buf = g_malloc (24576);  /* generous */
  if (!validity_usb_read (dev, buf, 24576, in_len, error))
    {
      g_free (buf);
      return NULL;
    }
  return buf;
}

static gboolean
require_success_response (const gchar  *operation,
                          const guint8 *response,
                          gsize         response_len,
                          GError      **error)
{
  if (response_len >= 2 && response[0] == 0x00 && response[1] == 0x00)
    return TRUE;

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
               "%s rejected: status %02x %02x (%zu B response)",
               operation,
               response_len > 0 ? response[0] : 0xff,
               response_len > 1 ? response[1] : 0xff,
               response_len);
  return FALSE;
}

static gboolean
load_clean_capsule (guint8 **out_data, gsize *out_len, GError **error)
{
  const gchar *path = g_getenv ("VALIDITY0088_CLEAN_CAPSULE_FILE");
  g_autofree gchar *contents = NULL;
  gsize length = 0;

  if (path == NULL || *path == '\0')
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED,
                           "VALIDITY0088_CLEAN_CAPSULE_FILE is required for "
                           "fresh pairing");
      return FALSE;
    }

  if (!g_file_get_contents (path, &contents, &length, error))
    return FALSE;

  g_autofree gchar *sha256 = g_compute_checksum_for_data (
      G_CHECKSUM_SHA256, (const guchar *) contents, length);
  if (!validity_clean_capsule_metadata_validate (length, sha256, error))
    return FALSE;

  *out_data = (guint8 *) g_steal_pointer (&contents);
  *out_len = length;
  return TRUE;
}

gboolean
validity_pairing_provision_fresh_store (FpDevice *dev, const gchar *destination,
                                        ValidityProvisionResult *result,
                                        ValidityPairingSnapshot **out_snapshot,
                                        GError **error)
{
  g_return_val_if_fail (result != NULL && out_snapshot != NULL, FALSE);
  *result = (ValidityProvisionResult) {VALIDITY_PROVISION_ADMISSION, FALSE};
  *out_snapshot = NULL;
  ValidityFreshStore store = {-1, -1};
  ValidityPairingSnapshot *snapshot = NULL;
  guint8 host_uuid[16];
  BIO *pem = NULL;
  guint8 *resp = NULL;
  gsize resp_len = 0;
  guint8 *req = NULL;
  guint8 *sig_der = NULL;
  EVP_PKEY *fresh_pkey = NULL;
  EVP_PKEY *hs_pkey = NULL;
  g_autofree guint8 *clean_capsule = NULL;
  gsize clean_capsule_len = 0;
  gboolean ok = FALSE;

  if (g_strcmp0 (g_getenv ("VALIDITY0088_ALLOW_CLASS4_PAIRING"), "1") != 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                           "fresh pairing is disabled without "
                           "VALIDITY0088_ALLOW_CLASS4_PAIRING=1");
      return FALSE;
    }

  /* Validate the local artifact before sending anything to the reader. */
  if (!load_clean_capsule (&clean_capsule, &clean_capsule_len, error))
    return FALSE;

  result->phase = VALIDITY_PROVISION_CREATE_STORE;
  if (!validity_pairing_fresh_store_create (destination, &store, error)) goto out;
  result->phase = VALIDITY_PROVISION_RETAIN_IDENTITY;
  fresh_pkey = validity_pairing_generate_host_keypair (error);
  if (!fresh_pkey || !validity_pairing_generate_host_uuid (host_uuid, error)) goto out;
  pem = BIO_new (BIO_s_mem ());
  if (!pem || PEM_write_bio_PrivateKey (pem, fresh_pkey, NULL, NULL, 0, NULL, NULL) != 1)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED, "host key serialization failed");
      goto out;
    }
  char *pem_data;
  long pem_length = BIO_get_mem_data (pem, &pem_data);
  if (pem_length <= 0
      || !validity_pairing_fresh_store_write (&store, "host-key.pem",
                                             (guint8 *) pem_data, pem_length, error)
      || !validity_pairing_fresh_store_write (&store, "host-uuid", host_uuid, 16, error)
      || !validity_pairing_fresh_store_sync (&store, TRUE, error)) goto out;
  result->phase = VALIDITY_PROVISION_PROTOCOL;

  /* Step 1: 0x06 + normal INIT_MSG4. */
  fp_dbg ("step 1: 0x06 + normal INIT_MSG4 (661 B total)");
  req = g_malloc (1 + VALIDITY_INIT_MSG4_PAYLOAD_LEN);
  req[0] = VALIDITY_OP_INIT_MSG4;
  memcpy (req + 1, validity_init_msg4_payload,
          VALIDITY_INIT_MSG4_PAYLOAD_LEN);
  /* A short or failed first OUT still leaves device state uncertain. */
  result->device_may_have_changed = TRUE;
  resp = exchange (dev, req, 1 + VALIDITY_INIT_MSG4_PAYLOAD_LEN,
                   &resp_len, error);
  if (!resp) goto out;
  if (!require_success_response ("normal INIT_MSG4", resp, resp_len, error))
    goto out;
  g_clear_pointer (&resp, g_free);
  g_clear_pointer (&req, g_free);

  /* Step 2: 0x5b. */
  fp_dbg ("step 2: 0x5b");
  guint8 op = VALIDITY_OP_UNKNOWN_5B;
  resp = exchange (dev, &op, 1, &resp_len, error);
  if (!resp) goto out;
  if (!require_success_response ("0x5b", resp, resp_len, error))
    goto out;
  g_clear_pointer (&resp, g_free);

  /* Step 3: 0x06 + the exact signed-driver clean capsule. */
  fp_dbg ("step 3: 0x06 + clean capsule (%zu B total)",
          1 + clean_capsule_len);
  guint8 *init4 = g_malloc (1 + clean_capsule_len);
  init4[0] = 0x06;
  memcpy (init4 + 1, clean_capsule, clean_capsule_len);
  resp = exchange (dev, init4, 1 + clean_capsule_len,
                   &resp_len, error);
  g_free (init4);
  if (!resp) goto out;
  if (!require_success_response ("clean-capsule INIT_MSG4",
                                 resp, resp_len, error))
    goto out;
  g_clear_pointer (&resp, g_free);

  /* The host identity has already been retained durably. */

  guint8 x_be[32], y_be[32], x_le[32], y_le[32];
  if (!validity_pairing_get_pubkey_xy (fresh_pkey, x_be, y_be, error))
    goto out;
  for (int i = 0; i < 32; i++)
    {
      x_le[i] = x_be[31 - i];
      y_le[i] = y_be[31 - i];
    }

  /* Step 5: build cert body + sign with hs_key */
  guint8 cert_body[184];
  build_cert_body (x_le, y_le, cert_body);

  guint8 hs_key_le[32];
  if (!compute_hs_key (hs_key_le))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "hs_key derivation failed");
      goto out;
    }
  guint8 hs_key_be[32];
  for (int i = 0; i < 32; i++) hs_key_be[i] = hs_key_le[31 - i];

  hs_pkey = validity_ec_keypair_from_scalar (hs_key_be, error);
  if (!hs_pkey) goto out;

  gsize sig_len = 0;
  sig_der = ecdsa_sha256_sign_der (hs_pkey, cert_body, 184, &sig_len, error);
  if (!sig_der) goto out;
  fp_dbg ("step 5: CSR signed (%zu B DER) with hs_key", sig_len);

  /* Step 6: send 0x4f + CSR, receive signed cert */
  gsize req_len;
  req = build_0x4f_request (cert_body, sig_der, sig_len, &req_len);
  g_assert (req_len == 453);

  fp_dbg ("step 6: send 0x4f request (%zu B)", req_len);
  resp = exchange (dev, req, req_len, &resp_len, error);
  if (!resp) goto out;
  /* Some devices split the cert response across 2 IN packets (256+42).
   * Try one more read to catch the tail. */
  gsize resp_extra = 0;
  guint8 *resp_extra_buf = g_malloc (4096);
  GError *eextra = NULL;
  if (validity_usb_read (dev, resp_extra_buf, 4096, &resp_extra, &eextra))
    {
      guint8 *combined = g_malloc (resp_len + resp_extra);
      memcpy (combined, resp, resp_len);
      memcpy (combined + resp_len, resp_extra_buf, resp_extra);
      g_free (resp);
      resp = combined;
      resp_len += resp_extra;
    }
  g_clear_error (&eextra);
  g_free (resp_extra_buf);

  fp_dbg ("0x4f response: %zu B", resp_len);
  if (!require_success_response ("0x4f", resp, resp_len, error))
    goto out;
  if (resp_len < 6 + 184)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "0x4f response too short (%zu B; need >=190)", resp_len);
      goto out;
    }
  /* layout: status(2) + length LE u32(4) + cert body(184) */
  guint32 cert_len = (guint32) resp[2]
                   | ((guint32) resp[3] << 8)
                   | ((guint32) resp[4] << 16)
                   | ((guint32) resp[5] << 24);
  if (cert_len != 184)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "unexpected cert length in 0x4f response: %u", cert_len);
      goto out;
    }

  const guint8 *signed_cert = resp + 6;
  /* Sanity: cert's X/Y should echo what we sent */
  if (memcmp (signed_cert + 8, x_le, 32) != 0
      || memcmp (signed_cert + 76, y_le, 32) != 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "device returned cert with different X/Y — protocol violation");
      goto out;
    }
  /* Save the cert body separately so we don't lose it during subsequent steps */
  guint8 signed_cert_copy[184];
  memcpy (signed_cert_copy, signed_cert, 184);
  g_clear_pointer (&resp, g_free);

  /* Step 7: 0x01 again (protocol requires this repeat) */
  fp_dbg ("step 7: 0x01 RomInfo (second time)");
  op = 0x01;
  resp = exchange (dev, &op, 1, &resp_len, error);
  if (!resp) goto out;
  if (!require_success_response ("repeated RomInfo", resp, resp_len, error))
    goto out;
  g_clear_pointer (&resp, g_free);

  /* Step 8: 0x50 — receive device ECDH pubkey */
  fp_dbg ("step 8: 0x50 (request device state + ECDH pubkey)");
  op = 0x50;
  resp = exchange (dev, &op, 1, &resp_len, error);
  if (!resp) goto out;
  /* Drain any continuation */
  resp_extra_buf = g_malloc (4096);
  eextra = NULL;
  if (validity_usb_read (dev, resp_extra_buf, 4096, &resp_extra, &eextra))
    {
      guint8 *combined = g_malloc (resp_len + resp_extra);
      memcpy (combined, resp, resp_len);
      memcpy (combined + resp_len, resp_extra_buf, resp_extra);
      g_free (resp);
      resp = combined;
      resp_len += resp_extra;
    }
  g_clear_error (&eextra);
  g_free (resp_extra_buf);

  if (!require_success_response ("device state", resp, resp_len, error))
    goto out;
  if (resp_len < 634)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "0x50 response too short (%zu B; need >=634 to extract ECDH)",
                   resp_len);
      goto out;
    }
  /* Device ECDH pubkey: X at offset 534, Y at offset 602 (both LE, 32 B) */
  guint8 device_ecdh_x_be[32], device_ecdh_y_be[32];
  for (int i = 0; i < 32; i++)
    {
      device_ecdh_x_be[i] = resp[534 + 31 - i];
      device_ecdh_y_be[i] = resp[602 + 31 - i];
    }
  g_clear_pointer (&resp, g_free);

  /* Step 9: 0x1a (enroll session start; protocol setup) */
  fp_dbg ("step 9: 0x1a");
  op = 0x1a;
  resp = exchange (dev, &op, 1, &resp_len, error);
  if (!resp) goto out;
  if (!require_success_response ("final session start", resp, resp_len, error))
    goto out;
  g_clear_pointer (&resp, g_free);

  result->phase = VALIDITY_PROVISION_PUBLISH_FILES;
  guint8 ecdh_xy[64];
  memcpy (ecdh_xy, device_ecdh_x_be, 32);
  memcpy (ecdh_xy + 32, device_ecdh_y_be, 32);
  if (!validity_pairing_fresh_store_write (&store, "cert-blob", signed_cert_copy, 184, error)
      || !validity_pairing_fresh_store_write (&store, "device-ecdh-pubkey.bin", ecdh_xy, 64, error)
      || !validity_pairing_fresh_store_write (&store, "pair-uuid", host_uuid, 16, error)
      || !validity_pairing_fresh_store_sync (&store, FALSE, error)) goto out;
  result->phase = VALIDITY_PROVISION_VALIDATE;
  if (!validity_pairing_snapshot_load_at (store.dirfd, &snapshot, error)) goto out;
  result->phase = VALIDITY_PROVISION_CLOSE;
  if (!validity_pairing_fresh_store_close (&store, error)) goto out;
  result->phase = VALIDITY_PROVISION_LOCAL_CACHE_READY;
  *out_snapshot = snapshot;
  snapshot = NULL;
  ok = TRUE;

out:
  /* Cleanup closes both descriptors, never removes retained identity/files. */
  validity_pairing_fresh_store_close (&store, NULL);
  validity_pairing_snapshot_free (snapshot);
  BIO_free (pem);
  if (resp) g_free (resp);
  if (req) g_free (req);
  if (sig_der) g_free (sig_der);
  if (fresh_pkey) EVP_PKEY_free (fresh_pkey);
  if (hs_pkey) EVP_PKEY_free (hs_pkey);
  return ok;
}
