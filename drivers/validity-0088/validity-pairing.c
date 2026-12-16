/*
 * validity-pairing.c — Host identity and key persistence for Kensington VeriMark (06CB:0088).
 *
 * Storage layout:
 *
 *   $XDG_DATA_HOME/libfprint/verimark-06cb-0088/
 *     host-uuid          16 B  generated once via getrandom(3)
 *     host-key.pem       EC P-256 keypair (PEM), mode 0600
 *
 * The host keypair is the long-lived ECDSA identity bound to the
 * device's SPI flash slot during first-run pairing. On every
 * subsequent connect the same keypair signs the TLS handshake
 * transcript (CertificateVerify) and presents the same X/Y inside
 * the Synaptics-custom client Certificate body.
 *
 * SPI flash write helpers build the 0x3f/0x41/0x42 encrypted-session
 * frames and support a dry-run safety gate for first live review.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#define FP_COMPONENT "validity"

#include "drivers_api.h"
#include "validity.h"
#include "validity-pairing-snapshot.h"

#include <errno.h>
#include <fcntl.h>
#include <glib/gstdio.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>

/* ===========================================================================
 * Storage path
 * ========================================================================= */

/* Returned string is owned by the caller and must be g_free'd.
 *
 * Path selection (first nonempty environment value wins):
 *   1. $VALIDITY0088_STORAGE_DIR (manual override / tests).
 *   2. $STATE_DIRECTORY/validity-0088-pairing (systemd / fprintd).
 *   3. g_get_user_data_dir()/libfprint/verimark-06cb-0088.
 */
gchar *
validity_pairing_get_storage_dir (void)
{
  const gchar *override = g_getenv ("VALIDITY0088_STORAGE_DIR");
  if (override != NULL && override[0] != '\0')
    return g_strdup (override);

  const gchar *state_dir = g_getenv ("STATE_DIRECTORY");
  if (state_dir != NULL && state_dir[0] != '\0')
    return g_build_filename (state_dir, "validity-0088-pairing", NULL);

  const gchar *data_dir = g_get_user_data_dir ();   /* never NULL */
  return g_build_filename (data_dir, "libfprint",
                           "verimark-06cb-0088", NULL);
}



#ifdef VALIDITY0088_RESEARCH
/* ===========================================================================
 * Host UUID (16 B, presented to the device as the Machine-GUID equivalent)
 * ========================================================================= */

#define VALIDITY_HOST_UUID_LEN 16



gboolean
validity_pairing_generate_host_uuid (guint8 out[VALIDITY_HOST_UUID_LEN],
                                     GError **error)
{
  ssize_t n = getrandom (out, VALIDITY_HOST_UUID_LEN, 0);
  if (n != VALIDITY_HOST_UUID_LEN)
    {
      int err = errno;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (err),
                   "getrandom(host_uuid) returned %zd: %s",
                   n, g_strerror (err));
      return FALSE;
    }
  return TRUE;
}

/* ===========================================================================
 * Host keypair (P-256 ECDSA), persisted as PEM at mode 0600
 * ========================================================================= */

static gchar *
host_key_path (void)
{
  g_autofree gchar *dir = validity_pairing_get_storage_dir ();
  return g_build_filename (dir, "host-key.pem", NULL);
}

EVP_PKEY *
validity_pairing_generate_host_keypair (GError **error)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id (EVP_PKEY_EC, NULL);
  if (ctx == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_CTX_new_id(EC) failed");
      return NULL;
    }
  EVP_PKEY *pkey = NULL;
  if (EVP_PKEY_keygen_init (ctx) <= 0
      || EVP_PKEY_CTX_set_ec_paramgen_curve_nid (ctx, NID_X9_62_prime256v1) <= 0
      || EVP_PKEY_keygen (ctx, &pkey) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_keygen(P-256) failed");
      EVP_PKEY_CTX_free (ctx);
      if (pkey) EVP_PKEY_free (pkey);
      return NULL;
    }
  EVP_PKEY_CTX_free (ctx);
  return pkey;
}



EVP_PKEY *
validity_pairing_load_host_keypair (GError **error)
{
  g_autofree gchar *path = host_key_path ();
  g_autofree gchar *pem_data = NULL;
  gsize pem_len = 0;
  if (!g_file_get_contents (path, &pem_data, &pem_len, error))
    return NULL;
  BIO *bio = BIO_new_mem_buf (pem_data, (int) pem_len);
  if (bio == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "BIO_new_mem_buf failed");
      return NULL;
    }
  EVP_PKEY *pkey = PEM_read_bio_PrivateKey (bio, NULL, NULL, NULL);
  BIO_free (bio);
  if (pkey == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "%s: PEM parse failed (corrupt or wrong format?)", path);
      return NULL;
    }
  return pkey;
}

#endif /* VALIDITY0088_RESEARCH */

/* Extract the P-256 public point coordinates from an EVP_PKEY as
 * big-endian 32-byte buffers. */
gboolean
validity_pairing_get_pubkey_xy (EVP_PKEY *pkey,
                                guint8    x_be[VALIDITY_ECC_COORD_LEN],
                                guint8    y_be[VALIDITY_ECC_COORD_LEN],
                                GError  **error)
{
  /* OpenSSL 3 path: fetch raw EC_POINT via params API. */
  BIGNUM *bx = NULL, *by = NULL;
  if (EVP_PKEY_get_bn_param (pkey, OSSL_PKEY_PARAM_EC_PUB_X, &bx) <= 0
      || EVP_PKEY_get_bn_param (pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &by) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_get_bn_param (EC pub X/Y) failed");
      if (bx) BN_free (bx);
      if (by) BN_free (by);
      return FALSE;
    }
  /* BN_bn2binpad zero-pads on the left to fill the buffer. */
  if (BN_bn2binpad (bx, x_be, VALIDITY_ECC_COORD_LEN) != VALIDITY_ECC_COORD_LEN
      || BN_bn2binpad (by, y_be, VALIDITY_ECC_COORD_LEN) != VALIDITY_ECC_COORD_LEN)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "BN_bn2binpad (X/Y) failed");
      BN_free (bx); BN_free (by);
      return FALSE;
    }
  BN_free (bx);
  BN_free (by);
  return TRUE;
}

/* Native cached-session admission validates five reads together and
 * publishes one coherent owned snapshot. */
struct _ValidityPairingSnapshot
{
  guint8 cert[184], peer[64], host_uuid[16], pair_uuid[16];
  EVP_PKEY *key;
};

void
validity_pairing_snapshot_free (ValidityPairingSnapshot *snapshot)
{
  if (!snapshot) return;
  EVP_PKEY_free (snapshot->key);
  OPENSSL_cleanse (snapshot, sizeof (*snapshot));
  g_free (snapshot);
}

ValidityPairingSnapshotView
validity_pairing_snapshot_get_view (const ValidityPairingSnapshot *snapshot)
{
  return (ValidityPairingSnapshotView) {
    snapshot->cert, snapshot->peer, snapshot->host_uuid, snapshot->pair_uuid,
    snapshot->key
  };
}

/* O_NONBLOCK prevents FIFO opens from waiting before fstat can reject them.
 * Read at most capacity+1 bytes, including an EOF probe for an exact bound. */
static gboolean
snapshot_read (int dirfd, const gchar *name, guint8 *out,
               gsize minimum, gsize capacity, gsize *length, GError **error)
{
  struct stat st;
  guint8 extra;
  gsize used = 0;
  int fd = openat (dirfd, name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0)
    {
      int err = errno;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (err),
                   "cached credential %s: %s", name, g_strerror (err));
      return FALSE;
    }
  if (fstat (fd, &st) != 0 || !S_ISREG (st.st_mode)
      || st.st_size < (off_t) minimum || st.st_size > (off_t) capacity)
    goto invalid;
  while (TRUE)
    {
      ssize_t n = read (fd, used < capacity ? out + used : &extra,
                        used < capacity ? capacity - used : 1);
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 || (n > 0 && used == capacity)) goto invalid;
      if (n == 0) break;
      used += n;
    }
  if (used < minimum) goto invalid;
  if (close (fd) != 0)
    {
      int err = errno;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (err),
                   "close cached credential %s: %s", name, g_strerror (err));
      return FALSE;
    }
  *length = used;
  return TRUE;
invalid:
  close (fd);
  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
               "cached credential %s: expected regular file of %zu..%zu bytes",
               name, minimum, capacity);
  return FALSE;
}

static gboolean
snapshot_whitespace (const guint8 *data, gsize length)
{
  for (gsize i = 0; i < length; i++)
    if (!g_ascii_isspace (data[i])) return FALSE;
  return TRUE;
}

/* The generic native PEM decoder never decrypts or asks for a password.
 * Admit only unencrypted PKCS#8/traditional EC envelopes and one full DER key. */
static EVP_PKEY *
snapshot_parse_key (const guint8 *pem, gsize length)
{
  char *name = NULL, *header = NULL;
  unsigned char *der = NULL;
  long der_length = 0;
  EVP_PKEY *key = NULL;
  gsize start = 0;
  while (start < length && g_ascii_isspace (pem[start])) start++;
  /* The decoder skips malformed BEGIN lines; admit an exact first line. */
  gsize end = start;
  while (end < length && pem[end] != '\n') end++;
  gsize line_length = end - start;
  if (line_length && pem[end - 1] == '\r') line_length--;
  const gchar *labels[] = {"-----BEGIN PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----"};
  gboolean allowed = FALSE;
  for (guint i = 0; i < G_N_ELEMENTS (labels); i++)
    if (line_length == strlen (labels[i])
        && memcmp (pem + start, labels[i], line_length) == 0) allowed = TRUE;
  if (!allowed) return NULL;
  BIO *bio = BIO_new_mem_buf (pem + start, (int) (length - start));
  if (!bio) return NULL;
  if (PEM_read_bio_ex (bio, &name, &header, &der, &der_length, PEM_FLAG_SECURE) != 1
      || (strcmp (name, "PRIVATE KEY") && strcmp (name, "EC PRIVATE KEY"))
      || header[0] != '\0')
    goto done;
  char *remaining = NULL;
  long remaining_length = BIO_get_mem_data (bio, &remaining);
  if (remaining_length < 0
      || !snapshot_whitespace ((guint8 *) remaining, remaining_length))
    goto done;
  const unsigned char *cursor = der;
  key = d2i_AutoPrivateKey (NULL, &cursor, der_length);
  if (key && cursor != der + der_length)
    {
      EVP_PKEY_free (key);
      key = NULL;
    }
done:
  OPENSSL_secure_free (name);
  OPENSSL_secure_free (header);
  OPENSSL_secure_clear_free (der, der_length > 0 ? (size_t) der_length : 0);
  BIO_free (bio);
  return key;
}

static gboolean
snapshot_validate_key (EVP_PKEY *key)
{
  char group[80];
  size_t group_length;
  if (!key || !EVP_PKEY_is_a (key, "EC")
      || EVP_PKEY_get_utf8_string_param (key, OSSL_PKEY_PARAM_GROUP_NAME,
                                          group, sizeof (group), &group_length) != 1
      || OBJ_txt2nid (group) != NID_X9_62_prime256v1)
    return FALSE;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new (key, NULL);
  gboolean valid = ctx && EVP_PKEY_private_check (ctx) == 1
                      && EVP_PKEY_pairwise_check (ctx) == 1;
  EVP_PKEY_CTX_free (ctx);
  return valid;
}

static gboolean
snapshot_validate_peer (const guint8 peer[64])
{
  guint8 encoded[65] = {0x04};
  memcpy (encoded + 1, peer, 64);
  EC_GROUP *group = EC_GROUP_new_by_curve_name (NID_X9_62_prime256v1);
  EC_POINT *point = group ? EC_POINT_new (group) : NULL;
  gboolean valid = point
    && EC_POINT_oct2point (group, point, encoded, sizeof (encoded), NULL) == 1
    && EC_POINT_is_at_infinity (group, point) == 0
    && EC_POINT_is_on_curve (group, point, NULL) == 1;
  EC_POINT_free (point);
  EC_GROUP_free (group);
  return valid;
}

gboolean
validity_pairing_snapshot_load_at (int dirfd,
                                   ValidityPairingSnapshot **out_snapshot,
                                   GError **error)
{
  g_return_val_if_fail (out_snapshot != NULL, FALSE);
  *out_snapshot = NULL;
  ValidityPairingSnapshot *snapshot = g_new0 (ValidityPairingSnapshot, 1);
  guint8 pem[4096] = {0}, x[32], y[32];
  gsize length;
  gboolean valid = FALSE;
  if (!snapshot_read (dirfd, "cert-blob", snapshot->cert, 184, 184, &length, error)
      || !snapshot_read (dirfd, "host-key.pem", pem, 1, sizeof (pem), &length, error))
    goto done;
  snapshot->key = snapshot_parse_key (pem, length);
  if (!snapshot_validate_key (snapshot->key)) goto inconsistent;
  if (!snapshot_read (dirfd, "device-ecdh-pubkey.bin", snapshot->peer, 64, 64, &length, error)
      || !snapshot_read (dirfd, "host-uuid", snapshot->host_uuid, 16, 16, &length, error)
      || !snapshot_read (dirfd, "pair-uuid", snapshot->pair_uuid, 16, 16, &length, error))
    goto done;
  if (!validity_pairing_get_pubkey_xy (snapshot->key, x, y, error)) goto done;
  for (gsize i = 0; i < 32; i++)
    if (x[i] != snapshot->cert[8 + 31 - i]
        || y[i] != snapshot->cert[76 + 31 - i]) goto inconsistent;
  if (!snapshot_validate_peer (snapshot->peer)
      || memcmp (snapshot->host_uuid, snapshot->pair_uuid, 16))
    goto inconsistent;
  *out_snapshot = snapshot;
  valid = TRUE;
  goto done;
inconsistent:
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "cached credentials are malformed or inconsistent");
done:
  OPENSSL_cleanse (pem, sizeof (pem));
  if (!valid) validity_pairing_snapshot_free (snapshot);
  return valid;
}

#ifdef VALIDITY0088_RESEARCH
/* ===========================================================================
 * P2 — Shared-secret derivation (GWK / GWK_SIGN / OSB)
 *
 * The Synaptics pairing protocol uses a static password_hardcoded constant
 * as a seed for PRF-based key derivation, feeding in the hostPart to
 * produce keys used for pairing commitment.
 *
 * Key chain (matches python-validity for 06CB:009A):
 *
 *   password_hardcoded  = 32 B embedded family-wide constant
 *   gwk_sign_hardcoded  = 32 B embedded family-wide constant
 *
 *   WRKP_key     = PRF(password_hardcoded, "WRKP" + seed_constant, 32)
 *   GWK_SIGN_key = PRF(WKRP_key, "GWK_SIGN" + gwk_sign_hardcoded, 32)
 *
 *   OSB = PRF(tag4_data, "_OSB_" + encrypted_iv_data, 32)
 * ========================================================================= */

/* "password_hardcoded" - root seed for all pairing key derivation.
 * Family-wide Synaptics constant. */
static const guint8 VALIDITY_PAIRING_PASSWORD[32] = {
    0x71, 0x7c, 0xd7, 0x2d, 0x09, 0x62, 0xbc, 0x4a,
    0x28, 0x46, 0x13, 0x8d, 0xbb, 0x2c, 0x24, 0x19,
    0x25, 0x12, 0xa7, 0x64, 0x07, 0x06, 0x5f, 0x38,
    0x38, 0x46, 0x13, 0x9d, 0x4b, 0xec, 0x20, 0x33
};

/* The "gwk_sign_hardcoded" constant from python-validity (hardcoded in
 * FUN_180071900 local stack).
 * Source: reference/python-validity/validitysensor/tls.py:20 */
static const guint8 VALIDITY_GWK_SIGN_CONSTANT[32] = {
    0x3a, 0x4c, 0x76, 0xb7, 0x6a, 0x97, 0x98, 0x1d,
    0x12, 0x74, 0x24, 0x7e, 0x16, 0x66, 0x10, 0xe7,
    0x7f, 0x4d, 0x9c, 0x9d, 0x07, 0xd3, 0xc7, 0x28,
    0xe5, 0x32, 0x91, 0x6b, 0xdd, 0x28, 0xb4, 0x54
};

/**
 * validity_pairing_derive_shared_keys:
 * @host_part: 16-byte per-device hostPart
 * @out_gwk: (out caller-allocated) 32-byte GWK encryption key
 * @out_gwk_sign: (out caller-allocated) 32-byte GWK_SIGN validation key
 *
 * Derives the GWK and GWK_SIGN keys from the hostPart using the
 * Synaptics PRF chain.
 *
 * GWK = PRF(password, "GWK" || hostPart, 32)
 * GWK_SIGN = PRF(GWK, "GWK_SIGN" || gwk_sign_constant, 32)
 *
 * Returns: TRUE on success, FALSE on error.
 **/
gboolean
validity_pairing_derive_shared_keys (const guint8  host_part[16],
                                      guint8        out_gwk[32],
                                      guint8        out_gwk_sign[32])
{
  guint8 joined[40];
  gboolean ok = FALSE;
  /* Keep the existing pre-joined GWK and GWK_SIGN PRF inputs. */
  memcpy (joined, "GWK", 3);
  memcpy (joined + 3, host_part, 16);
  if (!validity_tls12_prf (VALIDITY_PAIRING_PASSWORD, 32,
                           (const guint8 *) "", 0, joined, 19, out_gwk, 32))
    goto cleanup;
  memcpy (joined, "GWK_SIGN", 8);
  memcpy (joined + 8, VALIDITY_GWK_SIGN_CONSTANT, 32);
  if (!validity_tls12_prf (out_gwk, 32,
                           (const guint8 *) "", 0, joined, 40, out_gwk_sign, 32))
    goto cleanup;
  ok = TRUE;
cleanup:
  OPENSSL_cleanse (joined, sizeof (joined));
  if (!ok)
    {
      OPENSSL_cleanse (out_gwk, 32);
      OPENSSL_cleanse (out_gwk_sign, 32);
    }
  return ok;
}

/**
 * validity_pairing_derive_osb:
 * @host_part: 16-byte per-device hostPart
 * @tag4_data: TLV tag 4 data from device (encrypted private key blob, opaque)
 * @tag4_len: length of tag4_data
 * @out_osb: (out caller-allocated) 32-byte OSB (Operating System Binding)
 *
 * Derives the OSB blob that gets written to the device's SPI flash
 * partition 1 during pairing. Maps to FUN_180071aa0.
 *
 * The OSB is: PRF(tag4_data, "_OSB_" || AES_output, 32)
 * where AES_output is the encrypted (IV || tag4_data) under the GWK.
 *
 * For simplicity, when tag4_data is NULL (fresh pair without prior
 * encrypted blob), we derive OSB directly from hostPart.
 *
 * Returns: TRUE on success, FALSE on error.
 **/
gboolean
validity_pairing_derive_osb (const guint8  host_part[16],
                              const guint8 *tag4_data,
                              gsize         tag4_len,
                              guint8       *out_osb)
{
  guint8 gwk[32] = {0}, gwk_sign[32] = {0};
  guint8 joined[36];
  gboolean ok = FALSE;
  OPENSSL_cleanse (out_osb, 32);
  if (!validity_pairing_derive_shared_keys (host_part, gwk, gwk_sign))
    goto cleanup;

  /* Preserve the existing simplified OSB inputs, including the four-byte label. */
  memcpy (joined, "_OSB_", 4);
  if (tag4_data != NULL && tag4_len > 0)
    {
      memcpy (joined + 4, gwk_sign, 32);
      ok = validity_tls12_prf (tag4_data, tag4_len, (const guint8 *) "", 0,
                               joined, 36, out_osb, 32);
    }
  else
    {
      memcpy (joined + 4, host_part, 16);
      ok = validity_tls12_prf (gwk, 32, (const guint8 *) "", 0,
                               joined, 20, out_osb, 32);
    }
cleanup:
  OPENSSL_cleanse (gwk, sizeof (gwk));
  OPENSSL_cleanse (gwk_sign, sizeof (gwk_sign));
  OPENSSL_cleanse (joined, sizeof (joined));
  if (!ok) OPENSSL_cleanse (out_osb, 32);
  return ok;
}

/* ===========================================================================
 * SPI flash R/W (Phase 7)
 *
 * Per python-validity's init_flash.py, the device exposes:
 *   - erase_flash (0x3f) — erase a flash partition
 *   - write_flash (0x41) — write N bytes to flash partition P at offset O
 *   - write_fw_signature (0x42) — attach a FW signature to a partition
 *
 * For 0088 the partition IDs are:
 *   1 = cert store          (where the client cert lands)
 *   2 = xpfwext
 *   5 = ???
 *   6 = calibration data
 *   4 = template database
 *
 * Both helpers are gated on session->cipher_active being TRUE.
 * ========================================================================= */

#define VALIDITY_CERT_BLOB_LEN 0xb8

static gchar *
hex_string_full (const guint8 *data,
                 gsize         len)
{
  GString *hex = g_string_sized_new (len * 2 + 1);

  for (gsize i = 0; i < len; i++)
    g_string_append_printf (hex, "%02x", data[i]);

  return g_string_free (hex, FALSE);
}

static void
flash_dry_run_dump (const gchar  *label,
                    const guint8 *frame,
                    gsize         frame_len)
{
  g_autofree gchar *hex = hex_string_full (frame, frame_len);

  fp_info ("VALIDITY0088_FLASH_DRY_RUN %s (%zu B): %s",
           label, frame_len, hex);
}

static gboolean
parse_hex_blob (const gchar  *hex,
                guint8      **out,
                gsize        *out_len,
                GError      **error)
{
  gsize hex_len;
  guint8 *buf;

  if (hex == NULL || hex[0] == '\0')
    {
      *out = NULL;
      *out_len = 0;
      return TRUE;
    }

  hex_len = strlen (hex);
  if ((hex_len % 2) != 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "hex blob must contain an even number of digits");
      return FALSE;
    }

  buf = g_malloc (hex_len / 2);
  for (gsize i = 0; i < hex_len / 2; i++)
    {
      gint hi = g_ascii_xdigit_value (hex[i * 2]);
      gint lo = g_ascii_xdigit_value (hex[i * 2 + 1]);

      if (hi < 0 || lo < 0)
        {
          g_free (buf);
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                       "invalid hex digit at byte %zu", i);
          return FALSE;
        }

      buf[i] = (guint8) ((hi << 4) | lo);
    }

  *out = buf;
  *out_len = hex_len / 2;
  return TRUE;
}

static gboolean
flash_exchange_status (FpDevice     *dev,
                       const gchar  *label,
                       const guint8 *plain,
                       gsize         plain_len,
                       gboolean      allow_nothing_to_commit,
                       GError      **error)
{
  g_autofree guint8 *rsp = NULL;
  gsize rsp_len = 0;
  guint16 status;

  fp_dbg ("%s: send %zu B plaintext opcode 0x%02x",
          label, plain_len, plain_len > 0 ? plain[0] : 0xff);

  if (!validity_exchange_app_plaintext (dev, plain, plain_len,
                                        &rsp, &rsp_len, error))
    return FALSE;

  if (rsp_len < 2)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "%s response too short: %zu B", label, rsp_len);
      return FALSE;
    }

  status = ((guint16) rsp[0]) | ((guint16) rsp[1] << 8);
  if (status == 0x0000 ||
      (allow_nothing_to_commit && status == 0x0491))
    {
      fp_dbg ("%s: status 0x%04x OK", label, status);
      return TRUE;
    }

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
               "%s returned status 0x%04x", label, status);
  return FALSE;
}

gboolean
validity_pairing_flash_write (FpDevice        *dev,
                              ValiditySession *session,
                              guint8           partition_id,
                              guint32          offset,
                              const guint8    *data,
                              gsize            len,
                              GError         **error)
{
  /* Safety default: dry-run unless VALIDITY0088_FLASH_LIVE=1 is explicitly
   * set. This is the defensive-write pattern from the project memory: the
   * live flash write has not been validated end-to-end on a fresh device,
   * and an erroneous 0x41 write to partition 1 could corrupt the cert
   * store on the user's already-paired device. The pre-existing
   * VALIDITY0088_FLASH_DRY_RUN=1 env var is honored too (force dry-run
   * even if LIVE is set), for scripts that already use it. */
  const gchar *live_env    = g_getenv ("VALIDITY0088_FLASH_LIVE");
  const gchar *dry_run_env = g_getenv ("VALIDITY0088_FLASH_DRY_RUN");
  gboolean live_opt_in = (g_strcmp0 (live_env, "1") == 0);
  gboolean force_dry   = (dry_run_env != NULL && g_strcmp0 (dry_run_env, "0") != 0);
  gboolean dry_run     = !live_opt_in || force_dry;
  g_autofree guint8 *erase_cmd = NULL;
  g_autofree guint8 *write_cmd = NULL;
  g_autofree guint8 *sign_cmd = NULL;
  g_autofree guint8 *cleanup_cmd = NULL;
  g_autofree guint8 *signature = NULL;
  gsize erase_len = 0;
  gsize write_len = 0;
  gsize sign_len = 0;
  gsize cleanup_len = 0;
  gsize signature_len = 0;

  if (!dry_run && (session == NULL || !session->cipher_active))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED,
                           "flash write requires encrypted session "
                           "(complete TLS handshake first)");
      return FALSE;
    }

  if (len > 0 && data == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "flash write payload is NULL");
      return FALSE;
    }

  if (len > G_MAXUINT32)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   "flash write payload too large: %zu B", len);
      return FALSE;
    }

  if (!parse_hex_blob (g_getenv ("VALIDITY0088_FLASH_SIGNATURE_HEX"),
                       &signature, &signature_len, error))
    return FALSE;

  if (signature_len > G_MAXUINT16)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   "flash signature too large: %zu B", signature_len);
      return FALSE;
    }

  erase_cmd = validity_build_flash_erase_command (partition_id, &erase_len);
  write_cmd = validity_build_flash_write_command (partition_id, offset,
                                                  data, len, &write_len);
  sign_cmd = validity_build_flash_sign_command (partition_id, signature,
                                                signature_len, &sign_len);
  cleanup_cmd = validity_build_enroll_session_command (&cleanup_len);

  if (erase_cmd == NULL || write_cmd == NULL || sign_cmd == NULL ||
      cleanup_cmd == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "failed to build flash command frame");
      return FALSE;
    }

  if (dry_run)
    {
      fp_info ("flash write: DRY-RUN (set VALIDITY0088_FLASH_LIVE=1 to send "
               "real frames; this is the project's safety default until the "
               "live flash path is validated on a fresh device)");
      flash_dry_run_dump ("erase-0x3f", erase_cmd, erase_len);
      flash_dry_run_dump ("write-0x41", write_cmd, write_len);
      flash_dry_run_dump ("sign-0x42", sign_cmd, sign_len);
      flash_dry_run_dump ("cleanup-0x1a", cleanup_cmd, cleanup_len);
      return TRUE;
    }

  if (!flash_exchange_status (dev, "flash-erase-0x3f",
                              erase_cmd, erase_len, FALSE, error))
    return FALSE;
  if (!flash_exchange_status (dev, "flash-cleanup-after-erase-0x1a",
                              cleanup_cmd, cleanup_len, TRUE, error))
    return FALSE;
  if (!flash_exchange_status (dev, "flash-write-0x41",
                              write_cmd, write_len, FALSE, error))
    return FALSE;
  if (!flash_exchange_status (dev, "flash-cleanup-after-write-0x1a",
                              cleanup_cmd, cleanup_len, TRUE, error))
    return FALSE;

  if (signature_len == 0)
    {
      fp_dbg ("flash-sign-0x42 skipped: no VALIDITY0088_FLASH_SIGNATURE_HEX; "
              "python-validity does not sign partition-1 TLS-flash writes");
      return TRUE;
    }

  return flash_exchange_status (dev, "flash-sign-0x42",
                                sign_cmd, sign_len, FALSE, error);
}

/* ===========================================================================
 * Cert trailer persistence (cache for replay on subsequent handshakes)
 *
 * The device issues a 0xb8-byte certificate blob via opcode 0x4f during
 * initial pairing. The 32-byte trailer at offset 0x98 within that blob
 * must be cached host-side and replayed in every subsequent TLS handshake
 * client Certificate body.
 *
 * We store the FULL 0xb8-byte blob as-is, since the handshake code needs
 * the whole thing (EC X/Y + padding + trailer), not just the trailer bytes.
 * ========================================================================= */

static gchar *
cert_blob_path (void)
{
  g_autofree gchar *dir = validity_pairing_get_storage_dir ();
  return g_build_filename (dir, "cert-blob", NULL);
}

gboolean
validity_pairing_load_cert_blob (guint8  out[VALIDITY_CERT_BLOB_LEN],
                                  GError **error)
{
  g_autofree gchar *path = cert_blob_path ();
  g_autofree gchar *contents = NULL;
  gsize len = 0;

  if (!g_file_get_contents (path, &contents, &len, error))
    return FALSE;

  if (len != VALIDITY_CERT_BLOB_LEN)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "%s: expected %d B, got %zu", path,
                   VALIDITY_CERT_BLOB_LEN, len);
      return FALSE;
    }

  memcpy (out, contents, VALIDITY_CERT_BLOB_LEN);
  return TRUE;
}

#endif /* VALIDITY0088_RESEARCH */

/* Ambient path resolution is an adapter; it never provisions or repairs. */
gboolean
validity_pairing_snapshot_load (ValidityPairingSnapshot **out_snapshot,
                                GError **error)
{
  g_return_val_if_fail (out_snapshot != NULL, FALSE);
  *out_snapshot = NULL;
  g_autofree gchar *dir = validity_pairing_get_storage_dir ();
  int fd = open (dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0)
    {
      int err = errno;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (err),
                   "open cached store: %s", g_strerror (err));
      return FALSE;
    }
  gboolean ok = validity_pairing_snapshot_load_at (fd, out_snapshot, error);
  if (close (fd) != 0 && ok)
    {
      int err = errno;
      validity_pairing_snapshot_free (*out_snapshot);
      *out_snapshot = NULL;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (err),
                   "close cached store: %s", g_strerror (err));
      return FALSE;
    }
  return ok;
}
