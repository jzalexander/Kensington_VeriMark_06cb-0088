/*
 * validity-crypto.c — modified-TLS-1.2 crypto primitives.
 *
 * Uses OpenSSL EVP API. To swap for GnuTLS / libgcrypt, replace the
 * helpers below; the public API (validity.h) stays the same.
 *
 * The Python reference at handoff/python/verimark_proto.py implements
 * the same algorithms; cross-check there if behavior diverges.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#define FP_COMPONENT "validity"

#include "drivers_api.h"
#include "validity.h"

#include <openssl/aes.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

void
validity_session_clear (ValiditySession *session)
{
  if (session == NULL)
    return;

  if (session->handshake_hash_ctx != NULL)
    EVP_MD_CTX_free ((EVP_MD_CTX *) session->handshake_hash_ctx);
  session->handshake_hash_ctx = NULL;
  validity_session_clear_fresh_pair (session);
  OPENSSL_cleanse (session, sizeof (*session));
}

EVP_PKEY *
validity_ec_keypair_from_scalar (
    const guint8 scalar_be[VALIDITY_ECC_COORD_LEN],
    GError **error)
{
  EVP_PKEY *pkey = NULL;
  EVP_PKEY_CTX *ctx = NULL;
  BIGNUM *priv_bn = NULL;
  EC_GROUP *group = NULL;
  EC_POINT *pub_pt = NULL;
  BN_CTX *bn_ctx = NULL;
  guint8 priv_native[VALIDITY_ECC_COORD_LEN] = {0};
  guint8 pub_oct[1 + (2 * VALIDITY_ECC_COORD_LEN)] = {0};
  gsize pub_oct_len;
  OSSL_PARAM params[4] = {0};

  priv_bn = BN_bin2bn (scalar_be, VALIDITY_ECC_COORD_LEN, NULL);
  if (priv_bn == NULL
      || BN_bn2nativepad (priv_bn, priv_native,
                          VALIDITY_ECC_COORD_LEN) != VALIDITY_ECC_COORD_LEN)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "failed to import P-256 private scalar");
      goto cleanup;
    }

  group = EC_GROUP_new_by_curve_name (NID_X9_62_prime256v1);
  pub_pt = group != NULL ? EC_POINT_new (group) : NULL;
  bn_ctx = BN_CTX_new ();
  if (group == NULL || pub_pt == NULL || bn_ctx == NULL
      || EC_POINT_mul (group, pub_pt, priv_bn, NULL, NULL, bn_ctx) != 1)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "failed to derive P-256 public point");
      goto cleanup;
    }

  pub_oct_len = EC_POINT_point2oct (
      group, pub_pt, POINT_CONVERSION_UNCOMPRESSED,
      pub_oct, sizeof (pub_oct), bn_ctx);
  if (pub_oct_len != sizeof (pub_oct))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "failed to encode P-256 public point");
      goto cleanup;
    }

  ctx = EVP_PKEY_CTX_new_from_name (NULL, "EC", NULL);
  if (ctx == NULL || EVP_PKEY_fromdata_init (ctx) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "failed to initialize OpenSSL P-256 import");
      goto cleanup;
    }

  params[0] = OSSL_PARAM_construct_utf8_string (
      OSSL_PKEY_PARAM_GROUP_NAME, (char *) "prime256v1", 0);
  params[1] = OSSL_PARAM_construct_BN (
      OSSL_PKEY_PARAM_PRIV_KEY, priv_native, sizeof (priv_native));
  params[2] = OSSL_PARAM_construct_octet_string (
      OSSL_PKEY_PARAM_PUB_KEY, pub_oct, pub_oct_len);
  params[3] = OSSL_PARAM_construct_end ();
  if (EVP_PKEY_fromdata (ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "failed to import complete P-256 keypair");
      pkey = NULL;
    }

cleanup:
  BN_clear_free (priv_bn);
  EVP_PKEY_CTX_free (ctx);
  EC_POINT_free (pub_pt);
  EC_GROUP_free (group);
  BN_CTX_free (bn_ctx);
  OPENSSL_cleanse (priv_native, sizeof (priv_native));
  return pkey;
}

/* ===========================================================================
 * TLS 1.2 PRF (RFC 5246 §5)
 * ========================================================================= */

static gboolean
hmac_sha256 (const guint8 *key,  gsize key_len,
             const guint8 *data, gsize data_len,
             guint8 out[VALIDITY_MAC_OUTPUT_LEN])
{
  unsigned int out_len = 0;
  if (key_len <= G_MAXINT
      && HMAC (EVP_sha256 (), key, (int) key_len, data, data_len, out, &out_len)
      && out_len == VALIDITY_MAC_OUTPUT_LEN)
    return TRUE;
  OPENSSL_cleanse (out, VALIDITY_MAC_OUTPUT_LEN);
  return FALSE;
}

/* P_SHA256 (RFC 5246 §5) — feed-forward HMAC chain. */
static gboolean
p_sha256 (const guint8 *secret, gsize secret_len,
          const guint8 *seed,   gsize seed_len,
          guint8       *out,    gsize out_len)
{
  guint8 A[VALIDITY_MAC_OUTPUT_LEN] = {0};
  guint8 block[VALIDITY_MAC_OUTPUT_LEN] = {0};
  gsize written = 0;
  gsize input_len = VALIDITY_MAC_OUTPUT_LEN + seed_len;
  guint8 *input = g_malloc (input_len);
  gboolean ok = FALSE;

  if (!hmac_sha256 (secret, secret_len, seed, seed_len, A))
    goto cleanup;
  while (written < out_len)
    {
      memcpy (input, A, sizeof (A));
      memcpy (input + sizeof (A), seed, seed_len);
      if (!hmac_sha256 (secret, secret_len, input, input_len, block))
        goto cleanup;
      gsize chunk = MIN (sizeof (block), out_len - written);
      memcpy (out + written, block, chunk);
      written += chunk;
      if (written < out_len
          && !hmac_sha256 (secret, secret_len, A, sizeof (A), A))
        goto cleanup;
    }
  ok = TRUE;
cleanup:
  OPENSSL_cleanse (A, sizeof (A));
  OPENSSL_cleanse (block, sizeof (block));
  OPENSSL_cleanse (input, input_len);
  g_free (input);
  if (!ok)
    OPENSSL_cleanse (out, out_len);
  return ok;
}

gboolean
validity_tls12_prf (const guint8 *secret, gsize secret_len,
                    const guint8 *label,  gsize label_len,
                    const guint8 *seed,   gsize seed_len,
                    guint8       *out,    gsize out_len)
{
  OPENSSL_cleanse (out, out_len);
  if (secret_len > G_MAXINT || label_len > G_MAXSIZE - VALIDITY_MAC_OUTPUT_LEN
      || seed_len > G_MAXSIZE - VALIDITY_MAC_OUTPUT_LEN - label_len)
    return FALSE;
  /* PRF(secret, label, seed) = P_SHA256(secret, label || seed). */
  gsize joined_len = label_len + seed_len;
  guint8 *joined = g_malloc (MAX (joined_len, 1));
  if (label_len) memcpy (joined, label, label_len);
  if (seed_len) memcpy (joined + label_len, seed, seed_len);
  gboolean ok = p_sha256 (secret, secret_len, joined, joined_len, out, out_len);
  OPENSSL_cleanse (joined, joined_len);
  g_free (joined);
  return ok;
}

/* ===========================================================================
 * Session-key derivation
 *
 * The 0088 driver uses client_random || server_random as the seed for
 * BOTH master_secret and key_block. RFC 5246 §6.3 specifies
 * server_random || client_random for key_block — this driver deviates.
 * ========================================================================= */

gboolean
validity_derive_session_keys (ValiditySession *session,
                              const guint8    *pre_master_secret,
                              gsize            pre_master_secret_len)
{
  guint8 seed[64];
  guint8 master_secret[VALIDITY_MASTER_SECRET_LEN] = {0};
  guint8 key_block[VALIDITY_KEY_BLOCK_LEN] = {0};
  gboolean ok = FALSE;
  memcpy (seed,      session->client_random, 32);
  memcpy (seed + 32, session->server_random, 32);

  /* Both derivations deliberately use c_random || s_random on 0088. */
  if (!validity_tls12_prf (pre_master_secret, pre_master_secret_len,
                           (const guint8 *) "master secret", 13,
                           seed, sizeof (seed), master_secret, sizeof (master_secret))
      || !validity_tls12_prf (master_secret, sizeof (master_secret),
                              (const guint8 *) "key expansion", 13,
                              seed, sizeof (seed), key_block, sizeof (key_block)))
    goto cleanup;

  memcpy (session->master_secret, master_secret, sizeof (master_secret));
  memcpy (session->client_write_mac_key, key_block,            32);
  memcpy (session->server_write_mac_key, key_block + 32,       32);
  memcpy (session->client_write_key,     key_block + 64,       32);
  memcpy (session->server_write_key,     key_block + 96,       32);
  ok = TRUE;
cleanup:
  OPENSSL_cleanse (seed, sizeof (seed));
  OPENSSL_cleanse (master_secret, sizeof (master_secret));
  OPENSSL_cleanse (key_block, sizeof (key_block));
  return ok;
}

/* ===========================================================================
 * TLS-1.2 record encryption (AES-256-CBC + HMAC-SHA-256 + explicit IV)
 * ========================================================================= */

/* MAC input — Synaptics deviation from RFC 5246 §6.2.3.1.
 *
 * Standard RFC:
 *   seq_num (8 BE) || content_type || version (2 BE) || frag_len (2 BE) || fragment
 *
 * Synaptics / python-validity:
 *   content_type || version (2 BE) || frag_len (2 BE) || fragment
 *
 * No sequence number is included.
 */
static gboolean
compute_record_mac (const guint8 *mac_key,
                    guint8        content_type,
                    const guint8 *fragment,
                    guint16       fragment_len,
                    guint8        out[32])
{
  gsize  input_len = 1 + 2 + 2 + fragment_len;
  guint8 *input = g_malloc (input_len);
  guint8 *p = input;

  *p++ = content_type;
  *p++ = (VALIDITY_TLS_VERSION >> 8) & 0xff;
  *p++ = VALIDITY_TLS_VERSION & 0xff;
  *p++ = (fragment_len >> 8) & 0xff;
  *p++ = fragment_len & 0xff;
  if (fragment_len) memcpy (p, fragment, fragment_len);

  gboolean ok = hmac_sha256 (mac_key, VALIDITY_MAC_KEY_LEN, input, input_len, out);
  OPENSSL_cleanse (input, input_len);
  g_free (input);
  return ok;
}

guint8 *
validity_encrypt_record (ValiditySession *session,
                         guint8           content_type,
                         const guint8    *plaintext,
                         gsize            plaintext_len,
                         gsize           *out_len)
{
  guint8 iv[VALIDITY_AES_BLOCK_SIZE] = {0};
  guint8 mac[VALIDITY_MAC_OUTPUT_LEN] = {0};
  EVP_CIPHER_CTX *ctx = NULL;
  guint8 *body = NULL, *ciphertext = NULL, *record = NULL;
  gsize body_len = 0;
  int outl = 0, total = 0;

  *out_len = 0;
  if (plaintext_len > G_MAXUINT16)
    goto cleanup;
  /* Include explicit IV, MAC and at least one CBC padding byte in the bound. */
  gsize to_pad = plaintext_len + VALIDITY_MAC_OUTPUT_LEN;
  gsize pad_len = (VALIDITY_AES_BLOCK_SIZE - (to_pad + 1) % VALIDITY_AES_BLOCK_SIZE) % VALIDITY_AES_BLOCK_SIZE;
  body_len = to_pad + pad_len + 1;
  if (VALIDITY_AES_BLOCK_SIZE + body_len > G_MAXUINT16
      || !compute_record_mac (session->client_write_mac_key,
                               content_type, plaintext, (guint16) plaintext_len, mac))
    goto cleanup;

  body = g_malloc (body_len);
  if (plaintext_len) memcpy (body, plaintext, plaintext_len);
  memcpy (body + plaintext_len, mac, sizeof (mac));
  memset (body + to_pad, pad_len, pad_len + 1);
  if (RAND_bytes (iv, sizeof (iv)) != 1)
    goto cleanup;

  ctx = EVP_CIPHER_CTX_new ();
  ciphertext = g_malloc (body_len + VALIDITY_AES_BLOCK_SIZE);
  if (ctx == NULL
      || EVP_EncryptInit_ex (ctx, EVP_aes_256_cbc (), NULL, session->client_write_key, iv) != 1
      || EVP_CIPHER_CTX_set_padding (ctx, 0) != 1
      || EVP_EncryptUpdate (ctx, ciphertext, &outl, body, (int) body_len) != 1)
    goto cleanup;
  total = outl;
  if (EVP_EncryptFinal_ex (ctx, ciphertext + total, &outl) != 1
      || (gsize) (total + outl) != body_len)
    goto cleanup;

  gsize record_len = 5 + VALIDITY_AES_BLOCK_SIZE + body_len;
  guint16 fragment_size = VALIDITY_AES_BLOCK_SIZE + body_len;
  record = g_malloc (record_len);
  record[0] = content_type;
  record[1] = (VALIDITY_TLS_VERSION >> 8) & 0xff;
  record[2] = VALIDITY_TLS_VERSION & 0xff;
  record[3] = (fragment_size >> 8) & 0xff;
  record[4] = fragment_size & 0xff;
  memcpy (record + 5, iv, sizeof (iv));
  memcpy (record + 5 + sizeof (iv), ciphertext, body_len);
  *out_len = record_len;
cleanup:
  EVP_CIPHER_CTX_free (ctx);
  if (body) OPENSSL_cleanse (body, body_len);
  g_free (body);
  g_free (ciphertext);
  OPENSSL_cleanse (mac, sizeof (mac));
  OPENSSL_cleanse (iv, sizeof (iv));
  return record;
}

guint8 *
validity_decrypt_record (ValiditySession *session,
                         guint8           content_type,
                         const guint8    *record_body,
                         gsize            record_body_len,
                         gsize           *out_len)
{
  EVP_CIPHER_CTX *ctx = NULL;
  guint8 mac_check[VALIDITY_MAC_OUTPUT_LEN] = {0};
  guint8 *body = NULL, *plaintext = NULL;
  gsize ciphertext_len = 0;
  int outl = 0, total = 0;

  *out_len = 0;
  if (record_body_len < 2 * VALIDITY_AES_BLOCK_SIZE || record_body_len > G_MAXUINT16)
    goto cleanup;
  const guint8 *iv = record_body;
  const guint8 *ciphertext = record_body + VALIDITY_AES_BLOCK_SIZE;
  ciphertext_len = record_body_len - VALIDITY_AES_BLOCK_SIZE;
  if (ciphertext_len % VALIDITY_AES_BLOCK_SIZE)
    goto cleanup;

  ctx = EVP_CIPHER_CTX_new ();
  body = g_malloc (ciphertext_len + VALIDITY_AES_BLOCK_SIZE);
  if (ctx == NULL
      || EVP_DecryptInit_ex (ctx, EVP_aes_256_cbc (), NULL, session->server_write_key, iv) != 1
      || EVP_CIPHER_CTX_set_padding (ctx, 0) != 1
      || EVP_DecryptUpdate (ctx, body, &outl, ciphertext, (int) ciphertext_len) != 1)
    goto cleanup;
  total = outl;
  if (EVP_DecryptFinal_ex (ctx, body + total, &outl) != 1
      || (gsize) (total + outl) != ciphertext_len)
    goto cleanup;

  guint8 pad_len = body[ciphertext_len - 1];
  if ((gsize) pad_len + 1 > ciphertext_len)
    goto cleanup;
  for (gsize i = 0; i <= pad_len; ++i)
    if (body[ciphertext_len - 1 - i] != pad_len)
      goto cleanup;
  gsize unpadded_len = ciphertext_len - (pad_len + 1);
  if (unpadded_len < VALIDITY_MAC_OUTPUT_LEN)
    goto cleanup;
  gsize plaintext_len = unpadded_len - VALIDITY_MAC_OUTPUT_LEN;
  if (!compute_record_mac (session->server_write_mac_key,
                            content_type, body, (guint16) plaintext_len, mac_check)
      || CRYPTO_memcmp (mac_check, body + plaintext_len, sizeof (mac_check)) != 0)
    goto cleanup;

  plaintext = g_malloc (MAX (plaintext_len, 1));
  memcpy (plaintext, body, plaintext_len);
  *out_len = plaintext_len;
cleanup:
  EVP_CIPHER_CTX_free (ctx);
  if (body) OPENSSL_cleanse (body, ciphertext_len + VALIDITY_AES_BLOCK_SIZE);
  g_free (body);
  OPENSSL_cleanse (mac_check, sizeof (mac_check));
  return plaintext;
}

/* ===========================================================================
 * ECDH on NIST P-256
 * ========================================================================= */

gboolean
validity_generate_ephemeral_keypair (ValiditySession *session)
{
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *pkey = NULL;
  BIGNUM *priv = NULL;
  guint8 pub[65];
  guint8 scalar[32] = {0};
  gsize pub_len = sizeof (pub);
  gboolean ok = FALSE;

  ctx = EVP_PKEY_CTX_new_from_name (NULL, "EC", NULL);
  if (ctx == NULL ||
      EVP_PKEY_keygen_init (ctx) <= 0 ||
      EVP_PKEY_CTX_set_group_name (ctx, "prime256v1") <= 0 ||
      EVP_PKEY_keygen (ctx, &pkey) <= 0)
    {
      fp_dbg ("ephemeral keygen failed: %s",
              ERR_error_string (ERR_get_error (), NULL));
      goto cleanup;
    }

  if (EVP_PKEY_get_bn_param (pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv) != 1 ||
      EVP_PKEY_get_octet_string_param (pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                       pub, sizeof (pub), &pub_len) != 1 ||
      pub_len != sizeof (pub) || pub[0] != 0x04)
    {
      fp_dbg ("ephemeral key export failed: %s",
              ERR_error_string (ERR_get_error (), NULL));
      goto cleanup;
    }

  if (BN_bn2binpad (priv, scalar, sizeof (scalar)) != 32)
    goto cleanup;

  memcpy (session->ephemeral_priv, scalar, sizeof (scalar));
  memcpy (session->ephemeral_pub_x, pub + 1, 32);
  memcpy (session->ephemeral_pub_y, pub + 33, 32);
  ok = TRUE;

cleanup:
  OPENSSL_cleanse (scalar, sizeof (scalar));
  BN_clear_free (priv);
  EVP_PKEY_free (pkey);
  EVP_PKEY_CTX_free (ctx);
  return ok;
}

/* ECDH on P-256 via OpenSSL 3 EVP_PKEY API.
 * Takes our 32-byte private scalar (big-endian) and the peer's
 * uncompressed P-256 point as X, Y (big-endian 32 bytes each).
 * Returns 32-byte shared secret (caller g_free's), or NULL on error. */
guint8 *
validity_ecdh_p256 (const guint8 *our_priv,
                    const guint8 *peer_pub_x,
                    const guint8 *peer_pub_y,
                    gsize        *out_len)
{
  EVP_PKEY *our_key = NULL;
  EVP_PKEY *peer_key = NULL;
  EVP_PKEY_CTX *derive_ctx = NULL;
  guint8 *shared = NULL;
  OSSL_PARAM params[3] = {0};
  BIGNUM *priv_bn = NULL;
  guint8 peer_uncompressed[65];
  unsigned char priv_native[32] = {0};

  *out_len = 0;

  /* Build our private key from raw scalar via EVP_PKEY_fromdata. */
  EVP_PKEY_CTX *priv_ctx = EVP_PKEY_CTX_new_from_name (NULL, "EC", NULL);
  if (priv_ctx == NULL || EVP_PKEY_fromdata_init (priv_ctx) <= 0)
    {
      fp_dbg ("ECDH: EVP_PKEY_CTX_new_from_name(EC) failed: %s",
              ERR_error_string (ERR_get_error (), NULL));
      goto cleanup;
    }
  priv_bn = BN_bin2bn (our_priv, 32, NULL);
  if (!priv_bn) { fp_dbg ("ECDH: BN_bin2bn(priv) failed"); goto cleanup; }
  params[0] = OSSL_PARAM_construct_utf8_string (
      OSSL_PKEY_PARAM_GROUP_NAME, (char *) "prime256v1", 0);
  params[1] = OSSL_PARAM_construct_BN (
      OSSL_PKEY_PARAM_PRIV_KEY, (unsigned char *) our_priv, 32);
  /* OSSL_PARAM_construct_BN expects native-endian; convert via BN. */
  if (BN_bn2nativepad (priv_bn, priv_native, 32) != 32)
    { fp_dbg ("ECDH: BN_bn2nativepad failed"); goto cleanup; }
  params[1] = OSSL_PARAM_construct_BN (
      OSSL_PKEY_PARAM_PRIV_KEY, priv_native, 32);
  params[2] = OSSL_PARAM_construct_end ();
  if (EVP_PKEY_fromdata (priv_ctx, &our_key, EVP_PKEY_KEYPAIR, params) <= 0)
    {
      fp_dbg ("ECDH: EVP_PKEY_fromdata(priv) failed: %s",
              ERR_error_string (ERR_get_error (), NULL));
      goto cleanup;
    }

  /* Build the peer's public key — uncompressed encoding: 0x04 || X || Y. */
  peer_uncompressed[0] = 0x04;
  memcpy (peer_uncompressed + 1,  peer_pub_x, 32);
  memcpy (peer_uncompressed + 33, peer_pub_y, 32);
  EVP_PKEY_CTX *pub_ctx = EVP_PKEY_CTX_new_from_name (NULL, "EC", NULL);
  OSSL_PARAM pub_params[3];
  pub_params[0] = OSSL_PARAM_construct_utf8_string (
      OSSL_PKEY_PARAM_GROUP_NAME, (char *) "prime256v1", 0);
  pub_params[1] = OSSL_PARAM_construct_octet_string (
      OSSL_PKEY_PARAM_PUB_KEY, peer_uncompressed, 65);
  pub_params[2] = OSSL_PARAM_construct_end ();
  if (pub_ctx == NULL || EVP_PKEY_fromdata_init (pub_ctx) <= 0
      || EVP_PKEY_fromdata (pub_ctx, &peer_key,
                            EVP_PKEY_PUBLIC_KEY, pub_params) <= 0)
    {
      fp_dbg ("ECDH: EVP_PKEY_fromdata(pub) failed: %s",
              ERR_error_string (ERR_get_error (), NULL));
      EVP_PKEY_CTX_free (pub_ctx);
      goto cleanup;
    }
  EVP_PKEY_CTX_free (pub_ctx);

  /* Derive shared secret. */
  derive_ctx = EVP_PKEY_CTX_new (our_key, NULL);
  if (derive_ctx == NULL
      || EVP_PKEY_derive_init (derive_ctx) <= 0
      || EVP_PKEY_derive_set_peer (derive_ctx, peer_key) <= 0)
    {
      fp_dbg ("ECDH: derive_init/set_peer failed: %s",
              ERR_error_string (ERR_get_error (), NULL));
      goto cleanup;
    }
  size_t sec_len = 32;
  shared = g_malloc (32);
  if (EVP_PKEY_derive (derive_ctx, shared, &sec_len) <= 0 || sec_len != 32)
    {
      fp_dbg ("ECDH: EVP_PKEY_derive failed (len=%zu): %s",
              sec_len, ERR_error_string (ERR_get_error (), NULL));
      OPENSSL_cleanse (shared, 32);
      g_free (shared);
      shared = NULL;
      goto cleanup;
    }
  *out_len = 32;

cleanup:
  OPENSSL_cleanse (priv_native, sizeof (priv_native));
  BN_clear_free (priv_bn);
  if (our_key) EVP_PKEY_free (our_key);
  if (peer_key) EVP_PKEY_free (peer_key);
  if (derive_ctx) EVP_PKEY_CTX_free (derive_ctx);
  if (priv_ctx) EVP_PKEY_CTX_free (priv_ctx);
  return shared;
}

/* ===========================================================================
 * Handshake-message running hash (for Finished verify_data)
 * ========================================================================= */

gboolean
validity_handshake_hash_init (ValiditySession *session)
{
  EVP_MD_CTX_free ((EVP_MD_CTX *) session->handshake_hash_ctx);
  session->handshake_hash_ctx = NULL;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new ();
  if (ctx == NULL || EVP_DigestInit_ex (ctx, EVP_sha256 (), NULL) != 1)
    {
      EVP_MD_CTX_free (ctx);
      return FALSE;
    }
  session->handshake_hash_ctx = ctx;
  return TRUE;
}

gboolean
validity_handshake_hash_update (ValiditySession *session,
                                const guint8 *data,
                                gsize         len)
{
  if (session->handshake_hash_ctx == NULL)
    return FALSE;
  if (EVP_DigestUpdate ((EVP_MD_CTX *) session->handshake_hash_ctx, data, len) != 1)
    {
      /* A failed update may have mutated native state: invalidate the transcript. */
      EVP_MD_CTX_free ((EVP_MD_CTX *) session->handshake_hash_ctx);
      session->handshake_hash_ctx = NULL;
      return FALSE;
    }
  return TRUE;
}

gboolean
validity_handshake_hash_finish (ValiditySession *session, guint8 out[32])
{
  unsigned int outl = 0;
  EVP_MD_CTX *snap = NULL;
  gboolean ok = FALSE;
  OPENSSL_cleanse (out, 32);
  if (session->handshake_hash_ctx == NULL)
    return FALSE;
  /* Snapshot only: even a failed finish leaves the running transcript usable. */
  snap = EVP_MD_CTX_new ();
  if (snap != NULL
      && EVP_MD_CTX_copy_ex (snap, (EVP_MD_CTX *) session->handshake_hash_ctx) == 1
      && EVP_DigestFinal_ex (snap, out, &outl) == 1 && outl == 32)
    ok = TRUE;
  EVP_MD_CTX_free (snap);
  if (!ok) OPENSSL_cleanse (out, 32);
  return ok;
}
