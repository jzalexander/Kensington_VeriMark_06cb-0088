/*
 * validity-handshake.c — Mutual TLS-1.2 handshake state machine
 * for Kensington VeriMark (06CB:0088).
 *
 * Ported from python-validity's validitysensor/tls.py for the sibling
 * 06CB:009A; adapted to 0088 specifics:
 *
 *   - Device ECDH pubkey is the per-device session-cached pairing key
 *     (extracted at fresh-pair time from the 0x50 response), NOT the
 *     pinned attestation root key.
 *   - The host client Certificate is the 192-byte cached TLV tag 3 blob;
 *     the 32-B trailer is issued by the device during initial pair and
 *     replayed verbatim here.
 *   - CertificateVerify body is a bare DER ECDSA-Sig-Value, NO
 *     SignatureAndHashAlgorithm prefix, NO 2-byte length.
 *   - MAC over records uses Synaptics no-seq-num format
 *     (already handled by validity_encrypt_record / validity_decrypt_record).
 *
 * Wire-level flow (single USB exchange per direction):
 *
 *   Out  #1: 44 00 00 00 || TLSRecord(handshake, ClientHello)
 *   In   #1: TLSRecord(handshake, ServerHello||CertReq||SrvHelloDone)
 *   Out  #2: 44 00 00 00
 *            || TLSRecord(handshake, ClientCert||CKE||CertVerify)
 *            || TLSRecord(change_cipher_spec, 0x01)
 *            || TLSRecord(handshake, Finished)              [ENCRYPTED]
 *   In   #2: TLSRecord(change_cipher_spec, 0x01)
 *            || TLSRecord(handshake, Finished)              [ENCRYPTED]
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#define FP_COMPONENT "validity"

#include "drivers_api.h"
#include "validity.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

/* ===========================================================================
 * Wire framing helpers
 * ========================================================================= */

#define HS_HEADER_LEN     4       /* type(1) + length(3) */
#define RECORD_HEADER_LEN 5       /* type(1) + version(2) + length(2) */

/* Wrap one or more handshake-message bodies into a TLS handshake record.
 * `messages` is the concatenated handshake bytes (each starting with the
 * 4-byte handshake header). Returns malloc'd buffer; caller frees. */
static guint8 *
wrap_handshake_record (const guint8 *messages, gsize messages_len,
                       gsize        *out_len)
{
  *out_len = RECORD_HEADER_LEN + messages_len;
  guint8 *out = g_malloc (*out_len);
  out[0] = VALIDITY_CT_HANDSHAKE;
  out[1] = 0x03;
  out[2] = 0x03;
  out[3] = (guint8) (messages_len >> 8);
  out[4] = (guint8) (messages_len & 0xff);
  memcpy (out + RECORD_HEADER_LEN, messages, messages_len);
  return out;
}

/* Prepend the 4-byte handshake header to a body. */
static guint8 *
wrap_handshake_message (guint8 hs_type, const guint8 *body, gsize body_len,
                       gsize *out_len)
{
  *out_len = HS_HEADER_LEN + body_len;
  guint8 *out = g_malloc (*out_len);
  out[0] = hs_type;
  out[1] = (guint8) (body_len >> 16);
  out[2] = (guint8) ((body_len >> 8) & 0xff);
  out[3] = (guint8) (body_len & 0xff);
  memcpy (out + HS_HEADER_LEN, body, body_len);
  return out;
}

/* ===========================================================================
 * Incoming handshake-message parsers (mirror Python's parse_* functions)
 * ========================================================================= */

static gboolean
parse_server_hello (const guint8 *body, gsize body_len,
                    guint8        server_random_out[32],
                    guint16      *cipher_suite_out,
                    GError      **error)
{
  if (body_len < 38)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "ServerHello body too short: %zu B", body_len);
      return FALSE;
    }
  guint16 version = (body[0] << 8) | body[1];
  if (version != VALIDITY_TLS_VERSION)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "ServerHello version 0x%04x != TLS 1.2", version);
      return FALSE;
    }
  memcpy (server_random_out, body + 2, 32);
  guint8 sid_len = body[34];
  gsize off = 35 + sid_len;
  if (off + 3 > body_len)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "ServerHello truncated at cipher_suite/compression");
      return FALSE;
    }
  *cipher_suite_out = (body[off] << 8) | body[off + 1];
  if (body[off + 2] != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "ServerHello selected compression 0x%02x (only null=0 supported)",
                   body[off + 2]);
      return FALSE;
    }
  return TRUE;
}

/* Free any fresh-pair material attached to a session. Safe to call on a
 * session that never received fresh-pair tags (everything stays NULL). */
void
validity_session_clear_fresh_pair (ValiditySession *session)
{
  if (session == NULL)
    return;
  g_clear_pointer (&session->fresh_pair_cert_body, g_free);
  session->fresh_pair_cert_body_len = 0;
  if (session->fresh_pair_rsa_blob != NULL)
    OPENSSL_clear_free (session->fresh_pair_rsa_blob,
                        session->fresh_pair_rsa_blob_len);
  session->fresh_pair_rsa_blob = NULL;
  session->fresh_pair_rsa_blob_len = 0;
  if (session->fresh_pair_rsa_key != NULL)
    {
      EVP_PKEY_free ((EVP_PKEY *) session->fresh_pair_rsa_key);
      session->fresh_pair_rsa_key = NULL;
    }
}

#ifdef VALIDITY0088_RESEARCH
/* ===========================================================================
 * Synaptics TLV envelope walker (§"TLV decoder")
 *
 * Each TLV record in the server's Certificate handshake message body:
 *   +0x00..0x01  int16 LE   tag       (-1 / 0xFFFF = end-of-list sentinel)
 *   +0x02..0x03  uint16 LE  length    (length of the value payload)
 *   +0x04..0x23  20 bytes   header    (undecoded metadata)
 *   +0x24..      length B   value payload
 * Each record's total size on the wire is 36 + length.
 *
 * The walker scans for the first record whose tag matches `target_tag`.
 * On match, *out_ptr is set to a pointer INSIDE `body` (caller copies if
 * needed) and *out_len is the value length. Returns FALSE if not found.
 * Malformed/truncated records terminate the walk; not found is a soft
 * failure (no GError set).
 * ========================================================================= */

#define SYNAPTICS_TLV_HEADER_LEN  0x24    /* tag+len(4) + 20 metadata */
#define SYNAPTICS_TLV_END_TAG     0xFFFF

static gboolean
synaptics_tlv_find (const guint8 *body, gsize body_len,
                    guint16       target_tag,
                    const guint8 **out_ptr,
                    gsize        *out_len)
{
  gsize off = 0;
  while (off + SYNAPTICS_TLV_HEADER_LEN <= body_len)
    {
      guint16 tag = (guint16) body[off] | ((guint16) body[off + 1] << 8);
      guint16 len = (guint16) body[off + 2] | ((guint16) body[off + 3] << 8);
      if (tag == SYNAPTICS_TLV_END_TAG)
        return FALSE;
      gsize record_end = off + SYNAPTICS_TLV_HEADER_LEN + len;
      if (record_end > body_len)
        return FALSE;
      if (tag == target_tag)
        {
          *out_ptr = body + off + SYNAPTICS_TLV_HEADER_LEN;
          *out_len = len;
          return TRUE;
        }
      off = record_end;
    }
  return FALSE;
}

/* Forward-declared so dispatch_server_hello_phase can use it without
 * pulling the full RSA key importer ahead of the existing parsers. */
static EVP_PKEY *load_rsa_key_from_virp_blob (const guint8 *blob,
                                              gsize         blob_len,
                                              GError      **error);

/* Handle the Server Certificate (HS type 0x0b) handshake message.
 *
 * On a paired-already device this message is NOT sent and this handler
 * never runs. On a never-paired device the body is a Synaptics-TLV
 * envelope; we extract the two tags that matter for the host's
 * Client Certificate + CertificateVerify steps:
 *   - tag 3 (expected 0x124 B): the placeholder cert body the host
 *     should echo back as its own Certificate handshake message
 *   - tag 4 (expected 0x4a0 B): an RSA private-key blob ("VIRP" magic)
 *     the host should import + use to sign CertificateVerify
 *
 * Both extracted blobs are copied into session-owned heap buffers so
 * the lifetime is decoupled from the incoming network buffer. If
 * tag 4 can be imported as an RSA key we cache the EVP_PKEY too.
 *
 * Failures here are LOGGED but not propagated: the paired-path code
 * paths still work via the cached cert + cached host private key, so
 * a malformed Server Certificate just leaves the session in its
 * normal "no fresh-pair material" state. */
static gboolean
parse_server_certificate (ValiditySession *session,
                          const guint8    *body,
                          gsize            body_len,
                          GError         **error)
{
  (void) error;  /* soft failure path; we only log */

  if (session == NULL || body == NULL || body_len == 0)
    return TRUE;

  /* Drop any previously-stashed fresh-pair material from an aborted
   * earlier session (defensive; validity_close also clears). */
  validity_session_clear_fresh_pair (session);

  const guint8 *tag_ptr = NULL;
  gsize         tag_len = 0;

  if (synaptics_tlv_find (body, body_len, 3, &tag_ptr, &tag_len)
      && tag_len > 0)
    {
      session->fresh_pair_cert_body = g_memdup2 (tag_ptr, tag_len);
      session->fresh_pair_cert_body_len = tag_len;
      fp_dbg ("server Certificate carries tag 3 (cert body) len=%zu",
              tag_len);
    }

  if (synaptics_tlv_find (body, body_len, 4, &tag_ptr, &tag_len)
      && tag_len > 0)
    {
      session->fresh_pair_rsa_blob = g_memdup2 (tag_ptr, tag_len);
      session->fresh_pair_rsa_blob_len = tag_len;
      fp_dbg ("server Certificate carries tag 4 (RSA key blob) len=%zu",
              tag_len);

      GError *rsa_err = NULL;
      EVP_PKEY *rsa = load_rsa_key_from_virp_blob (tag_ptr, tag_len, &rsa_err);
      if (rsa != NULL)
        {
          session->fresh_pair_rsa_key = rsa;
          fp_dbg ("imported tag-4 RSA key for CertificateVerify signing");
        }
      else
        {
          fp_dbg ("could not import tag-4 RSA key (non-fatal; "
                  "ECDSA path remains available): %s",
                  rsa_err ? rsa_err->message : "unknown");
          g_clear_error (&rsa_err);
        }
    }

  return TRUE;
}

static gboolean
parse_certificate_request (const guint8 *body, gsize body_len, GError **error)
{
  /* Synaptics 4-byte non-standard CR. We just validate shape and that
   * the cert type list includes ECDSA_sign (0x40). */
  if (body_len < 3)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "CertificateRequest too short");
      return FALSE;
    }
  guint8 ct_len = body[0];
  if (ct_len == 0 || 1 + (gsize) ct_len + 2 > body_len)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "CertificateRequest truncated in cert_types");
      return FALSE;
    }
  gboolean has_ecdsa = FALSE;
  for (guint8 i = 0; i < ct_len; i++)
    if (body[1 + i] == 0x40) has_ecdsa = TRUE;
  if (!has_ecdsa)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                           "device requested cert type other than ecdsa_sign(0x40)");
      return FALSE;
    }
  return TRUE;
}

static gboolean
parse_server_hello_done (const guint8 *body, gsize body_len, GError **error)
{
  if (body_len != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "ServerHelloDone body must be empty, got %zu B", body_len);
      return FALSE;
    }
  return TRUE;
}

/* ===========================================================================
 * Iterate over handshake messages inside a (potentially decrypted) blob.
 * Calls dispatch_fn with (hs_type, body, body_len, transcript_data,
 * transcript_len, user_data) for each — the transcript bytes include
 * the 4-B handshake header (RFC 5246 §7.4.9 requires this in the hash).
 * ========================================================================= */

typedef gboolean (*hs_iter_cb) (guint8 hs_type,
                                const guint8 *body, gsize body_len,
                                const guint8 *transcript, gsize transcript_len,
                                gpointer user_data, GError **error);

static gboolean
iterate_handshake_messages (const guint8 *data, gsize data_len,
                            hs_iter_cb    cb,
                            gpointer      user_data,
                            GError      **error)
{
  gsize off = 0;
  while (off < data_len)
    {
      if (off + HS_HEADER_LEN > data_len)
        {
          g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                               "incomplete handshake header");
          return FALSE;
        }
      guint8 t = data[off];
      gsize len = (data[off + 1] << 16) | (data[off + 2] << 8) | data[off + 3];
      if (off + HS_HEADER_LEN + len > data_len)
        {
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "handshake msg type 0x%02x length %zu exceeds buffer", t, len);
          return FALSE;
        }
      if (!cb (t, data + off + HS_HEADER_LEN, len,
               data + off, HS_HEADER_LEN + len, user_data, error))
        return FALSE;
      off += HS_HEADER_LEN + len;
    }
  return TRUE;
}

/* ===========================================================================
 * Dispatch context for the server response to ClientHello.
 * ========================================================================= */

typedef struct {
  ValiditySession *session;
  gboolean got_server_hello;
  gboolean got_cert_request;
  gboolean got_server_hello_done;
} ServerHelloPhaseCtx;

static gboolean
dispatch_server_hello_phase (guint8 hs_type,
                             const guint8 *body, gsize body_len,
                             const guint8 *transcript, gsize transcript_len,
                             gpointer user_data, GError **error)
{
  ServerHelloPhaseCtx *ctx = user_data;
  if (!validity_handshake_hash_update (ctx->session, transcript, transcript_len))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "TLS transcript operation failed");
      return FALSE;
    }

  switch (hs_type)
    {
    case VALIDITY_HS_SERVER_HELLO:
      {
        guint16 suite = 0;
        if (!parse_server_hello (body, body_len,
                                 ctx->session->server_random, &suite, error))
          return FALSE;
        if (suite != VALIDITY_CIPHER_SUITE)
          {
            g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                         "device selected cipher 0x%04x (expected 0x%04x)",
                         suite, VALIDITY_CIPHER_SUITE);
            return FALSE;
          }
        ctx->got_server_hello = TRUE;
        return TRUE;
      }
    case VALIDITY_HS_CERTIFICATE: /* 0x0b, only sent on fresh-pair devices */
      return parse_server_certificate (ctx->session, body, body_len, error);
    case 0x0d: /* CertificateRequest */
      ctx->got_cert_request = TRUE;
      return parse_certificate_request (body, body_len, error);
    case 0x0e: /* ServerHelloDone */
      ctx->got_server_hello_done = TRUE;
      return parse_server_hello_done (body, body_len, error);
    default:
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "unexpected handshake msg 0x%02x in server-hello phase", hs_type);
      return FALSE;
    }
}

/* ===========================================================================
 * RSA key import + signing for the fresh-pair CertificateVerify path.
 *
 * On a fresh-pair Server Certificate, tag 4 carries a 1184-byte value.
 * The first 1172 bytes are a CAPI PRIVATEKEYBLOB for a 2048-bit RSA
 * signing key:
 *   BLOBHEADER || RSAPUBKEY || n || p || q || dP || dQ || qInv || d
 * All multi-byte integers in the CAPI blob are little-endian. OpenSSL's
 * provider-side RSA import wants native-endian BIGNUM params, so this
 * loader converts every integer field before EVP_PKEY_fromdata().
 *
 * The remaining 12 bytes of the tag-4 value are not read; they are
 * zeroized with the rest of the tag after import.
 * ========================================================================= */

#define CAPI_PRIVATEKEYBLOB          0x07
#define CAPI_CUR_BLOB_VERSION        0x02
#define CAPI_CALG_RSA_SIGN           0x00002400u
#define CAPI_CALG_RSA_KEYX           0x0000a400u
#define CAPI_RSA2_MAGIC              0x32415352u  /* "RSA2" */
#define CAPI_BLOBHEADER_LEN          0x08
#define CAPI_RSAPUBKEY_LEN           0x0c
#define CAPI_RSA_PRIVATE_BLOB_LEN    0x494        /* RSA-2048 */
#define VIRP_TAG4_VALUE_LEN          0x4a0

static EVP_PKEY *
load_rsa_key_from_virp_blob (const guint8 *blob,
                             gsize         blob_len,
                             GError      **error)
{
  static const char *field_names[] = {
    OSSL_PKEY_PARAM_RSA_N,
    OSSL_PKEY_PARAM_RSA_E,
    OSSL_PKEY_PARAM_RSA_D,
    OSSL_PKEY_PARAM_RSA_FACTOR1,
    OSSL_PKEY_PARAM_RSA_FACTOR2,
    OSSL_PKEY_PARAM_RSA_EXPONENT1,
    OSSL_PKEY_PARAM_RSA_EXPONENT2,
    OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
  };
  const guint8 *field_ptrs[G_N_ELEMENTS (field_names)] = {0};
  gsize field_lens[G_N_ELEMENTS (field_names)] = {0};
  guint8 *native[G_N_ELEMENTS (field_names)] = {0};
  OSSL_PARAM params[G_N_ELEMENTS (field_names) + 1];
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *pkey = NULL;

  if (blob_len < CAPI_RSA_PRIVATE_BLOB_LEN)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "tag-4 RSA blob too short: %zu", blob_len);
      return NULL;
    }

  if (blob_len != CAPI_RSA_PRIVATE_BLOB_LEN
      && blob_len != VIRP_TAG4_VALUE_LEN)
    fp_dbg ("tag-4 RSA blob len=%zu; importing first %u bytes",
            blob_len, CAPI_RSA_PRIVATE_BLOB_LEN);

  guint32 alg_id = (guint32) blob[4]
                  | ((guint32) blob[5] << 8)
                  | ((guint32) blob[6] << 16)
                  | ((guint32) blob[7] << 24);
  guint32 magic = (guint32) blob[8]
                 | ((guint32) blob[9] << 8)
                 | ((guint32) blob[10] << 16)
                 | ((guint32) blob[11] << 24);
  guint32 bit_len = (guint32) blob[12]
                   | ((guint32) blob[13] << 8)
                   | ((guint32) blob[14] << 16)
                   | ((guint32) blob[15] << 24);

  if (blob[0] != CAPI_PRIVATEKEYBLOB
      || blob[1] != CAPI_CUR_BLOB_VERSION
      || blob[2] != 0
      || blob[3] != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "tag-4 RSA blob has invalid CAPI BLOBHEADER");
      return NULL;
    }

  if (alg_id != CAPI_CALG_RSA_SIGN && alg_id != CAPI_CALG_RSA_KEYX)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "tag-4 RSA blob has unexpected aiKeyAlg 0x%08x", alg_id);
      return NULL;
    }

  if (magic != CAPI_RSA2_MAGIC)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "tag-4 RSA blob magic mismatch: got 0x%08x expected RSA2",
                   magic);
      return NULL;
    }

  if (bit_len == 0 || bit_len % 16 != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "tag-4 RSA blob has invalid bitlen %u", bit_len);
      return NULL;
    }

  gsize modulus_len = bit_len / 8;
  gsize prime_len = bit_len / 16;
  gsize expected_len = CAPI_BLOBHEADER_LEN + CAPI_RSAPUBKEY_LEN
                       + modulus_len + 5 * prime_len + modulus_len;
  if (expected_len != CAPI_RSA_PRIVATE_BLOB_LEN)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "tag-4 RSA blob length math mismatch: bitlen=%u expected=%zu",
                   bit_len, expected_len);
      return NULL;
    }

  const guint8 *p = blob + CAPI_BLOBHEADER_LEN + CAPI_RSAPUBKEY_LEN;
  field_ptrs[0] = p; field_lens[0] = modulus_len; p += modulus_len; /* n */
  field_ptrs[3] = p; field_lens[3] = prime_len;   p += prime_len;   /* p */
  field_ptrs[4] = p; field_lens[4] = prime_len;   p += prime_len;   /* q */
  field_ptrs[5] = p; field_lens[5] = prime_len;   p += prime_len;   /* dP */
  field_ptrs[6] = p; field_lens[6] = prime_len;   p += prime_len;   /* dQ */
  field_ptrs[7] = p; field_lens[7] = prime_len;   p += prime_len;   /* qInv */
  field_ptrs[2] = p; field_lens[2] = modulus_len;                   /* d */
  field_ptrs[1] = blob + 16; field_lens[1] = 4;                     /* e */

  for (guint i = 0; i < G_N_ELEMENTS (field_names); i++)
    {
      g_autofree guint8 *be = g_malloc (field_lens[i]);
      BIGNUM *bn;

      for (gsize j = 0; j < field_lens[i]; j++)
        be[j] = field_ptrs[i][field_lens[i] - 1 - j];

      bn = BN_bin2bn (be, field_lens[i], NULL);
      if (bn == NULL)
        {
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                       "BN_bin2bn failed for RSA param %s", field_names[i]);
          goto cleanup;
        }

      native[i] = g_malloc0 (field_lens[i]);
      if (BN_bn2nativepad (bn, native[i], field_lens[i]) != (int) field_lens[i])
        {
          BN_clear_free (bn);
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                       "BN_bn2nativepad failed for RSA param %s", field_names[i]);
          goto cleanup;
        }
      BN_clear_free (bn);

      params[i] = OSSL_PARAM_construct_BN ((char *) field_names[i],
                                           native[i], field_lens[i]);
    }
  params[G_N_ELEMENTS (field_names)] = OSSL_PARAM_construct_end ();

  ctx = EVP_PKEY_CTX_new_from_name (NULL, "RSA", NULL);
  if (ctx == NULL || EVP_PKEY_fromdata_init (ctx) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_fromdata_init(RSA) failed");
      goto cleanup;
    }

  if (EVP_PKEY_fromdata (ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "EVP_PKEY_fromdata(RSA PRIVATEKEYBLOB) failed: %s",
                   ERR_error_string (ERR_get_error (), NULL));
      pkey = NULL;
    }

cleanup:
  if (ctx != NULL)
    EVP_PKEY_CTX_free (ctx);
  for (guint i = 0; i < G_N_ELEMENTS (native); i++)
    g_free (native[i]);
  return pkey;
}

#endif /* VALIDITY0088_RESEARCH */

/* Sign the running handshake hash with an RSA private key using
 * RSA-SHA256 (matches the Synaptics fresh-pair CertificateVerify
 * algorithm per the FUN_1800dbcb0 + BCryptSignHash chain). Returns
 * malloc'd signature bytes; caller frees. */
static guint8 *
rsa_sha256_sign_handshake_hash (EVP_PKEY     *priv_key,
                                const guint8  hs_hash[32],
                                gsize        *out_sig_len,
                                GError      **error)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new (priv_key, NULL);
  if (ctx == NULL || EVP_PKEY_sign_init (ctx) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_sign_init (RSA) failed");
      if (ctx) EVP_PKEY_CTX_free (ctx);
      return NULL;
    }
  if (EVP_PKEY_CTX_set_rsa_padding (ctx, RSA_PKCS1_PADDING) <= 0
      || EVP_PKEY_CTX_set_signature_md (ctx, EVP_sha256 ()) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "RSA sign init: padding/md setup failed");
      EVP_PKEY_CTX_free (ctx);
      return NULL;
    }
  size_t sig_len = 0;
  if (EVP_PKEY_sign (ctx, NULL, &sig_len, hs_hash, 32) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_sign (RSA probe) failed");
      EVP_PKEY_CTX_free (ctx);
      return NULL;
    }
  guint8 *sig = g_malloc (sig_len);
  if (EVP_PKEY_sign (ctx, sig, &sig_len, hs_hash, 32) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_sign (RSA) failed");
      EVP_PKEY_CTX_free (ctx);
      g_free (sig);
      return NULL;
    }
  EVP_PKEY_CTX_free (ctx);
  *out_sig_len = sig_len;
  return sig;
}

/* ===========================================================================
 * ECDSA signing for CertificateVerify
 * ========================================================================= */

/* Sign the running handshake hash with the host's persistent P-256
 * private key. Returns a malloc'd DER ECDSA-Sig-Value; caller frees. */
static guint8 *
ecdsa_sign_handshake_hash (EVP_PKEY     *priv_key,
                           const guint8  hs_hash[32],
                           gsize        *out_sig_len,
                           GError      **error)
{
  /* Use the "prehashed" path: feed in the 32-byte SHA-256 directly. */
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new (priv_key, NULL);
  if (ctx == NULL || EVP_PKEY_sign_init (ctx) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_sign_init failed");
      if (ctx) EVP_PKEY_CTX_free (ctx);
      return NULL;
    }
  if (EVP_PKEY_CTX_set_signature_md (ctx, EVP_sha256 ()) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_CTX_set_signature_md(sha256) failed");
      EVP_PKEY_CTX_free (ctx);
      return NULL;
    }
  /* Probe length first */
  size_t sig_len = 0;
  if (EVP_PKEY_sign (ctx, NULL, &sig_len, hs_hash, 32) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_sign (probe) failed");
      EVP_PKEY_CTX_free (ctx);
      return NULL;
    }
  guint8 *sig = g_malloc (sig_len);
  if (EVP_PKEY_sign (ctx, sig, &sig_len, hs_hash, 32) <= 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "EVP_PKEY_sign failed");
      g_free (sig);
      EVP_PKEY_CTX_free (ctx);
      return NULL;
    }
  EVP_PKEY_CTX_free (ctx);
  *out_sig_len = sig_len;
  return sig;
}

/* ===========================================================================
 * Build the second-direction blob: Cert + CKE + CertVerify + CCS + Finished
 * The whole thing goes out in one USB write per python-validity convention.
 * Returns malloc'd buffer; caller frees.
 * ========================================================================= */

static guint8 *
build_client_second_message (ValiditySession *session,
                             const guint8 *cert_body_ptr, gsize cert_body_len,
                             EVP_PKEY *signing_key, gboolean rsa_sign,
                             gsize *out_len, GError **error)
{
  gsize cert_msg_len;
  g_autofree guint8 *cert_msg =
      wrap_handshake_message (VALIDITY_HS_CERTIFICATE,
                              cert_body_ptr, cert_body_len, &cert_msg_len);

  /* (b) ClientKeyExchange body — 0x04 || ephemeral_pub_x || ephemeral_pub_y. */
  guint8 cke_body[65];
  cke_body[0] = 0x04;
  memcpy (cke_body + 1,  session->ephemeral_pub_x, 32);
  memcpy (cke_body + 33, session->ephemeral_pub_y, 32);
  gsize cke_msg_len;
  g_autofree guint8 *cke_msg =
      wrap_handshake_message (VALIDITY_HS_CLIENT_KEY_EXCHANGE,
                              cke_body, sizeof (cke_body), &cke_msg_len);

  /* Update the handshake hash with Certificate and CKE BEFORE signing,
   * since CertificateVerify covers them. */
  if (!validity_handshake_hash_update (session, cert_msg, cert_msg_len))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "TLS transcript operation failed");
      return NULL;
    }
  if (!validity_handshake_hash_update (session, cke_msg, cke_msg_len))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "TLS transcript operation failed");
      return NULL;
    }

  /* (c) CertificateVerify body — bare signature over the running
   * handshake hash. Two algorithms depending on the session state:
   *
   * FRESH-PAIR (session->fresh_pair_rsa_key != NULL): sign with
   *   RSA-SHA256 using the key imported from the server's tag-4
   *   "VIRP" blob. Wire format is the bare PKCS#1 v1.5 signature
   *   (same Synaptics deviation as the ECDSA path: no
   *   SignatureAndHashAlgorithm prefix, no 2-byte length).
   *
   * PAIRED (default): sign with ECDSA-SHA256 using the host's
   *   persistent P-256 private key, wire-encoded as a bare DER
   *   ECDSA-Sig-Value.
   *
   * `validity_handshake_hash_finish` snapshots via EVP_MD_CTX_copy_ex
   * so subsequent `update`s still extend the same running hash —
   * exactly what TLS wants for Finished too. */
  guint8 hs_hash[32];
  if (!validity_handshake_hash_finish (session, hs_hash))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "TLS transcript operation failed");
      return NULL;
    }
  gsize cv_sig_len = 0;
  g_autofree guint8 *cv_sig = NULL;
  if (rsa_sign)
    {
      fp_dbg ("CertificateVerify: signing with RSA-SHA256 (fresh-pair)");
      cv_sig = rsa_sha256_sign_handshake_hash (
          signing_key,
          hs_hash, &cv_sig_len, error);
    }
  else
    {
      cv_sig = ecdsa_sign_handshake_hash (signing_key, hs_hash,
                                          &cv_sig_len, error);
    }
  if (cv_sig == NULL) return NULL;
  gsize cv_msg_len;
  g_autofree guint8 *cv_msg =
      wrap_handshake_message (VALIDITY_HS_CERTIFICATE_VERIFY,
                              cv_sig, cv_sig_len, &cv_msg_len);
  if (!validity_handshake_hash_update (session, cv_msg, cv_msg_len))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "TLS transcript operation failed");
      return NULL;
    }


  /* ----- Bundle (a)+(b)+(c) into one handshake record ----- */
  gsize messages_len = cert_msg_len + cke_msg_len + cv_msg_len;
  g_autofree guint8 *messages = g_malloc (messages_len);
  memcpy (messages,                                 cert_msg, cert_msg_len);
  memcpy (messages + cert_msg_len,                  cke_msg,  cke_msg_len);
  memcpy (messages + cert_msg_len + cke_msg_len,    cv_msg,   cv_msg_len);

  gsize hs_record_len;
  g_autofree guint8 *hs_record =
      wrap_handshake_record (messages, messages_len, &hs_record_len);

  /* ----- ChangeCipherSpec + Finished -----
   * The wire captures in and show a plaintext CCS record
   * followed by an encrypted handshake Finished record:
   *   14 03 03 00 01 01
   *   16 03 03 00 50 [IV + AES-CBC(Finished || MAC || padding)]
   *
   * Some later notes interpreted FUN_180078100 as a single combined
   * encrypted CCS+Finished record, but that leaves the device in cleartext
   * mode and it responds with plaintext fatal illegal_parameter(47). */

  /* Compute verify_data over the current handshake hash. */
  guint8 hs_hash_fin[32];
  if (!validity_handshake_hash_finish (session, hs_hash_fin))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "TLS transcript operation failed");
      return NULL;
    }
  guint8 verify_data[VALIDITY_VERIFY_DATA_LEN];
  if (!validity_tls12_prf (session->master_secret, VALIDITY_MASTER_SECRET_LEN,
                           (const guint8 *) "client finished", 15,
                           hs_hash_fin, 32,
                           verify_data, VALIDITY_VERIFY_DATA_LEN))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "PRF(client finished) failed");
      return NULL;
    }

  guint8 ccs_record[6] = {
    VALIDITY_CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01
  };

  /* Build the Finished plaintext: [0x14][0x00 0x00 0x0c][verify_data:12]. */
  guint8 finished_plaintext[HS_HEADER_LEN + VALIDITY_VERIFY_DATA_LEN];
  finished_plaintext[0] = VALIDITY_HS_FINISHED;
  finished_plaintext[1] = 0;
  finished_plaintext[2] = 0;
  finished_plaintext[3] = VALIDITY_VERIFY_DATA_LEN;
  memcpy (finished_plaintext + HS_HEADER_LEN, verify_data,
          VALIDITY_VERIFY_DATA_LEN);

  /* SYNAPTICS DEVIATION: the server's
   * verify_data is computed over the handshake transcript EXCLUDING
   * the client's Finished message. RFC 5246 §7.4.9 says to include
   * it; Synaptics does NOT. So we do NOT add finished_plaintext to
   * the running hash here. Don't "fix" this to match RFC — server
   * Finished verification breaks. */

  session->cipher_active = TRUE;

  gsize finished_ct_len = 0;
  g_autofree guint8 *finished_record =
      validity_encrypt_record (session, VALIDITY_CT_HANDSHAKE,
                               finished_plaintext, sizeof (finished_plaintext),
                               &finished_ct_len);
  OPENSSL_cleanse (verify_data, sizeof (verify_data));
  OPENSSL_cleanse (finished_plaintext, sizeof (finished_plaintext));
  if (finished_record == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "validity_encrypt_record(Finished) failed");
      return NULL;
    }

  /* ----- Single prefix + all records concatenated. */
  gsize total = sizeof (validity_client_handshake_prefix)
              + hs_record_len
              + sizeof (ccs_record)
              + finished_ct_len;
  guint8 *out = g_malloc (total);
  gsize p = 0;
  memcpy (out + p, validity_client_handshake_prefix,
          sizeof (validity_client_handshake_prefix));
  p += sizeof (validity_client_handshake_prefix);
  memcpy (out + p, hs_record, hs_record_len); p += hs_record_len;
  memcpy (out + p, ccs_record, sizeof (ccs_record)); p += sizeof (ccs_record);
  memcpy (out + p, finished_record, finished_ct_len); p += finished_ct_len;
  g_assert_cmpuint (p, ==, total);
  *out_len = total;
  return out;
}

#ifdef VALIDITY0088_RESEARCH
static EVP_PKEY *
load_cached_host_keypair (GError **error)
{
  return validity_pairing_load_host_keypair (error);
}

static guint8 *
select_client_second_message (FpDevice         *dev,
                             ValiditySession  *session,
                             EVP_PKEY         *host_keypair,
                             gsize            *out_len,
                             GError          **error)
{
  (void) dev;

  /* ----- Build the three handshake-message bodies. ----- */

  /* (a) client Certificate body. Two paths:
   *
   * FRESH-PAIR (session->fresh_pair_cert_body != NULL): the device's
   *   Server Certificate carried a tag-3 blob the host is expected to
   *   echo back as its own Client Certificate. Wrap it in the same
   *   TLS-style triple-length framing (certificate_list length +
   *   single-certificate length + body) but sized for whatever the
   *   device sent.
   *
   * PAIRED (default): replay the cached TLV tag 3 blob from disk
   *   (acquired via opcode 0x4f during initial pairing). Missing or
   *   malformed disk contents refuse the second flight.
   *
   * Layout of the 192 B paired cert_body:
   *   +0..2: certificate_list length  (00 00 b8)
   *   +3..5: single-certificate length (00 00 b8)
   *   +6..7: stale bytes (overwritten by session_random[4..5] below)
   *   +8..191: 184-byte cert blob from device (TLV tag 1, 0xb8 bytes)
   *
   * The 32-byte trailer in the paired blob is device-issued, not
   * host-computable; , , , */
  g_autofree guint8 *cert_body_dyn = NULL;
  guint8       cert_body_paired[VALIDITY_CLIENT_CERT_LEN];
  const guint8 *cert_body_ptr = NULL;
  gsize         cert_body_len = 0;

  if (session->fresh_pair_cert_body != NULL
      && session->fresh_pair_cert_body_len > 0)
    {
      gsize inner_len = session->fresh_pair_cert_body_len;
      cert_body_len   = 8 + inner_len;
      cert_body_dyn   = g_malloc (cert_body_len);
      cert_body_dyn[0] = 0x00;
      cert_body_dyn[1] = (guint8) ((inner_len >> 8) & 0xff);
      cert_body_dyn[2] = (guint8) (inner_len & 0xff);
      cert_body_dyn[3] = 0x00;
      cert_body_dyn[4] = (guint8) ((inner_len >> 8) & 0xff);
      cert_body_dyn[5] = (guint8) (inner_len & 0xff);
      cert_body_dyn[6] = session->client_random[4];
      cert_body_dyn[7] = session->client_random[5];
      memcpy (cert_body_dyn + 8, session->fresh_pair_cert_body, inner_len);
      cert_body_ptr = cert_body_dyn;
      fp_dbg ("using fresh-pair cert body from server tag 3 (%zu B inner)",
              inner_len);
    }
  else
    {
      /* Build the TLS framing (certificate_list + single-cert length) */
      cert_body_paired[0] = 0x00; cert_body_paired[1] = 0x00; cert_body_paired[2] = 0xb8;
      cert_body_paired[3] = 0x00; cert_body_paired[4] = 0x00; cert_body_paired[5] = 0xb8;
      cert_body_paired[6] = session->client_random[4];
      cert_body_paired[7] = session->client_random[5];

      if (!validity_pairing_load_cert_blob (cert_body_paired + 8, error))
        return NULL;
      cert_body_ptr = cert_body_paired;
      cert_body_len = sizeof (cert_body_paired);
    }

  return build_client_second_message (session, cert_body_ptr, cert_body_len,
                                      session->fresh_pair_rsa_key != NULL
                                        ? session->fresh_pair_rsa_key : host_keypair,
                                      session->fresh_pair_rsa_key != NULL,
                                      out_len, error);
}

#endif /* VALIDITY0088_RESEARCH */

static gboolean
tls_handshake_invalid (GError **error)
{
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "unsupported TLS framing or peer authentication");
  return FALSE;
}

static gboolean
verify_server_finished (ValiditySession *session, const guint8 *encrypted,
                         gsize length, GError **error)
{
  guint8 hash[32], expected[VALIDITY_VERIFY_DATA_LEN] = {0};
  gsize plain_size = 0;
  g_autofree guint8 *plain = validity_decrypt_record (session, VALIDITY_CT_HANDSHAKE,
                                                    encrypted, length,
                                                    &plain_size);
  gboolean authenticated = plain != NULL && plain_size == HS_HEADER_LEN + VALIDITY_VERIFY_DATA_LEN &&
                           plain[0] == VALIDITY_HS_FINISHED && plain[1] == 0 &&
                           plain[2] == 0 && plain[3] == VALIDITY_VERIFY_DATA_LEN;
  if (authenticated)
    {
      /* Synaptics deliberately excludes the client Finished from this hash. */
      if (!validity_handshake_hash_finish (session, hash) ||
          !validity_tls12_prf (session->master_secret, VALIDITY_MASTER_SECRET_LEN,
                               (const guint8 *) "server finished", 15, hash, sizeof hash,
                               expected, sizeof expected))
        {
          OPENSSL_cleanse (hash, sizeof hash);
          OPENSSL_cleanse (expected, sizeof expected);
          if (plain) OPENSSL_cleanse (plain, plain_size);
          g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED, "TLS Finished calculation failed");
          return FALSE;
        }
      authenticated = CRYPTO_memcmp (plain + HS_HEADER_LEN, expected, sizeof expected) == 0;
    }
  OPENSSL_cleanse (hash, sizeof hash);
  OPENSSL_cleanse (expected, sizeof expected);
  if (plain) OPENSSL_cleanse (plain, plain_size);
  return authenticated ? TRUE : tls_handshake_invalid (error);
}

/* ===========================================================================
 * Entry: full mutual-TLS handshake
 *
 * Called once per session, after the plaintext init phase. Drives the
 * complete exchange; on success the session is ready for application
 * data (cipher_active = TRUE in both directions, keys derived,
 * server's Finished verified).
 *
 * The attached revision 1.54 reader completed this handshake and server
 * Finished verification during the recorded hardware validation.
 * ========================================================================= */

#ifdef VALIDITY0088_RESEARCH
gboolean
validity_run_tls_handshake (FpDevice *dev, ValiditySession *session,
                            GError **error)
{
  /* 1. Initialise the handshake hash and generate our ECDH ephemeral. */
  if (!validity_handshake_hash_init (session))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "TLS transcript operation failed");
      return FALSE;
    }
  if (!validity_generate_ephemeral_keypair (session))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "validity_generate_ephemeral_keypair failed");
      return FALSE;
    }

  /* 2. Build + send ClientHello. The builder includes the
   *    44 00 00 00 prefix; we strip it after the TLS record so we can
   *    update_neg with just the handshake-message bytes. */
  gsize ch_with_prefix_len = 0;
  g_autofree guint8 *ch_with_prefix =
      validity_build_client_hello (session, &ch_with_prefix_len);
  if (ch_with_prefix == NULL || ch_with_prefix_len < 9)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "validity_build_client_hello failed");
      return FALSE;
    }
  /* ClientHello layout: [4-B prefix][5-B record header][handshake msg...] */
  const guint8 *ch_msg = ch_with_prefix + 4 + RECORD_HEADER_LEN;
  gsize ch_msg_len = ch_with_prefix_len - 4 - RECORD_HEADER_LEN;
  if (!validity_handshake_hash_update (session, ch_msg, ch_msg_len))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "TLS transcript operation failed");
      return FALSE;
    }

  GUsbDevice *udev = fpi_device_get_usb_device (dev);
  gsize transferred = 0;
  if (!g_usb_device_bulk_transfer (udev, VALIDITY_EP_CMD_OUT,
                                   ch_with_prefix, ch_with_prefix_len,
                                   &transferred,
                                   VALIDITY_USB_SEND_TIMEOUT, NULL, error))
    return FALSE;
  if (transferred != ch_with_prefix_len)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "USB OUT extent %zu differs from requested %zu",
                   transferred, ch_with_prefix_len);
      return FALSE;
    }

  /* 3. Read the server's first response (ServerHello + CertReq + SHD). */
  g_autofree guint8 *rsp1 = g_malloc (VALIDITY_MAX_RECV_LEN);
  gsize rsp1_len = 0;
  if (!g_usb_device_bulk_transfer (udev, VALIDITY_EP_CMD_IN,
                                   rsp1, VALIDITY_MAX_RECV_LEN, &rsp1_len,
                                   VALIDITY_USB_RECV_TIMEOUT, NULL, error))
    return FALSE;
  /* Record handshake message types without logging certificate/key bytes. */
  {
    if (rsp1_len >= 9 && rsp1[0] == VALIDITY_CT_HANDSHAKE) {
      gsize rec = (rsp1[3] << 8) | rsp1[4];
      gsize p = 5;
      while (p + 4 <= 5 + rec && p + 4 <= rsp1_len) {
        guint8 ht = rsp1[p];
        gsize ml = (rsp1[p+1] << 16) | (rsp1[p+2] << 8) | rsp1[p+3];
        fp_dbg ("  HS msg type=0x%02x len=%zu", ht, ml);
        p += 4 + ml;
      }
    }
  }
  if (rsp1_len < RECORD_HEADER_LEN || rsp1[0] != VALIDITY_CT_HANDSHAKE)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "expected handshake record from device, got type 0x%02x len %zu",
                   rsp1_len ? rsp1[0] : 0, rsp1_len);
      return FALSE;
    }
  gsize rec_len = (rsp1[3] << 8) | rsp1[4];
  if (RECORD_HEADER_LEN + rec_len > rsp1_len)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "device handshake record truncated");
      return FALSE;
    }

  ServerHelloPhaseCtx ctx = { .session = session };
  if (!iterate_handshake_messages (rsp1 + RECORD_HEADER_LEN, rec_len,
                                   dispatch_server_hello_phase, &ctx, error))
    return FALSE;
  if (!(ctx.got_server_hello && ctx.got_cert_request
        && ctx.got_server_hello_done))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "missing one of ServerHello / CertReq / SrvHelloDone "
                   "(SH=%d CR=%d SHD=%d)",
                   ctx.got_server_hello, ctx.got_cert_request,
                   ctx.got_server_hello_done);
      return FALSE;
    }

  /* 4. Load the paired device's ECDH peer point from disk. Missing or
   * malformed storage must fail before ECDH or the second-flight OUT. */
  guint8 ecdh_x_buf[VALIDITY_ECC_COORD_LEN];
  guint8 ecdh_y_buf[VALIDITY_ECC_COORD_LEN];
  {
    g_autofree gchar *dir = validity_pairing_get_storage_dir ();
    g_autofree gchar *path = g_build_filename (dir, "device-ecdh-pubkey.bin", NULL);
    g_autofree gchar *contents = NULL;
    gsize len = 0;
    if (!g_file_get_contents (path, &contents, &len, error))
      {
        OPENSSL_cleanse (session->ephemeral_priv, sizeof (session->ephemeral_priv));
        return FALSE;
      }
    if (len != 64)
      {
        OPENSSL_cleanse (session->ephemeral_priv, sizeof (session->ephemeral_priv));
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                     "%s: expected 64 B, got %zu", path, len);
        return FALSE;
      }
    memcpy (ecdh_x_buf, contents, 32);
    memcpy (ecdh_y_buf, contents + 32, 32);
  }

  gsize pms_len = 0;
  g_autofree guint8 *pms = validity_ecdh_p256 (session->ephemeral_priv,
                                               ecdh_x_buf, ecdh_y_buf,
                                               &pms_len);
  OPENSSL_cleanse (session->ephemeral_priv, sizeof (session->ephemeral_priv));
  if (pms == NULL || pms_len != 32)
    {
      if (pms) OPENSSL_cleanse (pms, pms_len);
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "ECDH(host_ephemeral, cached_device_ECDH_pub) failed");
      return FALSE;
    }
  /* 5. Derive master_secret + key_block + 4 session keys. */
  gboolean derived = validity_derive_session_keys (session, pms, pms_len);
  OPENSSL_cleanse (pms, pms_len);
  if (!derived)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "validity_derive_session_keys failed");
      return FALSE;
    }

  /* 6. Import the cached host key that matches the replayed
   *    client Certificate. */
  EVP_PKEY *host_keypair = load_cached_host_keypair (error);
  if (host_keypair == NULL)
    return FALSE;

  /* 7. Build the second-direction blob (Cert + CKE + CV + CCS + Finished). */
  gsize second_len = 0;
  g_autofree guint8 *second =
      select_client_second_message (dev, session, host_keypair,
                                   &second_len, error);
  EVP_PKEY_free (host_keypair);
  if (second == NULL) return FALSE;

  /* 8. Send it. */
  if (!g_usb_device_bulk_transfer (udev, VALIDITY_EP_CMD_OUT,
                                   second, second_len, &transferred,
                                   VALIDITY_USB_SEND_TIMEOUT, NULL, error))
    return FALSE;
  if (transferred != second_len)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "USB OUT extent %zu differs from requested %zu",
                   transferred, second_len);
      return FALSE;
    }

  /* 9. Read server CCS + Finished, then verify its MAC and verify_data. */
  g_autofree guint8 *rsp2 = g_malloc (VALIDITY_MAX_RECV_LEN);
  gsize rsp2_len = 0;
  if (!g_usb_device_bulk_transfer (udev, VALIDITY_EP_CMD_IN,
                                   rsp2, VALIDITY_MAX_RECV_LEN, &rsp2_len,
                                   VALIDITY_USB_RECV_TIMEOUT, NULL, error))
    return FALSE;
  /* If the first record is a TLS Alert, parse it. WARNING-level
   * alerts (level=1) per RFC 5246 do NOT terminate the connection;
   * we log and try to keep reading for the expected CCS+Finished. */
  if (rsp2_len >= 7 && rsp2[0] == VALIDITY_CT_ALERT)
    {
      guint8 level = rsp2[5];
      guint8 desc  = rsp2[6];
      const char *desc_name = "?";
      switch (desc) {
        case 10:  desc_name = "unexpected_message"; break;
        case 20:  desc_name = "bad_record_mac"; break;
        case 21:  desc_name = "decryption_failed"; break;
        case 22:  desc_name = "record_overflow"; break;
        case 40:  desc_name = "handshake_failure"; break;
        case 42:  desc_name = "bad_certificate"; break;
        case 43:  desc_name = "unsupported_certificate"; break;
        case 46:  desc_name = "certificate_unknown"; break;
        case 47:  desc_name = "illegal_parameter"; break;
        case 48:  desc_name = "unknown_ca"; break;
        case 50:  desc_name = "decode_error"; break;
        case 51:  desc_name = "decrypt_error"; break;
        default: break;
      }
      if (level == 2)  /* fatal */
        {
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "device sent FATAL TLS Alert: desc=%u (%s)",
                       desc, desc_name);
          return FALSE;
        }
      fp_dbg ("Device sent WARNING alert desc=%u (%s) — connection may "
              "continue per RFC 5246; reading more...", desc, desc_name);

      /* Read the next record(s) — likely the device's CCS+Finished */
      gsize more_len = 0;
      if (!g_usb_device_bulk_transfer (udev, VALIDITY_EP_CMD_IN,
                                       rsp2, VALIDITY_MAX_RECV_LEN, &more_len,
                                       VALIDITY_USB_RECV_TIMEOUT, NULL, error))
        {
          if (error && *error) g_clear_error (error);
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "device sent only WARNING alert desc=%u (%s); "
                       "no CCS+Finished followed (timed out)",
                       desc, desc_name);
          return FALSE;
        }
      fp_dbg ("Post-alert read: %zu B, first byte 0x%02x", more_len, more_len ? rsp2[0] : 0);
      rsp2_len = more_len;
    }

  if (rsp2_len < 6 || rsp2[0] != VALIDITY_CT_CHANGE_CIPHER_SPEC)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "expected server ChangeCipherSpec; got type 0x%02x len %zu",
                   rsp2_len ? rsp2[0] : 0, rsp2_len);
      return FALSE;
    }
  /* Parse + decrypt the trailing server Finished record. Standard TLS
   * framing: rsp2 = `14 03 03 00 01 01` (6-B CCS) followed by
   * `16 03 03 LL LL [encrypted body]` (server Finished). */
  if (rsp2_len < 6 + RECORD_HEADER_LEN + VALIDITY_AES_BLOCK_SIZE)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "server CCS+Finished too short: %zu B", rsp2_len);
      return FALSE;
    }
  const guint8 *fin_rec = rsp2 + 6;
  gsize fin_rec_offset = 6;
  if (fin_rec[0] != VALIDITY_CT_HANDSHAKE)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "expected server Finished as handshake record (0x16); "
                   "got type 0x%02x", fin_rec[0]);
      return FALSE;
    }
  gsize fin_body_len = (fin_rec[3] << 8) | fin_rec[4];
  if (fin_rec_offset + RECORD_HEADER_LEN + fin_body_len > rsp2_len)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "server Finished record truncated (claimed %zu B body, %zu B left)",
                   fin_body_len, rsp2_len - fin_rec_offset - RECORD_HEADER_LEN);
      return FALSE;
    }

  if (!verify_server_finished (session, fin_rec + RECORD_HEADER_LEN, fin_body_len, error))
    return FALSE;
  fp_dbg ("handshake: server Finished verified");
  return TRUE;
}

#endif /* VALIDITY0088_RESEARCH */

/* Strict cached-session child. All borrowed inputs survive until RELEASE;
 * never advance the parent while a transfer or operation-owned state survives. */
typedef struct
{
  const ValidityPairingSnapshot *snapshot;
  ValiditySession *destination;
  FpiSsm **active_child;
  GCancellable *cancellable;
  ValiditySession staged;
  gboolean verified;
} ValidityStrictTls;

enum { STRICT_OUT_HELLO, STRICT_IN_HELLO, STRICT_OUT_FINISHED,
       STRICT_IN_FINISHED, STRICT_RELEASE, STRICT_NUM_STATES };

static void
strict_tls_free (gpointer data)
{
  ValidityStrictTls *operation = data;
  validity_session_clear (&operation->staged);
  g_clear_object (&operation->cancellable);
  OPENSSL_cleanse (operation, sizeof (*operation));
  g_free (operation);
}


static gboolean
strict_server_hello (ValiditySession *session, const guint8 *data, gsize size,
                     GError **error)
{
  const guint8 types[] = {VALIDITY_HS_SERVER_HELLO, 0x0d, 0x0e};
  const guint8 request[] = {1, 0x40, 0, 0};
  gsize off = RECORD_HEADER_LEN;
  if (size < RECORD_HEADER_LEN || data[0] != VALIDITY_CT_HANDSHAKE ||
      data[1] != 3 || data[2] != 3 ||
      RECORD_HEADER_LEN + (gsize) ((data[3] << 8) | data[4]) != size)
    return tls_handshake_invalid (error);
  for (guint i = 0; i < G_N_ELEMENTS (types); i++)
    {
      if (size - off < HS_HEADER_LEN || data[off] != types[i])
        return tls_handshake_invalid (error);
      gsize length = ((gsize) data[off + 1] << 16) |
                     ((gsize) data[off + 2] << 8) | data[off + 3];
      const guint8 *body = data + off + HS_HEADER_LEN;
      if (length > size - off - HS_HEADER_LEN)
        return tls_handshake_invalid (error);
      if (i == 0)
        {
          guint16 suite;
          if (length < 38 || body[34] > 32 || length != 38 + (gsize) body[34])
            return tls_handshake_invalid (error);
          if (!parse_server_hello (body, length, session->server_random, &suite, error))
            return FALSE;
          if (suite != VALIDITY_CIPHER_SUITE)
            return tls_handshake_invalid (error);
        }
      else if (i == 1 && (length != sizeof request || memcmp (body, request, sizeof request)))
        return tls_handshake_invalid (error);
      else if (i == 2 && length != 0)
        return tls_handshake_invalid (error);
      off += HS_HEADER_LEN + length;
    }
  if (off != size)
    return tls_handshake_invalid (error);
  if (!validity_handshake_hash_update (session, data + RECORD_HEADER_LEN,
                                        size - RECORD_HEADER_LEN))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED, "TLS transcript failed");
      return FALSE;
    }
  return TRUE;
}

static gboolean
strict_server_finished (ValiditySession *session, const guint8 *data, gsize size,
                        GError **error)
{
  const guint8 ccs[] = {0x14, 3, 3, 0, 1, 1};
  if (size < sizeof ccs + RECORD_HEADER_LEN || memcmp (data, ccs, sizeof ccs))
    return tls_handshake_invalid (error);
  const guint8 *record = data + sizeof ccs;
  gsize length = (record[3] << 8) | record[4];
  if (record[0] != VALIDITY_CT_HANDSHAKE || record[1] != 3 || record[2] != 3 ||
      sizeof ccs + RECORD_HEADER_LEN + length != size)
    return tls_handshake_invalid (error);
  return verify_server_finished (session, record + RECORD_HEADER_LEN, length, error);
}

static void
strict_tls_transfer_cb (FpiUsbTransfer *transfer, FpDevice *device,
                        gpointer data, GError *error)
{
  FpiSsm *ssm = data;
  ValidityStrictTls *operation = fpi_ssm_get_data (ssm);
  int state = fpi_ssm_get_cur_state (ssm);
  (void) device;
  if (error == NULL && g_cancellable_is_cancelled (operation->cancellable))
    error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "cached TLS cancelled");
  if (error == NULL &&
      (transfer->actual_length <= 0 || transfer->actual_length > transfer->length ||
       ((state == STRICT_OUT_HELLO || state == STRICT_OUT_FINISHED) &&
        transfer->actual_length != transfer->length)))
    error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "invalid cached TLS transfer extent");
  if (error == NULL && state == STRICT_IN_HELLO)
    strict_server_hello (&operation->staged, transfer->buffer, transfer->actual_length, &error);
  if (error == NULL && state == STRICT_IN_FINISHED)
    operation->verified = strict_server_finished (&operation->staged, transfer->buffer,
                                                 transfer->actual_length, &error);
  if (error != NULL)
    fpi_ssm_mark_failed (ssm, error);
  else
    fpi_ssm_next_state (ssm);
}

static void
strict_tls_run_state (FpiSsm *ssm, FpDevice *device)
{
  ValidityStrictTls *operation = fpi_ssm_get_data (ssm);
  ValiditySession *session = &operation->staged;
  int state = fpi_ssm_get_cur_state (ssm);
  GError *error = NULL;
  g_autofree guint8 *packet = NULL;
  gsize length = 0;
  if (state == STRICT_RELEASE)
    {
      if (fpi_ssm_get_error (ssm) == NULL)
        {
          if (g_cancellable_is_cancelled (operation->cancellable))
            error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "cached TLS cancelled");
          else if (!operation->verified)
            error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "cached TLS incomplete");
          else
            {
              *operation->destination = *session;
              memset (session, 0, sizeof (*session));
            }
        }
      *operation->active_child = NULL;
      /* start_subsm calls the parent synchronously, before child destruction. */
      fpi_ssm_set_data (ssm, NULL, NULL);
      if (error) fpi_ssm_mark_failed (ssm, error);
      else fpi_ssm_next_state (ssm);
      return;
    }
  if (g_cancellable_is_cancelled (operation->cancellable))
    {
      fpi_ssm_mark_failed (ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                                   "cached TLS cancelled"));
      return;
    }
  if (state == STRICT_OUT_HELLO)
    {
      if (validity_handshake_hash_init (session) && validity_generate_ephemeral_keypair (session))
        packet = validity_build_client_hello (session, &length);
      if (packet == NULL || length < 9 ||
          !validity_handshake_hash_update (session, packet + 9, length - 9))
        error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "cached TLS ClientHello failed");
    }
  else if (state == STRICT_OUT_FINISHED)
    {
      ValidityPairingSnapshotView view = validity_pairing_snapshot_get_view (operation->snapshot);
      gsize secret_size = 0;
      g_autofree guint8 *secret = validity_ecdh_p256 (session->ephemeral_priv,
          view.device_pubkey, view.device_pubkey + 32, &secret_size);
      OPENSSL_cleanse (session->ephemeral_priv, sizeof session->ephemeral_priv);
      gboolean derived = secret != NULL && secret_size == 32 &&
                         validity_derive_session_keys (session, secret, secret_size);
      if (secret) OPENSSL_cleanse (secret, secret_size);
      if (!derived)
        error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "cached TLS key derivation failed");
      else
        {
          guint8 cert[VALIDITY_CLIENT_CERT_LEN] = {0, 0, 0xb8, 0, 0, 0xb8};
          cert[6] = session->client_random[4];
          cert[7] = session->client_random[5];
          memcpy (cert + 8, view.cert_blob, 184);
          packet = build_client_second_message (session, cert, sizeof cert,
                                                view.host_key, FALSE, &length, &error);
        }
    }
  if (error != NULL)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }
  FpiUsbTransfer *transfer = fpi_usb_transfer_new (device);
  gboolean sending = state == STRICT_OUT_HELLO || state == STRICT_OUT_FINISHED;
  if (sending)
    fpi_usb_transfer_fill_bulk_full (transfer, VALIDITY_EP_CMD_OUT,
                                    g_steal_pointer (&packet), length, g_free);
  else
    fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_IN, VALIDITY_MAX_RECV_LEN);
  /* Packet construction can be interrupted; check again at the USB handoff. */
  if (g_cancellable_is_cancelled (operation->cancellable))
    {
      fpi_usb_transfer_unref (transfer);
      fpi_ssm_mark_failed (ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                                   "cached TLS cancelled"));
      return;
    }
  fpi_usb_transfer_submit (transfer, sending ? VALIDITY_USB_SEND_TIMEOUT : VALIDITY_USB_RECV_TIMEOUT,
                           operation->cancellable, strict_tls_transfer_cb, ssm);
}

gboolean
validity_start_strict_tls_handshake (FpiSsm *parent,
                                      const ValidityPairingSnapshot *snapshot,
                                      ValiditySession *destination,
                                      FpiSsm **active_child, GError **error)
{
  if (parent == NULL || snapshot == NULL || destination == NULL || active_child == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "cached TLS requires borrowed inputs");
      return FALSE;
    }
  if (*active_child != NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_BUSY, "cached TLS child already active");
      return FALSE;
    }
  FpDevice *device = fpi_ssm_get_device (parent);
  if (!validity_action_makes_session (fpi_device_get_current_action (device)) ||
      destination->cipher_active || destination->handshake_hash_ctx != NULL ||
      destination->fresh_pair_cert_body != NULL || destination->fresh_pair_cert_body_len != 0 ||
      destination->fresh_pair_rsa_blob != NULL || destination->fresh_pair_rsa_blob_len != 0 ||
      destination->fresh_pair_rsa_key != NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED,
                           "cached TLS requires a session being made, with none active");
      return FALSE;
    }
  if (fpi_device_action_is_cancelled (device) ||
      g_cancellable_is_cancelled (fpi_device_get_cancellable (device)))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_CANCELLED, "cached TLS cancelled before start");
      return FALSE;
    }
  ValidityStrictTls *operation = g_new0 (ValidityStrictTls, 1);
  operation->snapshot = snapshot;
  operation->destination = destination;
  operation->active_child = active_child;
  operation->cancellable = g_object_ref (fpi_device_get_cancellable (device));
  FpiSsm *child = fpi_ssm_new_full (device, strict_tls_run_state, STRICT_NUM_STATES,
                                   STRICT_RELEASE, "cached-tls");
  fpi_ssm_set_data (child, operation, strict_tls_free);
  *active_child = child;
  fpi_ssm_start_subsm (parent, child);
  return TRUE;
}
