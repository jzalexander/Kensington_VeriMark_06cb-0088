/* Native Cached Session Admission: actual owners, generated inputs, no reader.
 * Numerical fixtures independently calculated with Python stdlib HMAC/SHA-256;
 * record CBC bytes independently composed and encrypted with openssl enc.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define VALIDITY0088_RESEARCH
#include "drivers_api.h"
#include "validity.h"
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/evp.h>

typedef enum {
  NO_FAILURE, HMAC_FAILURE, RNG_FAILURE, CIPHER_NEW, CIPHER_INIT,
  CIPHER_PADDING, CIPHER_UPDATE, CIPHER_FINAL, MD_NEW, MD_INIT,
  MD_UPDATE, MD_COPY, MD_FINAL, ECDH_DERIVE
} Failure;
static Failure failure;
static guint fail_at = 1, calls;

static gboolean
refuse (Failure operation)
{
  return failure == operation && ++calls == fail_at;
}

static void
inject (Failure operation, guint ordinal)
{
  failure = operation;
  fail_at = ordinal;
  calls = 0;
}

static unsigned char *
test_hmac (const EVP_MD *md, const void *key, int key_len,
           const unsigned char *data, size_t len, unsigned char *out, unsigned int *out_len)
{
  unsigned char *result = HMAC (md, key, key_len, data, len, out, out_len);
  return refuse (HMAC_FAILURE) ? NULL : result;
}

static int
test_random (unsigned char *out, int len)
{
  for (int i = 0; i < len; i++) out[i] = i;
  return refuse (RNG_FAILURE) ? 0 : 1;
}

/* Failure after the real native call deliberately permits partially written
 * output/state, so a refused operation cannot pass by preserving old bytes. */
#define AFTER(op, expr) (refuse (op) ? ((void) (expr), 0) : (expr))
#define HMAC test_hmac
#define RAND_bytes test_random
#define EVP_CIPHER_CTX_new() (refuse (CIPHER_NEW) ? NULL : EVP_CIPHER_CTX_new ())
#define EVP_EncryptInit_ex(...) AFTER (CIPHER_INIT, EVP_EncryptInit_ex (__VA_ARGS__))
#define EVP_DecryptInit_ex(...) AFTER (CIPHER_INIT, EVP_DecryptInit_ex (__VA_ARGS__))
#define EVP_CIPHER_CTX_set_padding(...) AFTER (CIPHER_PADDING, EVP_CIPHER_CTX_set_padding (__VA_ARGS__))
#define EVP_EncryptUpdate(...) AFTER (CIPHER_UPDATE, EVP_EncryptUpdate (__VA_ARGS__))
#define EVP_DecryptUpdate(...) AFTER (CIPHER_UPDATE, EVP_DecryptUpdate (__VA_ARGS__))
#define EVP_EncryptFinal_ex(...) AFTER (CIPHER_FINAL, EVP_EncryptFinal_ex (__VA_ARGS__))
#define EVP_DecryptFinal_ex(...) AFTER (CIPHER_FINAL, EVP_DecryptFinal_ex (__VA_ARGS__))
#define EVP_PKEY_derive(...) AFTER (ECDH_DERIVE, EVP_PKEY_derive (__VA_ARGS__))
#define EVP_MD_CTX_new() (refuse (MD_NEW) ? NULL : EVP_MD_CTX_new ())
#define EVP_DigestInit_ex(...) AFTER (MD_INIT, EVP_DigestInit_ex (__VA_ARGS__))
#define EVP_DigestUpdate(...) AFTER (MD_UPDATE, EVP_DigestUpdate (__VA_ARGS__))
#define EVP_MD_CTX_copy_ex(...) AFTER (MD_COPY, EVP_MD_CTX_copy_ex (__VA_ARGS__))
#define EVP_DigestFinal_ex(...) AFTER (MD_FINAL, EVP_DigestFinal_ex (__VA_ARGS__))
#include "validity-crypto.c"
#include "validity-commands.c"
#include "validity-pairing.c"

static void
assert_zero (const guint8 *data, gsize len)
{
  for (gsize i = 0; i < len; i++) g_assert_cmpuint (data[i], ==, 0);
}

static void
assert_hex (const guint8 *data, gsize len, const gchar *hex)
{
  g_assert_cmpuint (strlen (hex), ==, 2 * len);
  for (gsize i = 0; i < len; i++)
    g_assert_cmpuint (data[i], ==, 16 * g_ascii_xdigit_value (hex[2 * i])
                                      + g_ascii_xdigit_value (hex[2 * i + 1]));
}

static void
seed_session (ValiditySession *session)
{
  memset (session, 0, sizeof (*session));
  for (guint i = 0; i < 32; i++)
    {
      session->client_random[i] = i;
      session->server_random[i] = i + 32;
      session->client_write_key[i] = session->server_write_key[i] = i;
      session->client_write_mac_key[i] = session->server_write_mac_key[i] = i + 32;
    }
}

static void
prf_and_keys (void)
{
  guint8 out[64], pms[32];
  ValiditySession session, before;
  for (guint i = 0; i < sizeof (pms); i++) pms[i] = i;
  inject (NO_FAILURE, 1);
  g_assert_true (validity_tls12_prf ((guint8 *) "secret", 6, (guint8 *) "label", 5,
                                    (guint8 *) "seed", 4, out, sizeof (out)));
  assert_hex (out, sizeof (out), "7ed42a23a133ad379b99196a86db887cf595d9ada5661ec1186691659bf87a7a8"
                                "d16f4320d6b5e9cc3ab318dbe400a4516c7fe2b8abc59e682d12f74eb36070c");
  seed_session (&session);
  g_assert_true (validity_derive_session_keys (&session, pms, sizeof (pms)));
  assert_hex (session.master_secret, 48, "2f759d1b14d26737622ba106d6321958f3913a545a502a34073d305f2c90fe73d1"
                                          "84bf43c4352b4b83e1b58072a47eb8");
  assert_hex (session.client_write_mac_key, 32, "6423c4463a7d36b7c3c2d638c5984783c45b02b72e9f4501cc7f5bf3156877af");
  assert_hex (session.server_write_mac_key, 32, "6bb5ea3609728547862f78cc1985915619e169c166d0c836499bc3aa96c44762");
  assert_hex (session.client_write_key, 32, "6035c8f7473d7e79c385c878a831a7347cb0705c344b6a753cf89d59f01a0d13");
  assert_hex (session.server_write_key, 32, "3aad8b2681681b15ceb4ef586d3abcef3855354d46bebe388e7736f9f9c6ae5c");

  /* First HMAC, partial PRF, then second derivation after a complete MS. */
  const guint ordinals[] = {1, 4, 5};
  for (guint i = 0; i < G_N_ELEMENTS (ordinals); i++)
    {
      if (ordinals[i] <= 4)
        {
          memset (out, 0xa5, sizeof (out));
          inject (HMAC_FAILURE, ordinals[i]);
          g_assert_false (validity_tls12_prf (pms, 32, (guint8 *) "label", 5,
                                             (guint8 *) "seed", 4, out, sizeof (out)));
          assert_zero (out, sizeof (out));
        }
      seed_session (&session);
      memset (session.master_secret, 0xa5, sizeof (session.master_secret));
      before = session;
      inject (HMAC_FAILURE, ordinals[i]);
      g_assert_false (validity_derive_session_keys (&session, pms, sizeof (pms)));
      g_assert_cmpmem (&session, sizeof (session), &before, sizeof (before));
    }
  inject (NO_FAILURE, 1);
  memset (out, 0xa5, sizeof (out));
  g_assert_false (validity_tls12_prf (pms, (gsize) G_MAXINT + 1, NULL, 0, NULL, 0, out, sizeof (out)));
  assert_zero (out, sizeof (out));
  g_assert_false (validity_tls12_prf (pms, 32, NULL, G_MAXSIZE, NULL, 1, out, sizeof (out)));
  assert_zero (out, sizeof (out));
}

static void
ecdh (void)
{
  /* Scalar 1 with the standard P-256 generator yields its X coordinate. */
  guint8 scalar[32] = {0}, x[32], y[32];
  const gchar *coords[] = {
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
  };
  scalar[31] = 1;
  for (guint i = 0; i < 32; i++)
    {
      x[i] = 16 * g_ascii_xdigit_value (coords[0][2 * i]) + g_ascii_xdigit_value (coords[0][2 * i + 1]);
      y[i] = 16 * g_ascii_xdigit_value (coords[1][2 * i]) + g_ascii_xdigit_value (coords[1][2 * i + 1]);
    }
  gsize len = 99;
  inject (NO_FAILURE, 1);
  g_autofree guint8 *shared = validity_ecdh_p256 (scalar, x, y, &len);
  g_assert_nonnull (shared);
  g_assert_cmpmem (shared, len, x, sizeof (x));
  inject (ECDH_DERIVE, 1);
  len = 99;
  g_assert_null (validity_ecdh_p256 (scalar, x, y, &len));
  g_assert_cmpuint (len, ==, 0);
}

static const guint8 message[] = "synthetic tls record";

static void
records (void)
{
  ValiditySession session;
  seed_session (&session);
  inject (NO_FAILURE, 1);
  gsize len = 99, plain_len = 99;
  g_autofree guint8 *record = validity_encrypt_record (&session, VALIDITY_CT_APPLICATION_DATA,
                                                       message, sizeof (message) - 1, &len);
  g_assert_nonnull (record);
  assert_hex (record, len, "1703030050000102030405060708090a0b0c0d0e0f539703a2c378cae8fe311078a26d4766"
                           "2bdee053f4fd95fa6de9d527aa65e7f5cc30818efa568da27358dfacad085db2e4367bb5e811c005f7b0ac37b77f9396");
  g_autofree guint8 *plain = validity_decrypt_record (&session, VALIDITY_CT_APPLICATION_DATA,
                                                       record + 5, len - 5, &plain_len);
  g_assert_cmpmem (plain, plain_len, message, sizeof (message) - 1);

  /* IV tamper alters content but leaves final padding intact: MAC must refuse. */
  record[5] ^= 1;
  plain_len = 99;
  g_assert_null (validity_decrypt_record (&session, VALIDITY_CT_APPLICATION_DATA, record + 5, len - 5, &plain_len));
  g_assert_cmpuint (plain_len, ==, 0);
  record[5] ^= 1;
  record[len - 17] ^= 1; /* Corrupt last padding byte through preceding CBC block. */
  plain_len = 99;
  g_assert_null (validity_decrypt_record (&session, VALIDITY_CT_APPLICATION_DATA, record + 5, len - 5, &plain_len));
  g_assert_cmpuint (plain_len, ==, 0);
  record[len - 17] ^= 1;

  const Failure failures[] = {HMAC_FAILURE, RNG_FAILURE, CIPHER_NEW, CIPHER_INIT,
                              CIPHER_PADDING, CIPHER_UPDATE, CIPHER_FINAL};
  for (guint i = 0; i < G_N_ELEMENTS (failures); i++)
    {
      seed_session (&session);
      inject (failures[i], 1);
      gsize refused_len = 99;
      g_assert_null (validity_encrypt_record (&session, VALIDITY_CT_APPLICATION_DATA, message, sizeof (message) - 1, &refused_len));
      g_assert_cmpuint (refused_len, ==, 0);
      if (failures[i] == RNG_FAILURE) continue;
      inject (failures[i], 1);
      refused_len = 99;
      g_assert_null (validity_decrypt_record (&session, VALIDITY_CT_APPLICATION_DATA, record + 5, len - 5, &refused_len));
      g_assert_cmpuint (refused_len, ==, 0);
    }

  inject (NO_FAILURE, 1);
  /* Max representable CBC body is 65520: IV+MAC+padding leave 65471 plaintext. */
  g_autofree guint8 *large = g_malloc0 (65536);
  gsize large_len;
  g_autofree guint8 *largest = validity_encrypt_record (&session, VALIDITY_CT_APPLICATION_DATA, large, 65471, &large_len);
  g_assert_nonnull (largest);
  g_assert_cmpuint (large_len, ==, 65525);
  g_assert_cmpuint ((largest[3] << 8) | largest[4], ==, large_len - 5);
  const gsize invalid[] = {65472, 65535, G_MAXSIZE};
  for (guint i = 0; i < G_N_ELEMENTS (invalid); i++)
    {
      large_len = 99;
      g_assert_null (validity_encrypt_record (&session, VALIDITY_CT_APPLICATION_DATA, large, invalid[i], &large_len));
      g_assert_cmpuint (large_len, ==, 0);
    }
  const gsize bad_extents[] = {0, 31, 33, 65536, G_MAXSIZE};
  for (guint i = 0; i < G_N_ELEMENTS (bad_extents); i++)
    {
      plain_len = 99;
      g_assert_null (validity_decrypt_record (&session, VALIDITY_CT_APPLICATION_DATA, large, bad_extents[i], &plain_len));
      g_assert_cmpuint (plain_len, ==, 0);
    }
  gsize empty_len;
  g_autofree guint8 *empty = validity_encrypt_record (&session, VALIDITY_CT_APPLICATION_DATA, NULL, 0, &empty_len);
  g_autofree guint8 *empty_plain = validity_decrypt_record (&session, VALIDITY_CT_APPLICATION_DATA, empty + 5, empty_len - 5, &plain_len);
  g_assert_nonnull (empty_plain);
  g_assert_cmpuint (plain_len, ==, 0);
}

static void
transcript (void)
{
  ValiditySession session = {0};
  guint8 out[32];
  inject (NO_FAILURE, 1);
  g_assert_false (validity_handshake_hash_update (&session, message, 1));
  memset (out, 0xa5, sizeof (out));
  g_assert_false (validity_handshake_hash_finish (&session, out));
  assert_zero (out, sizeof (out));
  const Failure init_failures[] = {MD_NEW, MD_INIT};
  for (guint i = 0; i < G_N_ELEMENTS (init_failures); i++)
    {
      inject (NO_FAILURE, 1);
      g_assert_true (validity_handshake_hash_init (&session));
      g_assert_true (validity_handshake_hash_update (&session, message, 1));
      inject (init_failures[i], 1);
      g_assert_false (validity_handshake_hash_init (&session));
      g_assert_null (session.handshake_hash_ctx);
    }
  inject (NO_FAILURE, 1);
  g_assert_true (validity_handshake_hash_init (&session));
  g_assert_true (validity_handshake_hash_update (&session, (guint8 *) "abc", 3));
  const Failure finish_failures[] = {MD_NEW, MD_COPY, MD_FINAL};
  for (guint i = 0; i < G_N_ELEMENTS (finish_failures); i++)
    {
      inject (finish_failures[i], 1);
      memset (out, 0xa5, sizeof (out));
      g_assert_false (validity_handshake_hash_finish (&session, out));
      assert_zero (out, sizeof (out));
      inject (NO_FAILURE, 1);
      g_assert_true (validity_handshake_hash_finish (&session, out));
      assert_hex (out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
  g_assert_true (validity_handshake_hash_update (&session, (guint8 *) "d", 1));
  g_assert_true (validity_handshake_hash_finish (&session, out));
  assert_hex (out, 32, "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589");
  inject (MD_UPDATE, 1);
  g_assert_false (validity_handshake_hash_update (&session, message, 1));
  g_assert_null (session.handshake_hash_ctx);
  g_assert_false (validity_handshake_hash_update (&session, message, 1));
  g_assert_false (validity_handshake_hash_finish (&session, out));
  assert_zero (out, sizeof (out));
  validity_session_clear (&session);
}

static void
client_hello_and_pairing (void)
{
  ValiditySession session, before;
  seed_session (&session);
  before = session;
  gsize len = 99;
  inject (RNG_FAILURE, 1);
  g_assert_null (validity_build_client_hello (&session, &len));
  g_assert_cmpuint (len, ==, 0);
  g_assert_cmpmem (&session, sizeof (session), &before, sizeof (before));
  inject (NO_FAILURE, 1);
  g_autofree guint8 *hello = validity_build_client_hello (&session, &len);
  g_assert_nonnull (hello);
  g_assert_cmpuint (len, ==, 78);
  for (guint i = 0; i < 28; i++) g_assert_cmpuint (session.client_random[i + 4], ==, i);
  g_assert_cmpmem (hello + 15, 32, session.client_random, 32);

  guint8 host_part[16] = {0}, gwk[32], sign[32], osb[32];
  inject (NO_FAILURE, 1);
  g_assert_true (validity_pairing_derive_shared_keys (host_part, gwk, sign));
  assert_hex (gwk, 32, "60ca53d77154326e0c034ede187264eb621185238b28ed01bc17c5989283fb20");
  assert_hex (sign, 32, "3603ab9479d072e9b1cddf6f7ba71bba9af136921100162b8b2c1213ac8e0816");
  g_assert_true (validity_pairing_derive_osb (host_part, NULL, 0, osb));
  assert_hex (osb, 32, "f1ce4d14628a93c1093d59b434720ffb07d9045f0d5fd0ddd4c75d0b94881d01");
  g_assert_true (validity_pairing_derive_osb (host_part, message, sizeof (message), osb));
  assert_hex (osb, 32, "50d5859a626d1580d23ab0cf5fa29316ae52e5994caedc0b8254d40c1afa3c56");
  const guint ordinals[] = {1, 3, 5};
  for (guint i = 0; i < G_N_ELEMENTS (ordinals); i++)
    {
      inject (HMAC_FAILURE, ordinals[i]);
      memset (gwk, 0xa5, sizeof (gwk)); memset (sign, 0xa5, sizeof (sign));
      if (ordinals[i] <= 4)
        {
          g_assert_false (validity_pairing_derive_shared_keys (host_part, gwk, sign));
          assert_zero (gwk, sizeof (gwk)); assert_zero (sign, sizeof (sign));
        }
      for (guint tag = 0; tag < 2; tag++)
        {
          inject (HMAC_FAILURE, ordinals[i]);
          memset (osb, 0xa5, sizeof (osb));
          g_assert_false (validity_pairing_derive_osb (host_part, tag ? message : NULL, tag ? sizeof (message) : 0, osb));
          assert_zero (osb, sizeof (osb));
        }
    }

}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/validity/crypto/prf-keys", prf_and_keys);
  g_test_add_func ("/validity/crypto/records", records);
  g_test_add_func ("/validity/crypto/ecdh", ecdh);
  g_test_add_func ("/validity/crypto/transcript", transcript);
  g_test_add_func ("/validity/crypto/client-hello-pairing", client_hello_and_pairing);
  return g_test_run ();
}
