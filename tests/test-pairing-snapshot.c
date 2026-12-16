/* Native Cached Session Admission: fabricated stores and generated keys only.
 * Include the actual owner so ordinary and UBSan lanes exercise its admission.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define VALIDITY0088_RESEARCH
#include "validity-commands.c"
#include "validity-pairing.c"
#include <openssl/param_build.h>

static const gchar *names[] = {
  "cert-blob", "host-key.pem", "device-ecdh-pubkey.bin", "host-uuid", "pair-uuid"
};
static const gsize sizes[] = {184, 0, 64, 16, 16};
static gchar *store;
static GBytes *files[5];
static EVP_PKEY *host;

static gchar *path_for (guint i) { return g_build_filename (store, names[i], NULL); }

static void
write_bytes (guint i, const guint8 *data, gsize size)
{
  g_autofree gchar *path = path_for (i);
  GError *error = NULL;
  g_assert_true (g_file_set_contents (path, (const gchar *) data, size, &error));
  g_assert_no_error (error);
}

static GBytes *
key_pem (EVP_PKEY *key, gboolean traditional, gboolean encrypted, gboolean public_only)
{
  BIO *bio = BIO_new (BIO_s_mem ());
  g_assert_nonnull (bio);
  if (public_only)
    g_assert_cmpint (PEM_write_bio_PUBKEY (bio, key), ==, 1);
  else if (traditional)
    g_assert_cmpint (PEM_write_bio_PrivateKey_traditional (bio, key,
                       encrypted ? EVP_aes_256_cbc () : NULL,
                       encrypted ? (guint8 *) "synthetic-password" : NULL, 18, NULL, NULL), ==, 1);
  else
    g_assert_cmpint (PEM_write_bio_PKCS8PrivateKey (bio, key,
                      encrypted ? EVP_aes_256_cbc () : NULL,
                      encrypted ? "synthetic-password" : NULL, 18, NULL, NULL), ==, 1);
  char *data;
  long size = BIO_get_mem_data (bio, &data);
  GBytes *result = g_bytes_new (data, size);
  BIO_free (bio);
  return result;
}

static void
write_pem (EVP_PKEY *key, gboolean traditional, gboolean encrypted, gboolean public_only)
{
  GBytes *pem = key_pem (key, traditional, encrypted, public_only);
  gsize size;
  const guint8 *data = g_bytes_get_data (pem, &size);
  write_bytes (1, data, size);
  g_bytes_unref (pem);
}

static void
restore_store (void)
{
  g_assert_cmpint (g_mkdir_with_parents (store, 0700), ==, 0);
  for (guint i = 0; i < G_N_ELEMENTS (names); i++)
    {
      g_autofree gchar *path = path_for (i);
      g_remove (path);
      g_rmdir (path);
      gsize size;
      const guint8 *data = g_bytes_get_data (files[i], &size);
      write_bytes (i, data, size);
    }
}

/* Assert no source content, length or mtime changes and no new entries. */
static ValidityPairingSnapshot *
load_checked (gboolean expected)
{
  struct stat before[5];
  GBytes *contents[5] = {0};
  guint entries_before = 0, entries_after = 0;
  GDir *dir = g_dir_open (store, 0, NULL);
  if (dir)
    {
      while (g_dir_read_name (dir)) entries_before++;
      g_dir_close (dir);
    }
  for (guint i = 0; i < G_N_ELEMENTS (names); i++)
    {
      g_autofree gchar *path = path_for (i);
      memset (&before[i], 0, sizeof (before[i]));
      if (lstat (path, &before[i]) == 0 && S_ISREG (before[i].st_mode))
        {
          gchar *data;
          gsize size;
          g_assert_true (g_file_get_contents (path, &data, &size, NULL));
          contents[i] = g_bytes_new_take (data, size);
        }
    }
  ValidityPairingSnapshot *snapshot = (void *) 1;
  GError *error = NULL;
  g_assert_cmpint (validity_pairing_snapshot_load (&snapshot, &error), ==, expected);
  if (expected)
    {
      g_assert_no_error (error);
      g_assert_nonnull (snapshot);
    }
  else
    {
      g_assert_nonnull (error);
      g_assert_null (snapshot);
      g_clear_error (&error);
    }
  for (guint i = 0; i < G_N_ELEMENTS (names); i++)
    {
      g_autofree gchar *path = path_for (i);
      struct stat after;
      int result = lstat (path, &after);
      if (before[i].st_mode == 0) g_assert_cmpint (result, ==, -1);
      else
        {
          g_assert_cmpint (result, ==, 0);
          g_assert_cmpuint (after.st_mode, ==, before[i].st_mode);
          g_assert_cmpint (after.st_size, ==, before[i].st_size);
          g_assert_cmpint (after.st_mtim.tv_sec, ==, before[i].st_mtim.tv_sec);
          g_assert_cmpint (after.st_mtim.tv_nsec, ==, before[i].st_mtim.tv_nsec);
          if (contents[i])
            {
              gchar *data;
              gsize size, original_size;
              const guint8 *original = g_bytes_get_data (contents[i], &original_size);
              g_assert_true (g_file_get_contents (path, &data, &size, NULL));
              g_assert_cmpmem (data, size, original, original_size);
              g_free (data);
              g_bytes_unref (contents[i]);
            }
        }
    }
  dir = g_dir_open (store, 0, NULL);
  if (dir)
    {
      while (g_dir_read_name (dir)) entries_after++;
      g_dir_close (dir);
    }
  g_assert_cmpuint (entries_after, ==, entries_before);
  return snapshot;
}

static void
success (void)
{
  for (guint variant = 0; variant < 3; variant++)
    {
      restore_store ();
      write_pem (host, variant == 1, FALSE, FALSE);
      if (variant == 2)
        {
          guint8 padded[4096];
          memset (padded, ' ', sizeof (padded));
          gsize size;
          const guint8 *pem = g_bytes_get_data (files[1], &size);
          memcpy (padded + 2, pem, size);
          write_bytes (1, padded, sizeof (padded));
        }
      ValidityPairingSnapshot *snapshot = load_checked (TRUE);
      ValidityPairingSnapshotView view = validity_pairing_snapshot_get_view (snapshot);
      g_assert_cmpmem (view.cert_blob, 184, g_bytes_get_data (files[0], NULL), 184);
      g_assert_cmpmem (view.device_pubkey, 64, g_bytes_get_data (files[2], NULL), 64);
      g_assert_cmpmem (view.host_uuid, 16, view.pair_uuid, 16);
      /* Replace/delete every source after loading: views and key remain owned. */
      guint8 replacement = 0xff;
      for (guint i = 0; i < G_N_ELEMENTS (names); i++)
        {
          write_bytes (i, &replacement, 1);
          g_autofree gchar *path = path_for (i);
          g_assert_cmpint (g_remove (path), ==, 0);
        }
      g_assert_cmpmem (view.cert_blob, 184, g_bytes_get_data (files[0], NULL), 184);
      g_assert_cmpmem (view.device_pubkey, 64, g_bytes_get_data (files[2], NULL), 64);
      g_assert_cmpmem (view.host_uuid, 16, g_bytes_get_data (files[3], NULL), 16);
      g_assert_cmpmem (view.pair_uuid, 16, g_bytes_get_data (files[4], NULL), 16);
      g_assert_true (snapshot_validate_key (view.host_key));
      validity_pairing_snapshot_free (snapshot);
    }
}

static void
file_admission (void)
{
  for (guint i = 0; i < G_N_ELEMENTS (names); i++)
    for (guint variant = 0; variant < 5; variant++)
      {
        restore_store ();
        g_autofree gchar *path = path_for (i);
        g_assert_cmpint (g_remove (path), ==, 0);
        if (variant == 1 || variant == 2)
          {
            gsize size = variant == 1 ? (i == 1 ? 0 : sizes[i] - 1)
                                      : (i == 1 ? 4097 : sizes[i] + 1);
            g_autofree guint8 *data = g_malloc0 (MAX (size, 1));
            write_bytes (i, data, size);
          }
        else if (variant == 3) g_assert_cmpint (g_mkdir (path, 0700), ==, 0);
        else if (variant == 4) g_assert_cmpint (mkfifo (path, 0600), ==, 0);
        load_checked (FALSE);
      }
}

static EVP_PKEY *
inconsistent_private_key (void)
{
  guint8 point[65] = {4};
  g_assert_true (validity_pairing_get_pubkey_xy (host, point + 1, point + 33, NULL));
  BIGNUM *private = BN_new ();
  g_assert_cmpint (BN_one (private), ==, 1);
  OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new ();
  g_assert_cmpint (OSSL_PARAM_BLD_push_utf8_string (builder, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0), ==, 1);
  g_assert_cmpint (OSSL_PARAM_BLD_push_octet_string (builder, OSSL_PKEY_PARAM_PUB_KEY, point, 65), ==, 1);
  g_assert_cmpint (OSSL_PARAM_BLD_push_BN (builder, OSSL_PKEY_PARAM_PRIV_KEY, private), ==, 1);
  OSSL_PARAM *params = OSSL_PARAM_BLD_to_param (builder);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name (NULL, "EC", NULL);
  EVP_PKEY *key = NULL;
  g_assert_cmpint (EVP_PKEY_fromdata_init (ctx), ==, 1);
  g_assert_cmpint (EVP_PKEY_fromdata (ctx, &key, EVP_PKEY_KEYPAIR, params), ==, 1);
  EVP_PKEY_CTX_free (ctx);
  OSSL_PARAM_free (params);
  OSSL_PARAM_BLD_free (builder);
  BN_clear_free (private);
  return key;
}

static void
credential_admission (void)
{
  EVP_PKEY *other[] = {
    EVP_PKEY_Q_keygen (NULL, NULL, "ED25519"),
    EVP_PKEY_Q_keygen (NULL, NULL, "EC", "secp384r1"),
    inconsistent_private_key ()
  };
  for (guint i = 0; i < G_N_ELEMENTS (other); i++)
    {
      g_assert_nonnull (other[i]);
      restore_store ();
      write_pem (other[i], FALSE, FALSE, FALSE);
      load_checked (FALSE);
      EVP_PKEY_free (other[i]);
    }
  for (guint variant = 0; variant < 11; variant++)
    {
      restore_store ();
      if (variant == 9) write_pem (host, TRUE, TRUE, FALSE);
      else if (variant == 10)
        {
          gsize size;
          const guint8 *pem = g_bytes_get_data (files[1], &size);
          g_autofree guint8 *prefixed = g_malloc (size + 21);
          memcpy (prefixed, "-----BEGIN ignored\n", 19);
          memcpy (prefixed + 19, pem, size);
          write_bytes (1, prefixed, size + 19);
        }
      else if (variant < 2) write_pem (host, FALSE, variant == 0, variant == 1);
      else if (variant < 6)
        {
          gsize size;
          const guint8 *pem = g_bytes_get_data (files[1], &size);
          GByteArray *bad = g_byte_array_new ();
          if (variant == 2) g_byte_array_append (bad, (guint8 *) "garbage\n", 8);
          g_byte_array_append (bad, pem, size);
          if (variant == 3) g_byte_array_append (bad, pem, size);
          if (variant == 4) g_byte_array_append (bad, (guint8 *) "garbage", 7);
          if (variant == 5) memset (bad->data + 30, '!', 10);
          write_bytes (1, bad->data, bad->len);
          g_byte_array_unref (bad);
        }
      else
        {
          guint i = variant == 6 ? 0 : variant == 7 ? 2 : 4;
          gsize size;
          const guint8 *original = g_bytes_get_data (files[i], &size);
          g_autofree guint8 *data = g_memdup2 (original, size);
          if (variant == 6) data[8] ^= 1;
          else if (variant == 7) memset (data, 0, size);
          else data[0] ^= 1;
          write_bytes (i, data, size);
        }
      load_checked (FALSE);
    }
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  GError *error = NULL;
  store = g_dir_make_tmp ("validity-snapshot-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (store);
  g_assert_true (g_setenv ("VALIDITY0088_STORAGE_DIR", store, TRUE));
  host = validity_pairing_generate_host_keypair (&error);
  g_assert_no_error (error);
  g_assert_nonnull (host);
  guint8 cert[184] = {0}, peer[64], uuid[16] = {0x42};
  g_assert_true (validity_pairing_get_pubkey_xy (host, peer, peer + 32, &error));
  for (guint i = 0; i < 32; i++) { cert[8 + i] = peer[31-i]; cert[76 + i] = peer[63-i]; }
  files[0] = g_bytes_new (cert, sizeof (cert));
  files[1] = key_pem (host, FALSE, FALSE, FALSE);
  files[2] = g_bytes_new (peer, sizeof (peer));
  files[3] = g_bytes_new (uuid, sizeof (uuid));
  files[4] = g_bytes_ref (files[3]);
  success ();
  file_admission ();
  credential_admission ();
  restore_store ();
  for (guint i = 0; i < G_N_ELEMENTS (names); i++)
    { g_autofree gchar *path = path_for (i); g_assert_cmpint (g_remove (path), ==, 0); }
  const gchar *old[] = {"device-already-paired", "host-part", "osb"};
  for (guint i = 0; i < G_N_ELEMENTS (old); i++)
    {
      g_autofree gchar *path = g_build_filename (store, old[i], NULL);
      g_assert_true (g_file_set_contents (path, "synthetic", 9, NULL));
      if (i == 0)
        {
          load_checked (FALSE);
          g_remove (path);
        }
    }
  write_bytes (0, cert, sizeof (cert));
  load_checked (FALSE);
  for (guint i = 0; i < G_N_ELEMENTS (old); i++)
    { g_autofree gchar *path = g_build_filename (store, old[i], NULL); g_remove (path); }
  { g_autofree gchar *path = path_for (0); g_remove (path); }
  g_assert_cmpint (g_rmdir (store), ==, 0);
  load_checked (FALSE);
  g_assert_false (g_file_test (store, G_FILE_TEST_EXISTS));
  for (guint i = 0; i < G_N_ELEMENTS (files); i++) g_bytes_unref (files[i]);
  EVP_PKEY_free (host);
  g_free (store);
  validity_pairing_snapshot_free (NULL);
  return 0;
}
