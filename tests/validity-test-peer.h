/* Generated independent peer and temporary snapshot fixtures; shared by the
 * cached child and composed native OPEN proofs. No driver crypto is used by
 * the peer, and no source store survives snapshot construction.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once

typedef enum { TEST_TLS_OK, TEST_TLS_BAD_VERIFY, TEST_TLS_BAD_FINISHED, TEST_TLS_BAD_MAC } TestTlsFault;
typedef struct {
  EVP_PKEY *host, *peer;
  guint8 certificate[184], random[32], master[48], keys[128];
  GByteArray *transcript, *first, *final;
} TestTlsPeer;
static const gchar *names[] = {"cert-blob", "host-key.pem", "device-ecdh-pubkey.bin", "host-uuid", "pair-uuid"};
static guint test_read16 (const guint8 *p) { return p[0]*256u+p[1]; }
static guint test_read24 (const guint8 *p) { return p[0]*65536u+p[1]*256u+p[2]; }
static void append (GByteArray *a, const guint8 *p, gsize n) { g_byte_array_append (a,p,n); }
static void digest (const guint8 *p, gsize n, guint8 out[32])
{ unsigned int size; g_assert_cmpint (EVP_Digest (p,n,out,&size,EVP_sha256 (),NULL), ==, 1); g_assert_cmpuint (size, ==, 32); }
static void mac (const guint8 *key, gsize nk, const guint8 *p, gsize n, guint8 out[32])
{ unsigned int size; g_assert_nonnull (HMAC (EVP_sha256 (),key,nk,p,n,out,&size)); g_assert_cmpuint (size, ==, 32); }
static void
test_tls_prf (const guint8 *key, gsize nk, const char *label, const guint8 *seed, gsize ns,
          guint8 *out, gsize n)
{
  gsize size = strlen (label)+ns;
  g_autofree guint8 *base = g_malloc (size), *input = g_malloc (32+size);
  guint8 a[32], block[32];
  memcpy (base,label,strlen (label)); memcpy (base+strlen (label),seed,ns);
  mac (key,nk,base,size,a);
  for (gsize off=0; off<n; off+=32)
    {
      memcpy (input,a,32); memcpy (input+32,base,size);
      mac (key,nk,input,size+32,block); memcpy (out+off,block,MIN (32,n-off));
      mac (key,nk,a,32,a);
    }
}

static void
test_tls_keys (TestTlsPeer *tls, const guint8 point[65])
{
  OSSL_PARAM params[] = {
    OSSL_PARAM_construct_utf8_string (OSSL_PKEY_PARAM_GROUP_NAME, (char *) "prime256v1", 0),
    OSSL_PARAM_construct_octet_string (OSSL_PKEY_PARAM_PUB_KEY, (void *)point, 65),
    OSSL_PARAM_construct_end ()
  };
  EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name (NULL,"EC",NULL);
  EVP_PKEY *ephemeral = NULL;
  g_assert_cmpint (EVP_PKEY_fromdata_init (import), ==, 1);
  g_assert_cmpint (EVP_PKEY_fromdata (import,&ephemeral,EVP_PKEY_PUBLIC_KEY,params), ==, 1);
  EVP_PKEY_CTX *derive = EVP_PKEY_CTX_new (tls->peer,NULL);
  guint8 secret[32], seed[64]; size_t n = sizeof secret;
  g_assert_cmpint (EVP_PKEY_derive_init (derive), ==, 1);
  g_assert_cmpint (EVP_PKEY_derive_set_peer (derive,ephemeral), ==, 1);
  g_assert_cmpint (EVP_PKEY_derive (derive,secret,&n), ==, 1);
  g_assert_cmpuint (n, ==, 32);
  memcpy (seed,tls->random,32); memcpy (seed+32,tls->first->data+11,32);
  test_tls_prf (secret,32,"master secret",seed,64,tls->master,48);
  test_tls_prf (tls->master,48,"key expansion",seed,64,tls->keys,128);
  EVP_PKEY_CTX_free (derive); EVP_PKEY_CTX_free (import); EVP_PKEY_free (ephemeral);
  OPENSSL_cleanse (secret,sizeof secret);
}

static GByteArray *
test_tls_record (TestTlsPeer *tls, guint8 type, const guint8 *plain, gsize n)
{
  guint8 header[5] = {type,3,3,n>>8,n}, tag[32], iv[16] = {0};
  GByteArray *body = g_byte_array_new (), *record = g_byte_array_new ();
  append (body,header,5); append (body,plain,n); mac (tls->keys+32,32,body->data,body->len,tag);
  g_byte_array_set_size (body,0); append (body,plain,n); append (body,tag,32);
  guint8 pad = 15-(body->len%16);
  for (guint i=0; i<=pad; i++) append (body,&pad,1);
  g_autofree guint8 *encrypted = g_malloc (body->len+16); int size, tail;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new ();
  g_assert_cmpint (EVP_EncryptInit_ex (ctx,EVP_aes_256_cbc (),NULL,tls->keys+96,iv), ==, 1);
  g_assert_cmpint (EVP_CIPHER_CTX_set_padding (ctx,0), ==, 1);
  g_assert_cmpint (EVP_EncryptUpdate (ctx,encrypted,&size,body->data,body->len), ==, 1);
  g_assert_cmpint (EVP_EncryptFinal_ex (ctx,encrypted+size,&tail), ==, 1);
  header[3] = (size+tail+16)>>8; header[4] = size+tail+16;
  append (record,header,5); append (record,iv,16); append (record,encrypted,size+tail);
  EVP_CIPHER_CTX_free (ctx); g_byte_array_unref (body); return record;
}

static GByteArray *
test_tls_read_record (TestTlsPeer *tls, const guint8 *record, gsize size, guint8 type)
{
  g_assert_cmpuint (size, >=, 37);
  g_assert_cmpuint (record[0], ==, type);
  g_assert_cmpuint (test_read16 (record+1), ==, 0x0303);
  g_assert_cmpuint (test_read16 (record+3), ==, size-5);
  gsize ciphertext = size-21;
  g_assert_cmpuint (ciphertext%16, ==, 0);
  GByteArray *decoded = g_byte_array_sized_new (ciphertext+16);
  g_byte_array_set_size (decoded,ciphertext+16);
  int n, tail;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new ();
  g_assert_cmpint (EVP_DecryptInit_ex (ctx,EVP_aes_256_cbc (),NULL,tls->keys+64,record+5), ==, 1);
  g_assert_cmpint (EVP_CIPHER_CTX_set_padding (ctx,0), ==, 1);
  g_assert_cmpint (EVP_DecryptUpdate (ctx,decoded->data,&n,record+21,ciphertext), ==, 1);
  g_assert_cmpint (EVP_DecryptFinal_ex (ctx,decoded->data+n,&tail), ==, 1);
  g_assert_cmpint (n+tail, ==, ciphertext);
  guint padding = decoded->data[ciphertext-1]+1;
  g_assert_cmpuint (padding+32, <=, ciphertext);
  for (guint i=0; i<padding; i++)
    g_assert_cmpuint (decoded->data[ciphertext-1-i], ==, padding-1);
  gsize plain = ciphertext-padding-32;
  guint8 header[] = {type,3,3,plain>>8,plain}, expected[32];
  GByteArray *auth = g_byte_array_new ();
  append (auth,header,5); append (auth,decoded->data,plain);
  mac (tls->keys,32,auth->data,auth->len,expected);
  g_assert_cmpmem (expected,32,decoded->data+plain,32);
  g_byte_array_unref (auth); EVP_CIPHER_CTX_free (ctx);
  g_byte_array_set_size (decoded,plain); return decoded;
}

static void
test_tls_client_finished (TestTlsPeer *tls, const guint8 *record, gsize size, const guint8 hash[32])
{
  g_assert_cmpuint (size, ==, 85);
  GByteArray *decoded = test_tls_read_record (tls,record,size,0x16);
  g_assert_cmpuint (decoded->len, ==, 16);
  const guint8 prefix[] = {0x14,0,0,12};
  g_assert_cmpmem (decoded->data,4,prefix,4);
  guint8 expected[12];
  test_tls_prf (tls->master,48,"client finished",hash,32,expected,12);
  g_assert_cmpmem (decoded->data+4,12,expected,12);
  g_byte_array_unref (decoded);
}

static void
test_tls_first (TestTlsPeer *tls, const guint8 *packet, gsize size, guint sid)
{
  const guint8 prefix[] = {0x44,0,0,0,0x16,3,3};
  g_assert_cmpmem (packet,7,prefix,7); g_assert_cmpuint (test_read16 (packet+7), ==, size-9);
  g_assert_cmpuint (packet[9], ==, 1); g_assert_cmpuint (test_read24 (packet+10), ==, size-13);
  g_assert_cmpuint (test_read16 (packet+13), ==, 0x0303);
  memcpy (tls->random,packet+15,32); append (tls->transcript,packet+9,size-9);
  g_assert_cmpuint (sid, <=, 32);
  guint8 response[99] = {0x16,3,3,0,50+sid, 2,0,0,38+sid, 3,3};
  for (guint i=0; i<32; i++) response[11+i] = i+0x80;
  response[43] = sid;
  memset (response+44,0x77,sid);
  const guint8 rest[] = {0xc0,5,0, 0x0d,0,0,4,1,0x40,0,0, 0x0e,0,0,0};
  memcpy (response+44+sid,rest,sizeof rest);
  tls->first = g_byte_array_new (); append (tls->first,response,59+sid);
  /* TLS length includes SH(42+sid), CR(8), SHD(4). */
  tls->first->data[4] = 54+sid;
  append (tls->transcript,tls->first->data+5,tls->first->len-5);
}

static void
test_tls_second (TestTlsPeer *tls, const guint8 *packet, gsize size, TestTlsFault fault)
{
  g_assert_cmpuint (packet[0], ==, 0x44); g_assert_cmpuint (packet[4], ==, 0x16);
  gsize end = 9+test_read16 (packet+7), off = 9;
  g_assert_cmpuint (end+6+85, ==, size);
  g_assert_cmpuint (packet[off], ==, 0x0b); g_assert_cmpuint (test_read24 (packet+off+1), ==, 192);
  const guint8 framing[] = {0,0,0xb8,0,0,0xb8};
  g_assert_cmpmem (packet+off+4,6,framing,6);
  g_assert_cmpmem (packet+off+10,2,tls->random+4,2);
  g_assert_cmpmem (packet+off+12,184,tls->certificate,184);
  append (tls->transcript,packet+off,196); off+=196;
  g_assert_cmpuint (packet[off], ==, 0x10); g_assert_cmpuint (test_read24 (packet+off+1), ==, 65);
  g_assert_cmpuint (packet[off+4], ==, 4); test_tls_keys (tls,packet+off+4);
  append (tls->transcript,packet+off,69); off+=69;
  guint8 hash[32]; digest (tls->transcript->data,tls->transcript->len,hash);
  g_assert_cmpuint (packet[off], ==, 0x0f); gsize signature = test_read24 (packet+off+1);
  g_assert_cmpuint (off+4+signature, ==, end);
  EVP_PKEY_CTX *verify = EVP_PKEY_CTX_new (tls->host,NULL);
  g_assert_cmpint (EVP_PKEY_verify_init (verify), ==, 1);
  g_assert_cmpint (EVP_PKEY_CTX_set_signature_md (verify,EVP_sha256 ()), ==, 1);
  g_assert_cmpint (EVP_PKEY_verify (verify,packet+off+4,signature,hash,32), ==, 1);
  EVP_PKEY_CTX_free (verify); append (tls->transcript,packet+off,4+signature);
  digest (tls->transcript->data,tls->transcript->len,hash);
  const guint8 ccs[] = {0x14,3,3,0,1,1}; g_assert_cmpmem (packet+end,6,ccs,6);
  test_tls_client_finished (tls,packet+end+6,size-end-6,hash);
  guint8 finished[16] = {0x14,0,0,12};
  test_tls_prf (tls->master,48,"server finished",hash,32,finished+4,12);
  if (fault == TEST_TLS_BAD_VERIFY) finished[4]^=1;
  if (fault == TEST_TLS_BAD_FINISHED) finished[0]=1;
  GByteArray *record = test_tls_record (tls,0x16,finished,sizeof finished);
  tls->final = g_byte_array_new (); append (tls->final,ccs,6); append (tls->final,record->data,record->len);
  g_byte_array_unref (record);
  if (fault == TEST_TLS_BAD_MAC) tls->final->data[30]^=1;
}

/* Write the pairing store a driver paired with this peer would hold. */
static void
test_tls_write_store (TestTlsPeer *tls, const gchar *store)
{
  GError *error=NULL;
  guint8 public[64], uuid[16]={0x42};
  g_assert_true (validity_pairing_get_pubkey_xy (tls->peer,public,public+32,NULL));
  BIO *bio=BIO_new (BIO_s_mem ()); g_assert_cmpint (PEM_write_bio_PrivateKey (bio,tls->host,NULL,NULL,0,NULL,NULL), ==, 1);
  char *pem; long size=BIO_get_mem_data (bio,&pem);
  const guint8 *bytes[] = {tls->certificate,(guint8 *)pem,public,uuid,uuid};
  gsize sizes[] = {184,size,64,16,16};
  for (guint i=0; i<5; i++)
    { g_autofree gchar *path=g_build_filename (store,names[i],NULL); g_assert_true (g_file_set_contents (path,(const gchar *)bytes[i],sizes[i],&error)); g_assert_no_error (error); }
  BIO_free (bio);
}

#ifndef TEST_TLS_PEER_ONLY
static ValidityPairingSnapshot *
test_tls_snapshot (TestTlsPeer *tls)
{
  GError *error=NULL; gchar *store=g_dir_make_tmp ("validity-cached-tls-XXXXXX",&error);
  g_assert_no_error (error); g_assert_true (g_setenv ("VALIDITY0088_STORAGE_DIR",store,TRUE));
  test_tls_write_store (tls,store);
  ValidityPairingSnapshot *snapshot=NULL;
  g_assert_true (validity_pairing_snapshot_load (&snapshot,&error)); g_assert_no_error (error);
  for (guint i=0; i<5; i++)
    { g_autofree gchar *path=g_build_filename (store,names[i],NULL); g_assert_cmpint (g_remove (path), ==, 0); }
  g_assert_cmpint (g_rmdir (store), ==, 0); g_free (store); return snapshot;
}
#endif

static void test_tls_reset (TestTlsPeer *tls)
{
  g_clear_pointer (&tls->transcript,g_byte_array_unref);
  g_clear_pointer (&tls->first,g_byte_array_unref);
  g_clear_pointer (&tls->final,g_byte_array_unref);
  tls->transcript=g_byte_array_new ();
}
/* Pair the two keys: the host's public key goes into the certificate. */
static void test_tls_adopt (TestTlsPeer *tls, EVP_PKEY *host, EVP_PKEY *peer)
{
  tls->host=host; tls->peer=peer;
  g_assert_nonnull (tls->host); g_assert_nonnull (tls->peer); guint8 point[64];
  g_assert_true (validity_pairing_get_pubkey_xy (tls->host,point,point+32,NULL));
  for (guint i=0; i<32; i++) { tls->certificate[8+i]=point[31-i]; tls->certificate[76+i]=point[63-i]; }
  test_tls_reset (tls);
}
static void test_tls_init (TestTlsPeer *tls)
{
  test_tls_adopt (tls,EVP_PKEY_Q_keygen (NULL,NULL,"EC","prime256v1"),EVP_PKEY_Q_keygen (NULL,NULL,"EC","prime256v1"));
}
static void test_tls_clear (TestTlsPeer *tls)
{
  test_tls_reset (tls); g_clear_pointer (&tls->transcript,g_byte_array_unref);
  EVP_PKEY_free (tls->host); EVP_PKEY_free (tls->peer); OPENSSL_cleanse (tls,sizeof *tls);
}
