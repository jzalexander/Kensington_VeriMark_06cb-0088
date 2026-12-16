/* Native Cached Session Admission: real owners and SSMs, queued USB and an
 * independent generated peer. No cache, device, VM or vendor data is used.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define VALIDITY0088_RESEARCH
#include "drivers_api.h"
#include "validity.h"
#include "test-device-fake.h"
#include <openssl/hmac.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>

#include "validity-crypto.c"
#include "validity-commands.c"
#include "validity-pairing.c"

static void fake_submit (FpiUsbTransfer *, guint, GCancellable *, FpiUsbTransferCallback, gpointer);
static void tracked_cleanse (void *, size_t);
static int final_compare (const void *, const void *, size_t);
static guint8 *hello_packet (ValiditySession *, gsize *);
static guint8 *finished_packet (ValiditySession *, guint8, const guint8 *, gsize, gsize *);
static gboolean selected_cert (guint8 *, GError **);
static EVP_PKEY *selected_key (GError **);
static gchar *selected_store (void);
static GUsbDevice *disk_usb (FpDevice *);
static gboolean disk_transfer (GUsbDevice *, guint8, guint8 *, gsize, gsize *, guint, GCancellable *, GError **);
#define fpi_usb_transfer_submit fake_submit
#define OPENSSL_cleanse tracked_cleanse
#define CRYPTO_memcmp final_compare
#define validity_build_client_hello hello_packet
#define validity_encrypt_record finished_packet
#define validity_pairing_load_cert_blob selected_cert
#define validity_pairing_load_host_keypair selected_key
#define validity_pairing_get_storage_dir selected_store
#define fpi_device_get_usb_device disk_usb
#define g_usb_device_bulk_transfer disk_transfer
#include "validity-handshake.c"
#undef OPENSSL_cleanse
#undef CRYPTO_memcmp
#undef validity_build_client_hello
#undef validity_encrypt_record
#undef validity_pairing_load_cert_blob
#undef validity_pairing_load_host_keypair
#undef validity_pairing_get_storage_dir
#undef fpi_device_get_usb_device
#undef g_usb_device_bulk_transfer

typedef enum { SUCCESS, FRAMING, FINAL_FRAMING, BAD_MAC, BAD_VERIFY, BAD_FINISHED,
               IO_ERROR, EXTENT_ZERO, EXTENT_SHORT, EXTENT_OVER, CANCEL_CALLBACK,
               CANCEL_SUBMIT, CANCEL_PUBLICATION, REFUSE_ACTIVE, REFUSE_CIPHER, REFUSE_HASH,
               REFUSE_FRESH, REFUSE_CANCEL } Case;
typedef struct {
  ValiditySession destination, before;
  ValidityPairingSnapshot *snapshot;
  FpiSsm *child;
} Borrowed;
static struct {
  Case kind;
  guint at, variant, transfers, pending, cleaned, selector_calls;
  gboolean done, parent_done, legacy, disk;
  GCancellable *cancel;
  Borrowed *borrowed;
  GError *error;
} run;
#include "validity-test-peer.h"
static TestTlsPeer tls_peer;

/* These are compile-local traps: the legacy selector is only allowed in its
 * explicit shared-assembly proof, which supplies generated credentials. */
static gboolean selected_cert (guint8 *out, GError **e)
{ g_assert_true (run.legacy); run.selector_calls++; if (run.disk) return validity_pairing_load_cert_blob (out,e); memcpy (out, tls_peer.certificate, 184); return TRUE; }
static EVP_PKEY *selected_key (GError **e)
{ g_assert_true (run.legacy); run.selector_calls++; if (run.disk) return validity_pairing_load_host_keypair (e); EVP_PKEY_up_ref (tls_peer.host); return tls_peer.host; }
static gchar *selected_store (void)
{ g_assert_true (run.disk); return validity_pairing_get_storage_dir (); }
static GUsbDevice *disk_usb (FpDevice *dev)
{ g_assert_true (run.disk); g_assert_true (FP_IS_DEVICE (dev)); return NULL; }
static gboolean
disk_transfer (GUsbDevice *usb, guint8 endpoint, guint8 *data, gsize size,
               gsize *actual, guint timeout, GCancellable *cancel, GError **error)
{
  (void)usb; (void)timeout;
  g_assert_null (cancel);
  g_assert_true (run.disk); run.transfers++;
  if (endpoint == VALIDITY_EP_CMD_OUT)
    {
      if (run.transfers == 1) test_tls_first (&tls_peer,data,size,0);
      else { g_assert_cmpuint (run.transfers, ==, 3); test_tls_second (&tls_peer,data,size,TEST_TLS_OK); }
      *actual=size;
      if (run.variant >= 8 && run.transfers == (run.variant < 12 ? 1 : 3))
        {
          guint fault = (run.variant - 8) % 4;
          if (fault == 3)
            {
              g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_BROKEN_PIPE,
                                   "original USB failure");
              return FALSE;
            }
          *actual = fault == 0 ? size - 1 : fault == 1 ? 0 : size + 1;
        }
    }
  else
    {
      GByteArray *response=run.transfers == 2 ? tls_peer.first : tls_peer.final;
      g_assert_cmpuint (size, >=, response->len); memcpy (data,response->data,response->len); *actual=response->len;
    }
  return TRUE;
}
static void tracked_cleanse (void *p, size_t size)
{ if (size == sizeof (ValidityStrictTls)) run.cleaned++; OPENSSL_cleanse (p, size); }
static int final_compare (const void *a, const void *b, size_t n)
{ int result = CRYPTO_memcmp (a, b, n); if (run.kind == CANCEL_PUBLICATION) g_cancellable_cancel (run.cancel); return result; }
static guint8 *hello_packet (ValiditySession *s, gsize *n)
{ guint8 *p = validity_build_client_hello (s, n); if (run.kind == CANCEL_SUBMIT && run.at == 1) g_cancellable_cancel (run.cancel); return p; }
static guint8 *finished_packet (ValiditySession *s, guint8 t, const guint8 *p, gsize n, gsize *out)
{ guint8 *r = validity_encrypt_record (s,t,p,n,out); if (run.kind == CANCEL_SUBMIT && run.at == 3) g_cancellable_cancel (run.cancel); return r; }

static void
malform_first (GByteArray *a)
{
  switch (run.variant)
    {
    case 0: a->data[0]=0x15; break; /* alert, no retry */
    case 1: a->data[2]=1; break;
    case 2: a->data[4]--; break;
    case 3: a->data[5]=0x0b; break; /* fresh pair */
    case 4: a->data[47]=2; break; /* duplicate/reordered */
    case 5: a->data[43]=33; break;
    case 6: a->data[46]=1; break; /* compression */
    case 7: a->data[45]=6; break; /* suite */
    case 8: a->data[9]=1; break; /* ServerHello version */
    case 9: a->data[53]=1; break; /* request authority length */
    case 10: a->data[58]=1; break; /* nonempty SHD/truncation */
    case 11: a->data[8]++; a->data[4]++; g_byte_array_set_size (a,a->len+1); memmove (a->data+48,a->data+47,a->len-48); a->data[47]=0; break;
    case 12: g_byte_array_set_size (a,a->len-1); break;
    case 13: append (a,(const guint8 *)"x",1); a->data[4]++; break;
    default: g_assert_not_reached ();
    }
}

static gboolean
complete_transfer (gpointer data)
{
  FpiUsbTransfer *t = data; GError *error = NULL;
  g_assert_cmpuint (run.pending, ==, 1); run.pending--;
  g_assert_false (run.parent_done); g_assert_nonnull (run.borrowed->child);
  g_assert_cmpint (fpi_device_get_current_action (t->device), ==, FPI_DEVICE_ACTION_OPEN);
  t->actual_length=t->length;
  if (t->endpoint == VALIDITY_EP_CMD_OUT)
    {
      if (run.transfers == 1) test_tls_first (&tls_peer,t->buffer,t->length,run.kind == SUCCESS && run.variant == 1 ? 32 : 0);
      else test_tls_second (&tls_peer,t->buffer,t->length,run.kind == BAD_VERIFY ? TEST_TLS_BAD_VERIFY : run.kind == BAD_FINISHED ? TEST_TLS_BAD_FINISHED : run.kind == BAD_MAC ? TEST_TLS_BAD_MAC : TEST_TLS_OK);
    }
  else
    {
      GByteArray *response = run.transfers == 2 ? tls_peer.first : tls_peer.final;
      if (run.kind == FRAMING && run.transfers == 2) malform_first (response);
      if (run.kind == FINAL_FRAMING && run.transfers == 4)
        {
          if (run.variant == 0) response->data[5]=0;
          if (run.variant == 1) response->data[7]=1;
          if (run.variant == 2) response->data[10]--;
          if (run.variant == 3) append (response,(const guint8 *)"x",1);
          if (run.variant == 4) response->data[0]=0x15;
          if (run.variant == 5) response->data[6]=0x17;
        }
      memcpy (t->buffer,response->data,response->len); t->actual_length=response->len;
    }
  if (run.transfers == run.at)
    {
      if (run.kind == IO_ERROR) error=g_error_new_literal (G_IO_ERROR,G_IO_ERROR_FAILED,"synthetic transport failure");
      if (run.kind == EXTENT_ZERO) t->actual_length=0;
      if (run.kind == EXTENT_SHORT) t->actual_length--;
      if (run.kind == EXTENT_OVER) t->actual_length=t->length+1;
      if (run.kind == CANCEL_CALLBACK) g_cancellable_cancel (run.cancel);
    }
  t->callback (t,t->device,t->user_data,error);
  fpi_usb_transfer_unref (t); return G_SOURCE_REMOVE;
}

static void
fake_submit (FpiUsbTransfer *t, guint timeout, GCancellable *cancel,
             FpiUsbTransferCallback cb, gpointer data)
{
  g_assert_cmpuint (timeout, ==, 5000); g_assert_true (cancel == run.cancel);
  g_assert_false (g_cancellable_is_cancelled (cancel));
  g_assert_cmpuint (run.pending, ==, 0); g_assert_cmpuint (run.transfers, <, 4);
  g_assert_nonnull (run.borrowed->child); g_assert_cmpint (t->type, ==, FP_TRANSFER_BULK);
  g_assert_cmpuint (t->endpoint, ==, run.transfers%2 ? 0x81 : 1);
  if (t->endpoint == 0x81) g_assert_cmpint (t->length, ==, VALIDITY_MAX_RECV_LEN);
  run.transfers++; run.pending++; t->callback=cb; t->user_data=data;
  g_idle_add (complete_transfer,t);
}

static void
parent_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  (void)ssm; Borrowed *b=run.borrowed; run.parent_done=TRUE;
  g_assert_null (b->child); g_assert_cmpuint (run.pending, ==, 0);
  g_assert_cmpuint (run.cleaned, ==, run.kind >= REFUSE_ACTIVE ? 0 : 1);
  if (error == NULL)
    {
      g_assert_true (b->destination.cipher_active); g_assert_nonnull (b->destination.handshake_hash_ctx);
      g_assert_cmpmem (b->destination.master_secret,48,tls_peer.master,48);
      for (guint i=0; i<32; i++) g_assert_cmpuint (b->destination.ephemeral_priv[i], ==, 0);
    }
  else
    {
      g_assert_cmpmem (&b->destination,sizeof b->destination,&b->before,sizeof b->before);
      run.error=g_error_copy (error);
    }
  /* Parent is allowed to free every borrowed object synchronously here. */
  if (run.kind == REFUSE_HASH) b->destination.handshake_hash_ctx=NULL;
  if (run.kind == REFUSE_FRESH) b->destination.fresh_pair_cert_body=NULL;
  validity_session_clear (&b->destination); validity_pairing_snapshot_free (b->snapshot);
  g_free (b); run.borrowed=NULL; fpi_device_open_complete (device,error);
}

static void
parent_state (FpiSsm *ssm, FpDevice *device)
{
  (void)device;
  if (fpi_ssm_get_cur_state (ssm) == 1) { fpi_ssm_mark_completed (ssm); return; }
  Borrowed *b=run.borrowed; GError *error=NULL;
  if (run.kind == REFUSE_ACTIVE) b->child=(gpointer)1;
  if (run.kind == REFUSE_CIPHER) b->destination.cipher_active=TRUE;
  if (run.kind == REFUSE_HASH) b->destination.handshake_hash_ctx=(gpointer)1;
  if (run.kind == REFUSE_FRESH) b->destination.fresh_pair_cert_body=(gpointer)1;
  if (run.kind == REFUSE_CANCEL) g_cancellable_cancel (run.cancel);
  b->before=b->destination;
  if (!validity_start_strict_tls_handshake (ssm,b->snapshot,&b->destination,&b->child,&error))
    {
      if (run.kind == REFUSE_ACTIVE) { g_assert_true (b->child == (gpointer)1); b->child=NULL; }
      fpi_ssm_mark_failed (ssm,error); return;
    }
  if (run.borrowed == NULL) return; /* Child may fail before its first submit. */
  FpiSsm *active=b->child;
  if (active != NULL)
    {
      g_assert_false (validity_start_strict_tls_handshake (ssm,b->snapshot,&b->destination,&b->child,&error));
      g_assert_error (error,G_IO_ERROR,G_IO_ERROR_BUSY); g_clear_error (&error);
      g_assert_true (active == b->child);
    }
}
static void fake_open (FpDevice *device)
{ run.cancel=fpi_device_get_cancellable (device); fpi_ssm_start (fpi_ssm_new (device,parent_state,2),parent_done); }
static void fake_close (FpDevice *device) { fpi_device_close_complete (device,NULL); }
static void open_done (GObject *o, GAsyncResult *r, gpointer data)
{
  (void)data; GError *error=NULL; gboolean success=fp_device_open_finish (FP_DEVICE (o),r,&error);
  g_assert_true (success == (run.kind == SUCCESS)); g_clear_error (&error); run.done=TRUE;
}

static void
exercise (Case kind, guint at, guint variant)
{
  memset (&run,0,sizeof run); run.kind=kind; run.at=at; run.variant=variant;
  run.borrowed=g_new0 (Borrowed,1); run.borrowed->snapshot=test_tls_snapshot (&tls_peer);
  memset (run.borrowed->destination.master_secret,0x99,48); /* stale session secrets must not be copied */
  test_tls_reset (&tls_peer);
  FpDeviceClass *klass=g_type_class_ref (FPI_TYPE_DEVICE_FAKE); klass->open=fake_open; klass->close=fake_close;
  g_autoptr(FpDevice) device=g_object_new (FPI_TYPE_DEVICE_FAKE,NULL);
  fp_device_open (device,NULL,open_done,NULL);
  while (!run.done) g_main_context_iteration (NULL,TRUE);
  if (kind == SUCCESS) { g_assert_cmpuint (run.transfers, ==, 4); g_assert_true (fp_device_close_sync (device,NULL,NULL)); }
  else g_assert_nonnull (run.error);
  g_assert_cmpuint (run.selector_calls, ==, 0);
  g_clear_error (&run.error);
  g_type_class_unref (klass);
}
static void success (void) { exercise (SUCCESS,0,0); exercise (SUCCESS,0,1); }
static void refusals (void)
{
  for (Case c=REFUSE_ACTIVE; c<=REFUSE_CANCEL; c++) exercise (c,0,0);
  /* No OPEN action: refusal must not touch the parent, slot or destination. */
  g_autoptr(FpDevice) device=g_object_new (FPI_TYPE_DEVICE_FAKE,NULL);
  FpiSsm *parent=fpi_ssm_new (device,parent_state,2), *slot=NULL;
  ValidityPairingSnapshot *snapshot=test_tls_snapshot (&tls_peer); ValiditySession s={0}; GError *error=NULL;
  g_assert_false (validity_start_strict_tls_handshake (parent,snapshot,&s,&slot,&error));
  g_assert_error (error,G_IO_ERROR,G_IO_ERROR_NOT_INITIALIZED); g_assert_null (slot);
  g_clear_error (&error); fpi_ssm_free (parent); validity_pairing_snapshot_free (snapshot);
}
static void malformed (void)
{
  for (guint i=0; i<14; i++) exercise (FRAMING,0,i);
  for (guint i=0; i<6; i++) exercise (FINAL_FRAMING,0,i);
  exercise (BAD_MAC,0,0); exercise (BAD_VERIFY,0,0); exercise (BAD_FINISHED,0,0);
}
static void handoffs (void)
{
  for (guint n=1; n<=4; n++)
    {
      exercise (IO_ERROR,n,0); exercise (EXTENT_ZERO,n,0); exercise (EXTENT_OVER,n,0);
      exercise (CANCEL_CALLBACK,n,0);
      exercise (EXTENT_SHORT,n,0);
    }
  exercise (CANCEL_SUBMIT,1,0); exercise (CANCEL_SUBMIT,3,0); exercise (CANCEL_PUBLICATION,0,0);
}
static void legacy_assembly (void)
{
  memset (&run,0,sizeof run); run.legacy=TRUE; test_tls_reset (&tls_peer);
  ValiditySession session={0}; g_assert_true (validity_handshake_hash_init (&session));
  g_assert_true (validity_generate_ephemeral_keypair (&session)); gsize size;
  g_autofree guint8 *hello=validity_build_client_hello (&session,&size);
  g_assert_true (validity_handshake_hash_update (&session,hello+9,size-9)); test_tls_first (&tls_peer,hello,size,0);
  g_assert_true (strict_server_hello (&session,tls_peer.first->data,tls_peer.first->len,NULL));
  guint8 peer_public[64]; g_assert_true (validity_pairing_get_pubkey_xy (tls_peer.peer,peer_public,peer_public+32,NULL));
  gsize secret_size; g_autofree guint8 *secret=validity_ecdh_p256 (session.ephemeral_priv,peer_public,peer_public+32,&secret_size);
  g_assert_true (validity_derive_session_keys (&session,secret,secret_size));
  EVP_PKEY *key=load_cached_host_keypair (NULL); g_assert_nonnull (key);
  g_autofree guint8 *packet=select_client_second_message (NULL,&session,key,&size,NULL); g_assert_nonnull (packet);
  test_tls_second (&tls_peer,packet,size,TEST_TLS_OK); g_assert_cmpuint (run.selector_calls, ==, 2);
  g_assert_true (strict_server_finished (&session,tls_peer.final->data,tls_peer.final->len,NULL));
  EVP_PKEY_free (key); validity_session_clear (&session);

}
/* Exercise the actual legacy disk selectors and peer-file boundary. Every
 * case compares the store before/after, including absence, modes and membership. */
static void disk_selectors (void)
{
  GError *error=NULL;
  g_autofree gchar *store=g_dir_make_tmp ("validity-legacy-disk-XXXXXX",&error);
  g_assert_no_error (error); g_setenv ("VALIDITY0088_STORAGE_DIR",store,TRUE);
  g_autoptr(FpDevice) device=g_object_new (FPI_TYPE_DEVICE_FAKE,NULL);
  BIO *bio=BIO_new (BIO_s_mem ());
  g_assert_cmpint (PEM_write_bio_PrivateKey (bio,tls_peer.host,NULL,NULL,0,NULL,NULL), ==, 1);
  char *pem; long pem_size=BIO_get_mem_data (bio,&pem);
  guint8 peer[64];
  g_assert_true (validity_pairing_get_pubkey_xy (tls_peer.peer,peer,peer+32,NULL));
  const guint8 *bytes[]={tls_peer.certificate,(guint8 *)pem,peer};
  gsize sizes[]={184,pem_size,64};
  /* Success; missing/short cert; missing/corrupt key; missing/short/invalid peer. */
  for (guint variant=0; variant<16; variant++)
    {
      memset (&run,0,sizeof run); run.legacy=run.disk=TRUE; run.variant=variant;
      test_tls_reset (&tls_peer);
      for (guint i=0; i<3; i++)
        {
          g_autofree gchar *path=g_build_filename (store,names[i],NULL);
          g_assert_true (g_file_set_contents (path,(const gchar *)bytes[i],sizes[i],&error)); g_assert_no_error (error);
        }
      if (variant && variant < 8)
        {
          guint index=(variant-1)/2; if (variant == 7) index=2;
          g_autofree gchar *path=g_build_filename (store,names[index],NULL);
          if (variant%2 && variant != 7) g_assert_cmpint (g_remove (path), ==, 0);
          else
            {
              guint8 invalid[64]={0};
              g_assert_true (g_file_set_contents (path,(const gchar *)invalid,variant == 7 ? 64 : 1,&error));
              g_assert_no_error (error);
            }
        }
      GBytes *before[3]={0}; struct stat metadata[3]; guint count=0;
      for (guint i=0; i<3; i++)
        {
          g_autofree gchar *path=g_build_filename (store,names[i],NULL);
          if (!g_file_test (path,G_FILE_TEST_EXISTS)) continue;
          gchar *contents=NULL; gsize size;
          g_assert_true (g_file_get_contents (path,&contents,&size,&error)); g_assert_no_error (error);
          before[i]=g_bytes_new_take (contents,size); g_assert_cmpint (g_stat (path,&metadata[i]), ==, 0); count++;
        }
      ValiditySession session={0};
      gboolean ok=validity_run_tls_handshake (device,&session,&error);
      g_assert_true (ok == (variant == 0));
      g_assert_cmpuint (run.transfers, ==,
                        variant >= 8 ? (variant < 12 ? 1 : 3) : ok ? 4 : 2);
      if (ok) g_assert_no_error (error);
      else
        {
          g_assert_nonnull (error);
          if (variant >= 8)
            {
              gint expected_code = (variant - 8) % 4 == 3
                                     ? G_IO_ERROR_BROKEN_PIPE
                                     : G_IO_ERROR_FAILED;
              g_assert_error (error, G_IO_ERROR, expected_code);
              if ((variant - 8) % 4 == 3)
                g_assert_cmpstr (error->message, ==, "original USB failure");
              else
                g_assert_nonnull (strstr (error->message, "USB OUT extent"));
            }
          else if (variant == 1 || variant == 3 || variant == 5) g_assert_error (error,G_FILE_ERROR,G_FILE_ERROR_NOENT);
          else if (variant == 7) g_assert_error (error,G_IO_ERROR,G_IO_ERROR_FAILED);
          else g_assert_error (error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA);
          g_clear_error (&error);
        }
      const guint8 zero[sizeof session.ephemeral_priv]={0};
      if (variant < 8)
        g_assert_cmpmem (session.ephemeral_priv,sizeof session.ephemeral_priv,zero,sizeof zero);
      validity_session_clear (&session);
      g_autoptr(GDir) dir=g_dir_open (store,0,&error); g_assert_no_error (error);
      guint after_count=0; while (g_dir_read_name (dir)) after_count++; g_assert_cmpuint (count, ==, after_count);
      for (guint i=0; i<3; i++)
        {
          g_autofree gchar *path=g_build_filename (store,names[i],NULL);
          if (!before[i]) { g_assert_false (g_file_test (path,G_FILE_TEST_EXISTS)); continue; }
          gchar *contents=NULL; gsize size, old_size; struct stat after;
          g_assert_true (g_file_get_contents (path,&contents,&size,&error)); g_assert_no_error (error);
          const guint8 *old=g_bytes_get_data (before[i],&old_size); g_assert_cmpmem (contents,size,old,old_size); g_free (contents);
          g_assert_cmpint (g_stat (path,&after), ==, 0); g_assert_cmpuint (metadata[i].st_mode, ==, after.st_mode);
          g_assert_cmpuint (metadata[i].st_dev, ==, after.st_dev); g_assert_cmpuint (metadata[i].st_ino, ==, after.st_ino);
          g_assert_cmpint (metadata[i].st_mtim.tv_sec, ==, after.st_mtim.tv_sec); g_assert_cmpint (metadata[i].st_mtim.tv_nsec, ==, after.st_mtim.tv_nsec);
          g_assert_cmpint (metadata[i].st_ctim.tv_sec, ==, after.st_ctim.tv_sec); g_assert_cmpint (metadata[i].st_ctim.tv_nsec, ==, after.st_ctim.tv_nsec);
          g_bytes_unref (before[i]); g_assert_cmpint (g_remove (path), ==, 0);
        }
    }
  BIO_free (bio); g_assert_cmpint (g_rmdir (store), ==, 0);
}
int main (int argc, char **argv)
{
  g_test_init (&argc,&argv,NULL);
  test_tls_init (&tls_peer);
  g_test_add_func ("/cached-tls/complete-peer",success); g_test_add_func ("/cached-tls/admission",refusals);
  g_test_add_func ("/cached-tls/framing-and-authentication",malformed); g_test_add_func ("/cached-tls/transport-cancellation-lifetime",handoffs);
  g_test_add_func ("/cached-tls/legacy-shared-assembly",legacy_assembly);
  g_test_add_func ("/cached-tls/legacy-disk-selectors",disk_selectors);
  int result=g_test_run (); test_tls_clear (&tls_peer); return result;
}
