/* Actual pairing owners with generated credentials, temporary stores and
 * compile-local transport/I/O seams. No USB or real capsule is consumed.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define VALIDITY0088_RESEARCH
#include "drivers_api.h"
#include "validity.h"
#include "validity-protocol.h"
#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <glib/gstdio.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/pem.h>

static gboolean fake_write (FpDevice *, const guint8 *, gsize, GError **);
static gboolean fake_read (FpDevice *, guint8 *, gsize, gsize *, GError **);
static gboolean fake_app (FpDevice *, const guint8 *, gsize, guint8 **, gsize *, GError **);
static gboolean generated_capsule (gsize, const gchar *, GError **);
typedef enum { IO_OK, INTERRUPTED, PARTIAL, WRITE_ERROR, ZERO_WRITE,
               CLOSE_ERROR, MODE_ERROR } IoFault;
typedef enum { TRANSPORT_FULL, TRANSPORT_SHORT, TRANSPORT_ZERO,
               TRANSPORT_OVER, TRANSPORT_API_ERROR } TransportFault;
/* Fault every actual storage syscall on the success path, including validator
 * reads/closes and final directory closes. Real partial files remain inspectable. */
static guint event, fail_event, syncs, first_out_event;
static ValidityProvisionResult *active_result;
static ValidityProvisionPhase event_phases[256];
static TransportFault transport_fault;
static gboolean bad_peer, corrupt_stored_uuid, reject_capsule;
static gboolean fault_event (void)
{
  event++;
  g_assert_cmpuint (event, <, G_N_ELEMENTS (event_phases));
  if (active_result && !fail_event) event_phases[event] = active_result->phase;
  if (event != fail_event) return FALSE;
  errno = EIO;
  return TRUE;
}
static int checked_open (const char *name, int flags, ...)
{
  mode_t mode = 0;
  if (flags & O_CREAT) { va_list args; va_start (args, flags); mode = va_arg (args, int); va_end (args); }
  if (fault_event ()) return -1;
  return open (name, flags, mode);
}
static int checked_openat (int fd, const char *name, int flags, ...)
{
  mode_t mode = 0;
  if (flags & O_CREAT) { va_list args; va_start (args, flags); mode = va_arg (args, int); va_end (args); }
  if (fault_event ()) return -1;
  return openat (fd, name, flags, mode);
}
static int checked_mkdirat (int fd, const char *name, mode_t mode)
{ if (fault_event ()) return -1; return mkdirat (fd, name, mode); }
static int checked_fsync (int fd)
{ if (fault_event ()) return -1; syncs++; return fsync (fd); }
static ssize_t checked_read (int fd, void *p, size_t n)
{ if (fault_event ()) return -1; return read (fd, p, n); }
static IoFault io_fault;
static guint io_calls, io_target, preparations;
static ssize_t checked_write (int fd, const void *p, size_t n)
{
  if (fault_event ()) return -1;
  struct stat st;
  g_assert_cmpint (fstat (fd, &st), ==, 0);
  g_assert_cmpuint (st.st_mode & 0777, ==, 0600);
  if (preparations != io_target) return write (fd, p, n);
  io_calls++;
  if (io_fault == INTERRUPTED && io_calls == 1) { errno = EINTR; return -1; }
  if (io_fault == PARTIAL && io_calls == 1) return write (fd, p, n / 2);
  if (io_fault == WRITE_ERROR) { errno = EIO; return -1; }
  if (io_fault == ZERO_WRITE) return 0;
  return write (fd, p, n);
}
static int checked_close (int fd)
{
  gboolean fail = fault_event ();
  int result = close (fd);
  if (fail) { errno = EIO; return -1; }
  if (preparations == io_target && io_fault == CLOSE_ERROR) { errno = EIO; return -1; }
  return result;
}
static int checked_mode (int fd, mode_t mode)
{
  if (fault_event ()) return -1;
  preparations++;
  if (preparations == io_target && io_fault == MODE_ERROR) { errno = EPERM; return -1; }
  return fchmod (fd, mode);
}
#include "validity-crypto.c"
#include "validity-commands.c"
static GUsbDevice *transport_usb (FpDevice *dev) { (void) dev; return NULL; }
static guint16 transport_vid (GUsbDevice *usb) { (void) usb; return 0x06cb; }
static guint16 transport_pid (GUsbDevice *usb) { (void) usb; return 0x0088; }
static GCancellable *transport_cancel (FpDevice *dev) { (void) dev; return NULL; }
static gboolean
transport_bulk (GUsbDevice *usb, guint8 endpoint, guint8 *data, gsize len,
                gsize *actual, guint timeout, GCancellable *cancel,
                GError **error)
{
  (void) usb; (void) timeout;
  g_assert_cmpuint (endpoint, ==, VALIDITY_EP_CMD_OUT);
  g_assert_null (cancel);
  if (!fake_write (NULL, data, len, error))
    return FALSE;
  if (transport_fault == TRANSPORT_API_ERROR)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_BROKEN_PIPE,
                           "original USB failure");
      return FALSE;
    }
  *actual = transport_fault == TRANSPORT_SHORT ? len - 1
            : transport_fault == TRANSPORT_ZERO ? 0
            : transport_fault == TRANSPORT_OVER ? len + 1 : len;
  return TRUE;
}
#define fpi_device_get_usb_device transport_usb
#define g_usb_device_get_vid transport_vid
#define g_usb_device_get_pid transport_pid
#define fpi_device_get_cancellable transport_cancel
#define g_usb_device_bulk_transfer transport_bulk
#define VALIDITY_USB_WRITE_TEST_OWNER
#include "validity.c"
#undef VALIDITY_USB_WRITE_TEST_OWNER
#undef fpi_device_get_usb_device
#undef g_usb_device_get_vid
#undef g_usb_device_get_pid
#undef fpi_device_get_cancellable
#undef g_usb_device_bulk_transfer
#define validity_usb_read fake_read
#define validity_clean_capsule_metadata_validate generated_capsule
#define open checked_open
#define openat checked_openat
#define mkdirat checked_mkdirat
#define fsync checked_fsync
#define read checked_read
#define write checked_write
#define close checked_close
#define fchmod checked_mode
#define validity_exchange_app_plaintext fake_app
#include "validity-pairing.c"
#include "validity-pretls-pair.c"
#undef open
#undef openat
#undef mkdirat
#undef fsync
#undef read
#undef write
#undef close
#undef fchmod

static gchar *store, *capsule_path;
static guint8 certificate[184], peer[64], reply[926];
static guint step, reads, reject_step, flash_sends, tail_failure;
static gint short_length;
static gboolean split_reply;
static guint certificate_fault;
static const guint8 ops[] = {6, 0x5b, 6, 0x4f, 1, 0x50, 0x1a};
/* Independent Python stdlib HMAC/SHA256 fixture: exact 33-byte joined seed. */
static const guint8 expected_hs[32] = {
  0x86,0x6a,0xb3,0x01,0x9c,0x09,0xd4,0x35,0x2e,0x64,0x3f,0xdb,0x60,0xe2,0xe8,0xc7,
  0x40,0x41,0xae,0x9c,0x47,0xef,0xb0,0xac,0xd6,0x54,0x62,0x65,0xb6,0xa2,0xa2,0xe8
};
static gboolean generated_capsule (gsize size, const gchar *hash, GError **error)
{
  (void) hash;
  if (reject_capsule) { g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "synthetic bad capsule"); return FALSE; }
  return size == 6116; /* Only this production admission boundary is substituted. */
}
static gboolean fake_write (FpDevice *dev, const guint8 *p, gsize n, GError **error)
{
  (void) dev; (void) error;
  g_assert_cmpuint (step, <, G_N_ELEMENTS (ops));
  g_assert_cmpuint (p[0], ==, ops[step]);
  if (step == 0)
    {
      first_out_event = event;
      g_assert_cmpuint (syncs, ==, 4); /* key, UUID, directory, existing parent */
      g_autofree gchar *keypath = g_build_filename (store, "host-key.pem", NULL);
      g_autofree gchar *uuidpath = g_build_filename (store, "host-uuid", NULL);
      g_autofree gchar *data = NULL; gsize length;
      g_assert_true (g_file_get_contents (uuidpath, &data, &length, NULL));
      g_assert_cmpuint (length, ==, 16);
      g_autofree gchar *key_data = NULL;
      g_assert_true (g_file_get_contents (keypath, &key_data, &length, NULL));
      BIO *bio = BIO_new_mem_buf (key_data, length);
      EVP_PKEY *key = PEM_read_bio_PrivateKey (bio, NULL, NULL, NULL); BIO_free (bio);
      g_assert_nonnull (key); EVP_PKEY_free (key);
    }
  step++; reads = 0;
  if (step == 1) g_assert_cmpmem (p + 1, n - 1, validity_init_msg4_payload, 660);
  else if (step == 3) g_assert_cmpuint (n, ==, 6117);
  else if (step == 4)
    {
      const guint8 header[] = {0x4f,0,0,0,0,5,0,0xbc,1};
      g_assert_cmpuint (n, ==, 453);
      g_assert_cmpmem (p, 9, header, sizeof (header));
      memcpy (certificate, p + 9, 184);
      guint32 size = (guint32) p[193] | (guint32) p[194] << 8 |
                    (guint32) p[195] << 16 | (guint32) p[196] << 24;
      g_assert_cmpuint (size, <=, 72);
      guint8 scalar[32];
      for (guint i = 0; i < 32; i++) scalar[i] = expected_hs[31 - i];
      EVP_PKEY *key = validity_ec_keypair_from_scalar (scalar, NULL);
      EVP_MD_CTX *ctx = EVP_MD_CTX_new ();
      g_assert_cmpint (EVP_DigestVerifyInit (ctx, NULL, EVP_sha256 (), NULL, key), ==, 1);
      g_assert_cmpint (EVP_DigestVerify (ctx, p + 197, size, p + 9, 184), ==, 1);
      EVP_MD_CTX_free (ctx); EVP_PKEY_free (key);
      for (gsize i = 197 + size; i < n; i++) g_assert_cmpuint (p[i], ==, 0);
    }
  else g_assert_cmpuint (n, ==, 1);
  if (step == 7 && corrupt_stored_uuid)
    {
      g_autofree gchar *path = g_build_filename (store, "host-uuid", NULL);
      guint8 invalid[16] = {0};
      g_assert_true (g_file_set_contents (path, (gchar *) invalid, 16, NULL));
    }
  return TRUE;
}
static gboolean fake_read (FpDevice *dev, guint8 *p, gsize max, gsize *n, GError **error)
{
  (void) dev;
  gsize length = step == 4 ? 298 : step == 6 ? 926 : 2;
  gsize cut = step == 4 ? 128 : 512;
  gboolean split = split_reply && (step == 4 || step == 6);
  if (reads == 0)
    {
      memset (reply, 0, sizeof (reply));
      if (step == 4)
        {
          reply[2] = certificate_fault == 1 ? 183 : 184;
          memcpy (reply + 6, certificate, 184);
          if (certificate_fault >= 2) reply[6 + (certificate_fault == 2 ? 8 : 76)] ^= 1;
        }
      if (step == 6)
        for (guint i = 0; i < 32; i++)
          { reply[534 + i] = bad_peer ? 0 : peer[31 - i]; reply[602 + i] = bad_peer ? 0 : peer[63 - i]; }
      if (step == reject_step)
        {
          if (short_length >= 0) { length = short_length; split = FALSE; }
          else reply[1] = 1;
        }
      *n = split ? cut : length;
      g_assert_cmpuint (*n, <=, max);
      memcpy (p, reply, *n); reads++;
      return TRUE;
    }
  if (reads++ == 1 && split && step != tail_failure
      && !(step == reject_step && short_length >= 0))
    {
      *n = length - cut;
      g_assert_cmpuint (*n, <=, max);
      memcpy (p, reply + cut, *n);
      return TRUE;
    }
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "synthetic end of reply");
  return FALSE;
}
static gboolean fake_app (FpDevice *dev, const guint8 *p, gsize n,
                          guint8 **response, gsize *length, GError **error)
{
  (void) dev; (void) error;
  const guint8 expected[] = {0x3f,0x1a,0x41,0x1a,0x42};
  g_assert_cmpuint (n, >, 0);
  g_assert_cmpuint (flash_sends, <, sizeof (expected));
  g_assert_cmpuint (p[0], ==, expected[flash_sends++]);
  *response = g_malloc0 (2); *length = 2;
  return TRUE;
}
static void reset_store (void)
{
  const gchar *names[] = {"cert-blob", "host-key.pem", "device-ecdh-pubkey.bin", "host-uuid", "pair-uuid", "raw"};
  for (guint i = 0; i < G_N_ELEMENTS (names); i++)
    { g_autofree gchar *path = g_build_filename (store, names[i], NULL); g_remove (path); }
  g_rmdir (store);
  event = fail_event = syncs = first_out_event = 0;
  transport_fault = TRANSPORT_FULL;
  bad_peer = corrupt_stored_uuid = reject_capsule = FALSE;
  io_fault = IO_OK; io_target = 1; preparations = io_calls = step = reads = reject_step = 0;
  tail_failure = 0; short_length = -1; split_reply = FALSE; certificate_fault = 0;
}
static guint file_count (void)
{
  GDir *dir = g_dir_open (store, 0, NULL); guint count = 0;
  if (!dir) return 0;
  while (g_dir_read_name (dir)) count++;
  g_dir_close (dir); return count;
}
static gboolean provision (ValidityProvisionResult *result, ValidityPairingSnapshot **snapshot,
                           GError **error)
{
  active_result = result;
  gboolean ok = validity_pairing_provision_fresh_store (NULL, store, result, snapshot, error);
  active_result = NULL;
  return ok;
}
static void rejected (gboolean changed, ValidityProvisionPhase phase)
{
  GError *error = NULL;
  ValidityProvisionResult result;
  ValidityPairingSnapshot *snapshot = (void *) 1;
  g_assert_false (provision (&result, &snapshot, &error));
  g_assert_nonnull (error); g_clear_error (&error);
  g_assert_null (snapshot);
  g_assert_cmpint (result.phase, ==, phase);
  g_assert_cmpint (result.device_may_have_changed, ==, changed);
}
static void ceremony (void)
{
  GError *error = NULL; guint success_events = 0, pre_usb_events = 0;
  for (guint split = 0; split < 2; split++)
    {
      reset_store (); split_reply = split;
      /* Prove the explicit owner does not consume ambient storage selection. */
      g_setenv ("VALIDITY0088_STORAGE_DIR", "/absent/ambient-store", TRUE);
      ValidityProvisionResult result; ValidityPairingSnapshot *snapshot = NULL;
      g_assert_true (provision (&result, &snapshot, &error));
      g_setenv ("VALIDITY0088_STORAGE_DIR", store, TRUE);
      g_assert_no_error (error); g_assert_cmpuint (step, ==, 7);
      g_assert_cmpuint (file_count (), ==, 5);
      g_assert_cmpint (result.phase, ==, VALIDITY_PROVISION_LOCAL_CACHE_READY);
      g_assert_true (result.device_may_have_changed);
      ValidityPairingSnapshotView view = validity_pairing_snapshot_get_view (snapshot);
      g_assert_cmpmem (view.cert_blob, 184, certificate, 184);
      g_assert_cmpmem (view.device_pubkey, 64, peer, 64);
      g_assert_cmpmem (view.host_uuid, 16, view.pair_uuid, 16);
      validity_pairing_snapshot_free (snapshot);
      g_assert_true (validity_pairing_snapshot_load (&snapshot, &error));
      validity_pairing_snapshot_free (snapshot);
      struct stat st;
      g_assert_cmpint (stat (store, &st), ==, 0); g_assert_cmpuint (st.st_mode & 0777, ==, 0700);
      const gchar *names[] = {"host-key.pem", "host-uuid", "cert-blob", "device-ecdh-pubkey.bin", "pair-uuid"};
      for (guint i = 0; i < G_N_ELEMENTS (names); i++)
        { g_autofree gchar *path = g_build_filename (store, names[i], NULL);
          g_assert_cmpint (stat (path, &st), ==, 0); g_assert_cmpuint (st.st_mode & 0777, ==, 0600); }
      /* Ambient re-read contributes extra events: record a clean owner run below. */
      step = 0; rejected (FALSE, VALIDITY_PROVISION_CREATE_STORE);
      g_assert_cmpuint (step, ==, 0); g_assert_cmpuint (file_count (), ==, 5);
    }
  reset_store ();
  ValidityProvisionResult result; ValidityPairingSnapshot *snapshot = NULL;
  g_assert_true (provision (&result, &snapshot, &error));
  success_events = event; pre_usb_events = first_out_event;
  ValidityProvisionPhase expected_phases[256];
  memcpy (expected_phases, event_phases, sizeof (expected_phases));
  validity_pairing_snapshot_free (snapshot);
  for (guint target = 2; target <= 6; target++)
    for (IoFault fault = INTERRUPTED; fault <= PARTIAL; fault++)
      {
        reset_store (); io_target = target; io_fault = fault;
        g_assert_true (provision (&result, &snapshot, &error));
        g_assert_no_error (error); validity_pairing_snapshot_free (snapshot);
      }
  for (guint target = 2; target <= 6; target++)
    {
      reset_store (); io_target = target; io_fault = ZERO_WRITE;
      rejected (target >= 4,
                target <= 3 ? VALIDITY_PROVISION_RETAIN_IDENTITY
                            : VALIDITY_PROVISION_PUBLISH_FILES);
      g_assert_cmpuint (step, ==, target <= 3 ? 0 : 7);
    }
  for (guint at = 1; at <= 7; at++)
    for (gint length = -1; length <= 1; length++)
      {
        reset_store (); reject_step = at; short_length = length; split_reply = TRUE;
        rejected (TRUE, VALIDITY_PROVISION_PROTOCOL);
        g_assert_cmpuint (step, ==, at); g_assert_cmpuint (file_count (), ==, 2);
      }
  for (guint at = 4; at <= 6; at += 2)
    {
      reset_store (); reject_step = at; short_length = at == 4 ? 189 : 633;
      rejected (TRUE, VALIDITY_PROVISION_PROTOCOL);
      g_assert_cmpuint (step, ==, at); g_assert_cmpuint (file_count (), ==, 2);
    }
  for (guint at = 4; at <= 6; at += 2)
    {
      reset_store (); split_reply = TRUE; tail_failure = at;
      rejected (TRUE, VALIDITY_PROVISION_PROTOCOL);
      g_assert_cmpuint (step, ==, at); g_assert_cmpuint (file_count (), ==, 2);
    }
  for (guint fault = 1; fault <= 3; fault++)
    { reset_store (); certificate_fault = fault; split_reply = TRUE;
      rejected (TRUE, VALIDITY_PROVISION_PROTOCOL); g_assert_cmpuint (step, ==, 4); }
  for (TransportFault fault = TRANSPORT_SHORT;
       fault <= TRANSPORT_API_ERROR; fault++)
    {
      reset_store (); transport_fault = fault;
      ValidityProvisionResult failed_result;
      ValidityPairingSnapshot *failed_snapshot = (void *) 1;
      g_assert_false (provision (&failed_result, &failed_snapshot, &error));
      g_assert_null (failed_snapshot);
      g_assert_cmpint (failed_result.phase, ==, VALIDITY_PROVISION_PROTOCOL);
      g_assert_true (failed_result.device_may_have_changed);
      g_assert_cmpuint (step, ==, 1); g_assert_cmpuint (reads, ==, 0);
      g_assert_cmpuint (file_count (), ==, 2);
      if (fault == TRANSPORT_API_ERROR)
        {
          g_assert_error (error, G_IO_ERROR, G_IO_ERROR_BROKEN_PIPE);
          g_assert_cmpstr (error->message, ==, "original USB failure");
        }
      else
        {
          g_assert_error (error, G_IO_ERROR, G_IO_ERROR_FAILED);
          g_assert_nonnull (strstr (error->message, "USB OUT extent"));
        }
      g_clear_error (&error);
    }
  for (guint kind = 0; kind < 2; kind++)
    { reset_store (); bad_peer = kind == 0; corrupt_stored_uuid = kind == 1;
      rejected (TRUE, VALIDITY_PROVISION_VALIDATE); g_assert_cmpuint (file_count (), ==, 5); }
  /* Every actual I/O event, including validator reads and closes, must fail
   * closed. Before-first-OUT failures must never send a command. */
  for (guint target = 1; target <= success_events; target++)
    {
      reset_store (); fail_event = target;
      snapshot = (void *) 1;
      g_assert_false (provision (&result, &snapshot, &error));
      g_assert_nonnull (error); g_clear_error (&error); g_assert_null (snapshot);
      g_assert_cmpint (result.device_may_have_changed, ==, target > pre_usb_events);
      g_assert_cmpuint (step, ==, target > pre_usb_events ? 7 : 0);
      g_assert_cmpint (result.phase, ==, expected_phases[target]);
      guint retained = file_count (); fail_event = 0; step = 0;
      /* Even a failure with no files retains its exclusively created dir. */
      if (g_file_test (store, G_FILE_TEST_EXISTS))
        { rejected (FALSE, VALIDITY_PROVISION_CREATE_STORE);
          g_assert_cmpuint (step, ==, 0); g_assert_cmpuint (file_count (), ==, retained); }
    }
  const gchar *gates[] = {NULL, "", "0", "true", "01"};
  for (guint i = 0; i < G_N_ELEMENTS (gates); i++)
    { reset_store ();
      if (gates[i]) g_setenv ("VALIDITY0088_ALLOW_CLASS4_PAIRING", gates[i], TRUE);
      else g_unsetenv ("VALIDITY0088_ALLOW_CLASS4_PAIRING");
      rejected (FALSE, VALIDITY_PROVISION_ADMISSION); g_assert_cmpuint (step, ==, 0); }
  g_setenv ("VALIDITY0088_ALLOW_CLASS4_PAIRING", "1", TRUE);
  reset_store (); reject_capsule = TRUE;
  rejected (FALSE, VALIDITY_PROVISION_ADMISSION); g_assert_cmpuint (step, ==, 0);
  reset_store ();
  g_setenv ("VALIDITY0088_CLEAN_CAPSULE_FILE", "/absent/generated-capsule", TRUE);
  rejected (FALSE, VALIDITY_PROVISION_ADMISSION); g_assert_cmpuint (step, ==, 0);
  g_setenv ("VALIDITY0088_CLEAN_CAPSULE_FILE", capsule_path, TRUE);
  /* Every existing target shape is refused, preserving bytes and permissions. */
  for (guint shape = 0; shape < 5; shape++)
    {
      reset_store ();
      if (shape < 2) { g_assert_cmpint (g_mkdir (store, 0755), ==, 0);
        if (shape == 1) { g_autofree gchar *path = g_build_filename (store, "raw", NULL);
          g_assert_true (g_file_set_contents (path, "keep", 4, NULL)); } }
      else if (shape == 2) g_assert_true (g_file_set_contents (store, "keep", 4, NULL));
      else g_assert_cmpint (symlink (shape == 3 ? capsule_path : "/absent/dangling", store), ==, 0);
      struct stat before, after;
      g_assert_cmpint (lstat (store, &before), ==, 0);
      rejected (FALSE, VALIDITY_PROVISION_CREATE_STORE); g_assert_cmpuint (step, ==, 0);
      g_assert_cmpint (lstat (store, &after), ==, 0);
      g_assert_cmpuint (before.st_mode, ==, after.st_mode);
      g_assert_cmpuint (before.st_ino, ==, after.st_ino);
      g_assert_cmpuint (before.st_size, ==, after.st_size);
      if (shape == 1 || shape == 2)
        {
          g_autofree gchar *path = shape == 1 ? g_build_filename (store, "raw", NULL) : g_strdup (store);
          g_autofree gchar *contents = NULL; gsize length;
          g_assert_true (g_file_get_contents (path, &contents, &length, NULL));
          g_assert_cmpmem (contents, length, "keep", 4);
        }
      if (shape >= 2) g_remove (store);
    }
}
static void flash (void)
{
  const gchar *values[] = {NULL, "0", "", "false", "unknown", "1"};
  const gchar *dry[] = {NULL, "0", "1", "", "false"};
  g_setenv ("VALIDITY0088_FLASH_SIGNATURE_HEX", "a5", TRUE);
  for (guint i = 0; i < G_N_ELEMENTS (values); i++)
    for (guint j = 0; j < G_N_ELEMENTS (dry); j++)
      {
        if (values[i]) g_setenv ("VALIDITY0088_FLASH_LIVE", values[i], TRUE);
        else g_unsetenv ("VALIDITY0088_FLASH_LIVE");
        if (dry[j]) g_setenv ("VALIDITY0088_FLASH_DRY_RUN", dry[j], TRUE);
        else g_unsetenv ("VALIDITY0088_FLASH_DRY_RUN");
        ValiditySession session = {.cipher_active = TRUE}; GError *error = NULL;
        flash_sends = 0;
        g_assert_true (validity_pairing_flash_write (NULL, &session, 1, 0, peer, 1, &error));
        g_assert_no_error (error);
        g_assert_cmpuint (flash_sends, ==, i == 5 && j < 2 ? 5 : 0);
      }
  g_unsetenv ("VALIDITY0088_FLASH_DRY_RUN");
  GError *error = NULL; flash_sends = 0;
  g_assert_false (validity_pairing_flash_write (NULL, NULL, 1, 0, peer, 1, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED); g_clear_error (&error);
  g_assert_cmpuint (flash_sends, ==, 0);
}
int main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  GError *error = NULL;
  store = g_dir_make_tmp ("validity-generated-pairing-XXXXXX", &error); g_assert_no_error (error);
  capsule_path = g_strconcat (store, "-capsule", NULL);
  guint8 capsule[6116] = {0};
  g_assert_true (g_file_set_contents (capsule_path, (gchar *) capsule, sizeof (capsule), &error));
  g_setenv ("VALIDITY0088_STORAGE_DIR", store, TRUE);
  g_setenv ("VALIDITY0088_CLEAN_CAPSULE_FILE", capsule_path, TRUE);
  g_setenv ("VALIDITY0088_ALLOW_CLASS4_PAIRING", "1", TRUE);
  EVP_PKEY *key = validity_pairing_generate_host_keypair (&error);
  g_assert_true (validity_pairing_get_pubkey_xy (key, peer, peer + 32, &error)); EVP_PKEY_free (key);
  g_test_add_func ("/pairing/ceremony", ceremony);
  g_test_add_func ("/pairing/flash", flash);
  int result = g_test_run ();
  reset_store (); g_rmdir (store); g_remove (capsule_path); g_free (capsule_path); g_free (store);
  return result;
}
