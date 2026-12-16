/* Native Calibration Preparation contract: real SSMs, queued fake USB, only
 * fabricated resources and raw planes. Include the real local owner so its
 * callbacks and lifecycle compile under UBSan without a production test API.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "drivers_api.h"
#include "validity.h"
#include "validity-calibration.h"

static void fake_submit (FpiUsbTransfer *, guint, GCancellable *, FpiUsbTransferCallback, gpointer);
static GUsbDevice *fake_usb (FpDevice *d) { (void)d; return (GUsbDevice *) 1; }
static gboolean bad_geometry;
static guint16 fake_vid (GUsbDevice *u) { (void)u; return bad_geometry ? 1 : 0x06cb; }
static guint16 fake_pid (GUsbDevice *u) { (void)u; return 0x0088; }
static guint8 fake_class (GUsbDevice *u) { (void)u; return 0xff; }
static guint8 fake_subclass (GUsbDevice *u) { (void)u; return 0x10; }
static guint8 fake_protocol (GUsbDevice *u) { (void)u; return 0xff; }
static GPtrArray *
fake_interfaces (GUsbDevice *usb, GError **error)
{
  GPtrArray *array = g_ptr_array_new ();
  (void) usb;
  (void) error;
  g_ptr_array_add (array, GINT_TO_POINTER (1));
  return array;
}
static guint8 fake_number (GUsbInterface *i) { (void)i; return 0; }
static guint8 fake_alternate (GUsbInterface *i) { (void)i; return 0; }
static GPtrArray *
fake_endpoints (GUsbInterface *interface)
{
  GPtrArray *array = g_ptr_array_new ();
  (void) interface;
  for (guint i = 1; i <= 3; i++)
    g_ptr_array_add (array, GUINT_TO_POINTER (i));
  return array;
}
static guint8 fake_address (GUsbEndpoint *e)
{ const guint8 v[] = {0, 1, 0x81, 0x82};
return v[GPOINTER_TO_UINT (e)]; }
static guint8 fake_kind (GUsbEndpoint *e) { (void)e; return 5; }
static guint16 fake_packet (GUsbEndpoint *e) { (void)e; return 64; }
static gboolean fake_release (GUsbDevice *u, gint i, GUsbDeviceClaimInterfaceFlags f, GError **e)
{ (void)u;
(void)i;
(void)f;
(void)e;
return TRUE; }
static gboolean fake_reset (GUsbDevice *u, GError **e)
{ (void)u;
g_set_error_literal (e, G_IO_ERROR, G_IO_ERROR_FAILED, "synthetic reset refusal");
return FALSE; }
static guint8 *fake_encrypt (ValiditySession *, guint8, const guint8 *, gsize, gsize *);
static guint8 *fake_decrypt (ValiditySession *, guint8, const guint8 *, gsize, gsize *);
static void fake_cleanse (void *, size_t);
static void tracked_state_free (ValidityCalibrationState *);
static ValidityCalibrationStatus fake_baseline (const ValidityCalibrationState *, const ValidityCalibrationTransfer *, ValidityCalibrationState **, ValidityCalibrationDiagnostics *);

#define fpi_usb_transfer_submit fake_submit
#define fpi_device_get_usb_device fake_usb
#define g_usb_device_get_vid fake_vid
#define g_usb_device_get_pid fake_pid
#define g_usb_device_get_device_class fake_class
#define g_usb_device_get_device_subclass fake_subclass
#define g_usb_device_get_device_protocol fake_protocol
#define g_usb_device_get_interfaces fake_interfaces
#define g_usb_interface_get_number fake_number
#define g_usb_interface_get_alternate fake_alternate
#define g_usb_interface_get_endpoints fake_endpoints
#define g_usb_endpoint_get_address fake_address
#define g_usb_endpoint_get_kind fake_kind
#define g_usb_endpoint_get_maximum_packet_size fake_packet
#define g_usb_device_release_interface fake_release
#define g_usb_device_reset fake_reset
#define validity_encrypt_record fake_encrypt
#define validity_decrypt_record fake_decrypt
#define OPENSSL_cleanse fake_cleanse
#define validity_calibration_state_free tracked_state_free
#define validity_calibration_baseline fake_baseline
#include "validity.c"
#undef OPENSSL_cleanse
#undef validity_calibration_state_free
#undef validity_calibration_baseline

typedef enum {
  SUCCESS, SUCCESS_FINALIZE, SHORT_OUT_ZERO, SHORT_OUT_POSITIVE, SHORT_RAW, IO_FAILURE, BAD_TLS, BAD_STATUS, BAD_RECORDS, BAD_ACK, BAD_ROM, BAD_SENSOR, TERMINAL_REJECT, BASELINE_REJECT, CANCEL_TRANSFER, CANCEL_PUBLICATION, REFUSE_RESOURCE, REFUSE_GEOMETRY, REFUSE_TLS, REFUSE_CANCEL, } Case;
static struct {
  Case kind;
  guint at, transfers, exchanges, raw_reads, pending, destroyed, states_freed;
  gboolean done;
  GCancellable *cancel;
  GError *error;
  guint8 template[1688], static_data[56];
  ValidityCaptureResources resources;
} run;
static const guint8 opcodes[] = {0x1a, 6, 0x5b, 1, 0x19, 0x75, 0x6f, 0x1a, 6, 0x5b, 6, 2, 2};

#include "validity-test-calibration.h"

static guint8 *
fake_encrypt (ValiditySession *s, guint8 type, const guint8 *p, gsize n, gsize *out)
{
  (void)s;
  g_assert_cmpuint (type, ==, 0x17);
  g_assert_cmpuint (run.exchanges, <, G_N_ELEMENTS (opcodes));
  g_assert_cmpuint (p[0], ==, opcodes[run.exchanges]);
  if (p[0] == 6) g_assert_cmpuint (n, ==, run.exchanges == 10 ? 10501 : 661);
  else if (p[0] == 0x6f)
    {
      guint8 request[9];
      validity_calibration_request_encode (request);
      g_assert_cmpmem (p, n, request, 9);
    }
  else if (p[0] == 2)
    {
      g_assert_cmpuint (n, ==, run.exchanges == 11 ? 1929 : 10281);
      g_assert_cmpuint (p[1]|p[2]<<8, ==, 152);
      g_assert_cmpuint (p[3]|p[4]<<8, ==, 337);
      /* After the base tuples (and later36 column tuples), tag43's four-byte
       * prefix precedes static56. Caller bytes were changed toff after start. */
      gsize static_at = run.exchanges == 11 ? 1769 : 10121;
      for (guint i = 0; i < 56; i++)
        g_assert_cmpuint (p[static_at + i], ==, 0);
    }
  else g_assert_cmpuint (n, ==, 1);
  run.exchanges++;
  guint8 *record = g_malloc (n+5);
  record[0] = 0x17;
  record[1] = 3;
  record[2] = 3;
  record[3] = n>>8;
  record[4] = n;
  memcpy (record+5, p, n);
  *out = n+5;
  return record;
}

static guint8 *
fake_decrypt (ValiditySession *s, guint8 type, const guint8 *p, gsize n, gsize *out)
{
  (void) s;
  (void) type;
  *out = n;
  return g_memdup2 (p, n);
}

static void
fake_cleanse (void *p, size_t n)
{
  if (n == sizeof (ValidityCalibrationOperation)) run.destroyed++;
  OPENSSL_cleanse (p, n);
}

static void
tracked_state_free (ValidityCalibrationState *state)
{
  if (state != NULL) run.states_freed++;
  validity_calibration_state_free (state);
}

static ValidityCalibrationStatus
fake_baseline (const ValidityCalibrationState *s, const ValidityCalibrationTransfer *t, ValidityCalibrationState **out, ValidityCalibrationDiagnostics *d)
{
  ValidityCalibrationStatus status = validity_calibration_baseline (s, t, out, d);
  if (run.kind == CANCEL_PUBLICATION) g_cancellable_cancel (run.cancel);
  return status;
}

static gsize
response_fill (guint8 *p)
{
  guint opcode = opcodes[run.exchanges - 1];
  gsize length = test_calibration_response (opcode,p);
  if (opcode == 1 && run.kind == BAD_ROM) p[13] = 0;
  if (opcode == 0x75 && run.kind == BAD_SENSOR) length = 9;
  if (opcode == 0x6f && run.kind == BAD_RECORDS) put32 (p+90,0);
  if (opcode == 0x6f && run.kind == TERMINAL_REJECT)
    { memset (p+98,33,720); memset (p+98,34,586); }
  if (opcode == 2 && run.kind == BAD_ACK) put32 (p+2,0);
  return length;
}

static gboolean
complete_transfer (gpointer data)
{
  FpiUsbTransfer *t = data;
  GError *error = NULL;
  g_assert_cmpuint (run.pending, ==, 1);
  run.pending--;
  g_assert_cmpint (fpi_device_get_current_action (t->device), ==, FPI_DEVICE_ACTION_OPEN);
  t->actual_length = t->length;
  if (t->endpoint == 0x81)
    {
      guint8 plain[24576];
      gsize n = response_fill (plain);
      t->buffer[0] = 0x17;
      t->buffer[1] = 3;
      t->buffer[2] = 3;
      t->buffer[3] = n>>8;
      t->buffer[4] = n;
      memcpy (t->buffer+5, plain, n);
      t->actual_length = n+5;
      if (run.kind == BAD_TLS) t->buffer[0] = 0xab;
      if (run.kind == BAD_STATUS) t->buffer[5] = 1;
    }
  if (t->endpoint == 0x82)
    {
      run.raw_reads++;
      memset (t->buffer, run.raw_reads == 1 ? 128 : 73, t->length);
      if (run.kind == BASELINE_REJECT && run.raw_reads == 2)
        for (guint i = 17024; i<34048; i++) t->buffer[i] = i%2 ? 255 : 0;
    }
  if (run.transfers == run.at)
    {
      if (run.kind == SHORT_OUT_ZERO) t->actual_length = 0;
      else if (run.kind == SHORT_OUT_POSITIVE || run.kind == SHORT_RAW) t->actual_length = t->length-1;
      else if (run.kind == IO_FAILURE)
        error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "synthetic transport failure");
      else if (run.kind == CANCEL_TRANSFER) g_cancellable_cancel (run.cancel);
    }
  t->callback (t, t->device, t->user_data, error);
  if (t->endpoint == 0x82)
    for (guint i = 0; i<(guint)t->length; i++) g_assert_cmpuint (t->buffer[i], ==, 0);
  fpi_usb_transfer_unref (t);
  return G_SOURCE_REMOVE;
}

static void
fake_submit (FpiUsbTransfer *t, guint timeout, GCancellable *c, FpiUsbTransferCallback cb, gpointer data)
{
  g_assert_cmpuint (timeout, ==, 5000);
  /* Encrypted exchanges are atomic: they carry no cancellable. The EP82
   * calibration read is not part of one and stays cancellable. */
  g_assert_true (t->endpoint == 0x82 ? c == run.cancel : c == NULL);
  g_assert_cmpint (t->type, ==, FP_TRANSFER_BULK);
  g_assert_true (t->endpoint == 1 || t->endpoint == 0x81 || t->endpoint == 0x82);
  if (t->endpoint == 0x82) g_assert_cmpint (t->length, ==, 51224);
  else if (t->endpoint == 0x81) g_assert_cmpint (t->length, ==, 24576);
  g_assert_cmpuint (run.pending, ==, 0);
  run.pending++;
  run.transfers++;
  t->callback = cb;
  t->user_data = data;
  g_idle_add (complete_transfer, t);
}

static void
parent_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  (void)ssm;
  g_assert_null (self->calibration_ssm);
  g_assert_cmpuint (run.pending, ==, 0);
  if (run.transfers>0) g_assert_cmpuint (run.destroyed, ==, 1);
  g_assert_true ((self->calibration_state != NULL) == (error == NULL));
  if (run.kind == CANCEL_PUBLICATION)
    g_assert_cmpuint (run.states_freed, ==, 2);
  else if (run.kind == BASELINE_REJECT)
    g_assert_cmpuint (run.states_freed, ==, 1);
  if (error == NULL)
    {
      g_assert_cmpuint (run.states_freed, ==, 1);
      ValidityCalibrationView view;
      g_assert_true (validity_calibration_state_view (self->calibration_state, &view));
      g_assert_cmpint (view.stage, ==, VALIDITY_CALIBRATION_COMPLETE);
      for (guint i = 0; i<56; i++) g_assert_cmpuint (view.s68[i], ==, i);
      for (guint i = 0; i<8512; i++)
        {
          g_assert_cmpuint (view.s80[i], ==, 128);
          g_assert_cmpuint (view.baseline[i], ==, 73);
        }
    }
  run.error = error ? g_error_copy (error) : NULL;
  fpi_device_open_complete (device, error);
}

static void
parent_state (FpiSsm *ssm, FpDevice *device)
{
  if (fpi_ssm_get_cur_state (ssm) == 1)
    {
      GError *error = NULL;
      g_assert_false (validity_start_calibration_preparation (ssm, &run.resources, &error));
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_BUSY);
      g_clear_error (&error);
      fpi_ssm_mark_completed (ssm);
      return;
    }
  GError *error = NULL;
  if (!validity_start_calibration_preparation (ssm, &run.resources, &error))
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }
  /* Overlap refusal leaves the existing child and its parent untouched. */
  FpiSsm *active = FPI_DEVICE_VALIDITY_0088 (device)->calibration_ssm;
  g_assert_nonnull (active);
  g_assert_false (validity_start_calibration_preparation (ssm, &run.resources, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_BUSY);
  g_clear_error (&error);
  g_assert_true (FPI_DEVICE_VALIDITY_0088 (device)->calibration_ssm == active);
  memset (run.template, 0, 1688);
  memset (run.static_data, 0xff, 56);
}

static void
fake_open (FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  self->phase = VALIDITY_PHASE_APP_DATA;
  self->session.cipher_active = run.kind != REFUSE_TLS;
  run.cancel = fpi_device_get_cancellable (device);
  if (run.kind == REFUSE_CANCEL) g_cancellable_cancel (run.cancel);
  FpiSsm *parent = fpi_ssm_new (device, parent_state, 2);
  fpi_ssm_start (parent, parent_done);
}

static void
open_done (GObject *object, GAsyncResult *result, gpointer data)
{
  GError *error = NULL;
  gboolean ok = fp_device_open_finish (FP_DEVICE (object), result, &error);
  (void) data;
  g_assert_true (ok == (run.kind == SUCCESS || run.kind == SUCCESS_FINALIZE));
  g_clear_error (&error);
  run.done = TRUE;
}

static void
exercise (Case kind, guint at)
{
  memset (&run, 0, sizeof (run));
  run.kind = kind;
  run.at = at;
  test_calibration_resources (run.template,run.static_data,&run.resources);
  bad_geometry = kind == REFUSE_GEOMETRY;
  if (kind == REFUSE_RESOURCE) run.template[0] = 0;
  FpDeviceClass *klass = g_type_class_ref (fpi_device_validity_0088_get_type ());
  klass->type = FP_DEVICE_TYPE_VIRTUAL;
  klass->open = fake_open;
  g_autoptr (FpDevice) device = g_object_new (fpi_device_validity_0088_get_type (), NULL);
  if (kind == BAD_STATUS)
    g_test_expect_message ("libfprint", G_LOG_LEVEL_WARNING, "*unexpected device status*");
  fp_device_open (device, NULL, open_done, NULL);
  while (!run.done) g_main_context_iteration (NULL, TRUE);
  if (kind == BAD_STATUS) g_test_assert_expected_messages ();
  if (kind == SUCCESS || kind == SUCCESS_FINALIZE)
    {
      g_assert_cmpuint (run.exchanges, ==, 13);
      g_assert_cmpuint (run.raw_reads, ==, 2);
      g_assert_cmpuint (run.transfers, ==, 28);
      if (kind == SUCCESS)
        {
          klass->close = validity_close;
          g_assert_true (fp_device_close_sync (device, NULL, NULL));
          g_assert_null (FPI_DEVICE_VALIDITY_0088 (device)->calibration_state);
        }
      if (kind == SUCCESS_FINALIZE)
        g_test_expect_message ("libfprint-device", G_LOG_LEVEL_WARNING, "User destroyed open device*");
      g_clear_object (&device);
      if (kind == SUCCESS_FINALIZE) g_test_assert_expected_messages ();
      g_assert_cmpuint (run.states_freed, ==, 2);
    }
  else
    {
      g_assert_nonnull (run.error);
      if (kind >= REFUSE_RESOURCE) g_assert_cmpuint (run.transfers, ==, 0);
      if (kind == TERMINAL_REJECT) g_assert_cmpuint (run.exchanges, ==, 12);
      if (kind == BAD_TLS) g_assert_null (strstr (run.error->message, "ab"));
    }
  g_clear_error (&run.error);
  g_type_class_unref (klass);
}

static void
test_success (void)
{
  exercise (SUCCESS, 0);
  exercise (SUCCESS_FINALIZE, 0);
}
static void
test_refusals (void)
{
  for (Case c = REFUSE_RESOURCE; c <= REFUSE_CANCEL; c++)
    exercise (c, 0);
}
static void
test_failures (void)
{
  exercise (SHORT_OUT_ZERO, 1);
  exercise (SHORT_OUT_POSITIVE, 1);
  exercise (SHORT_RAW, 25);
  exercise (SHORT_RAW, 28);
  exercise (IO_FAILURE, 1);
  exercise (IO_FAILURE, 2);
  exercise (IO_FAILURE, 25);
  exercise (IO_FAILURE, 28);
  for (Case c = BAD_TLS; c <= BASELINE_REJECT; c++) exercise (c, 0);
}
static void
test_cancel_handoffs (void)
{
  for (guint i = 1; i <= 28; i++)
    exercise (CANCEL_TRANSFER, i);
  exercise (CANCEL_PUBLICATION, 0);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/calibration-preparation/success-and-close", test_success);
  g_test_add_func ("/calibration-preparation/pre-write-refusals", test_refusals);
  g_test_add_func ("/calibration-preparation/transport-and-stage-failures", test_failures);
  g_test_add_func ("/calibration-preparation/cancel-handoffs", test_cancel_handoffs);
  return g_test_run ();
}
