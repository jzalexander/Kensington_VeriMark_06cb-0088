/* Native OPEN composition: actual public lifecycle, SSMs and crypto owners.
 * The pinned public fp-device owner is included solely to suppress its sysfs
 * wakeup call: emulated GUsb has no parent and that code underflows a string.
 * No platform implementation is copied or modified; all other public behavior
 * (USB handle open, async initialization, completion and close) is real.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "drivers_api.h"
#include "fp-device-private.h"
#define fpi_device_configure_wakeup(device, enabled) ((void)(device), (void)(enabled))
#include "fp-device.c"
#undef fpi_device_configure_wakeup
#undef FP_COMPONENT
#include "validity.h"
#include "validity-calibration.h"
#include "validity-feature-extract.h"
#include "validity-feature-profile.h"
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include "validity-feature-extract.c"
#define Scratch NativeMatchScratch
#include "validity-feature-match.c"
#undef Scratch
#define resources native_test_profile_resources
#include "validity-feature-profile.c"
#undef resources
#include "validity-test-features.h"
#include "validity-crypto.c"
#include "validity-commands.c"
#include "validity-pairing.c"
#include "validity-test-peer.h"
#include "validity-test-calibration.h"

static void fake_submit (FpiUsbTransfer *, guint, GCancellable *, FpiUsbTransferCallback, gpointer);
static gboolean fake_reset (GUsbDevice *, GError **);
static gboolean fake_claim (GUsbDevice *, gint, GUsbDeviceClaimInterfaceFlags, GError **);
static gboolean fake_release (GUsbDevice *, gint, GUsbDeviceClaimInterfaceFlags, GError **);
static gboolean tracked_close (GUsbDevice *, GError **);
static void tracked_open_complete (FpDevice *, GError *);
static void tracked_cleanse (void *, size_t);
static gint64 test_time (void);
static void test_jump_delayed (FpiSsm *, int, int);
static ValidityFeatureExtractStatus test_extract (const guint8 *, gsize,
    const ValidityFeatureExtractResources *, ValidityFeatureExtractResult **);
static void test_task_data (GTask *, gpointer, GDestroyNotify);
static ValidityFeatureMatchStatus test_match_pair (const ValidityFeatureRecord *, gsize,
    const ValidityFeatureRecord *, gsize, const ValidityFeatureMatchLimits *,
    ValidityFeatureMatchResult **, ValidityFeatureMatchFailure *);
static guint8 *test_capture_build (const ValidityCaptureResources *, const ValidityCaptureInputs *, gsize *, GError **);
static gchar *test_capture_checksum (GChecksumType, const guchar *, gsize);
static gboolean G_GNUC_UNUSED no_provision (FpDevice *device, const gchar *destination,
    ValidityProvisionResult *result, ValidityPairingSnapshot **snapshot, GError **error)
{ (void)device; (void)destination; (void)result; (void)snapshot; (void)error; g_error ("OPEN reached persistent provisioning"); return FALSE; }
#define fpi_usb_transfer_submit fake_submit
#define OPENSSL_cleanse tracked_cleanse
#include "validity-handshake.c"
#define g_usb_device_reset fake_reset
#define g_usb_device_claim_interface fake_claim
#define g_usb_device_release_interface fake_release
#define g_usb_device_close tracked_close
#define fpi_device_open_complete tracked_open_complete
#define g_get_monotonic_time test_time
#define fpi_ssm_jump_to_state_delayed test_jump_delayed
#define validity_feature_extract test_extract
#define g_task_set_task_data test_task_data
#define validity_capture_build_rom33 test_capture_build
#define validity_pairing_provision_fresh_store no_provision
#define g_compute_checksum_for_data test_capture_checksum
#include "validity.c"
#define validity_feature_match_pair test_match_pair
#include "validity-actions.c"
#undef validity_feature_match_pair
#undef g_compute_checksum_for_data
#undef validity_pairing_provision_fresh_store
#undef validity_capture_build_rom33
#undef g_task_set_task_data
#undef validity_feature_extract
#undef g_get_monotonic_time
#undef g_usb_device_reset
#undef g_usb_device_claim_interface
#undef g_usb_device_release_interface
#undef g_usb_device_close
#undef fpi_device_open_complete
#undef OPENSSL_cleanse

typedef enum { BETA_TEST_OFF, BETA_TEST_ENROLL, BETA_TEST_VERIFY, BETA_TEST_WRONG, BETA_TEST_LOW_VERIFY,
  BETA_TEST_IDENTIFY, BETA_TEST_DUPLICATE, BETA_TEST_HELD_EXACT, BETA_TEST_NO_IMAGE, BETA_TEST_LOW_QUALITY, BETA_TEST_INCONSISTENT,
  BETA_TEST_WRONG_FIRST, BETA_TEST_CANDIDATES, BETA_TEST_FORCED, BETA_TEST_FORCED_SHORT, BETA_TEST_CHAIN, BETA_TEST_SWITCH_OFF, BETA_TEST_UNCLEAR, BETA_TEST_TOO_FAST, BETA_TEST_BAD_IMAGE, BETA_TEST_HELD, BETA_TEST_RESTART, BETA_TEST_RESTART_FULL,
  BETA_TEST_PROGRESS_CANCEL, BETA_TEST_WAIT_CANCEL, BETA_TEST_IO, BETA_TEST_BAD_PRINT, BETA_TEST_SIM, BETA_TEST_VERIFY_EXACT } BetaCase;
static BetaCase beta_case;
static FpPrint *beta_print;
static guint beta_progress, beta_retries, beta_retry_stage;
static gchar *beta_retry_message;
static gint beta_retry_code;
static gboolean beta_wrong_query;
/* Full and scan-setup-only preparations, and whether an acquisition just
 * re-armed itself (its interrupt deadline keeps counting down). */
static guint beta_preparations;

static gboolean
beta_enrolling (void)
{
  return beta_case == BETA_TEST_ENROLL || (beta_case >= BETA_TEST_DUPLICATE && beta_case <= BETA_TEST_IO);
}
static GMainContext *beta_test_context;
static GMainContext *beta_retired_context;
static gboolean beta_action_done;
static gboolean beta_verify_ok;
/* When >= 0, every completed comparison reports this support and aligned
 * descriptor median, to place the verification decision on its line. */
static gint beta_force_L = -1;
static guint beta_force_median;
static gboolean beta_verify_match;
static FpPrint *beta_enrolled;
static GError *beta_error;

#include "validity-test-reader.h"
/* Reader-model cases: every acquisition-time transfer goes to the model. */
static TestReader *sim;
static TestReaderAssumptions sim_assume;
static guint8 sim_reply[24576];
static gsize sim_reply_len;
static GString *sim_log;
static struct { gboolean gone, ready; const gchar *reason; guint captures, no_images, images, finger_up_programs, state_polls, full_preparations;
                gint64 ended_at, handled_at; guint resting_retries;
                gint64 last_image_at; gboolean done_ok; gchar *error; } sim_result;
static guint sim_scenario; /* 0: a tap, then a touch. 1: a finger resting through two identifications.
                              * 3: the action is cancelled at contact, then identify again. */
static gboolean sim_cancelled;
static void test_idle (GSourceFunc callback, gpointer data)
{
  GSource *source = g_idle_source_new ();
  g_source_set_callback (source, callback, data, NULL);
  g_source_attach (source, beta_test_context);
  g_source_unref (source);
}
static TestTlsPeer peer;
static const gchar *synthetic_template_sha256;

/* Substitute only the generated fixture's identity in this translation unit.
 * Keep the actual hash, loader, length check and structural admission active. */
static gchar *
test_capture_checksum (GChecksumType type, const guchar *bytes, gsize length)
{
  g_assert_cmpint (type, ==, G_CHECKSUM_SHA256);
  g_assert_cmpuint (length, ==, 1688);
  gchar *sha256=g_compute_checksum_for_data (type,bytes,length);
  if (g_strcmp0 (sha256,synthetic_template_sha256) == 0)
    {
      g_free (sha256);
      return g_strdup (validity_capture_template_sha256);
    }
  return sha256;
}

typedef enum { ACQUISITION_OFF, ACQUISITION_SUCCESS, ACQUISITION_EMPTY, ACQUISITION_TERMINAL,
  ACQUISITION_DEADLINE, ACQUISITION_LATE_READY, ACQUISITION_ACK, ACQUISITION_EXTENT, ACQUISITION_TRAILING, ACQUISITION_FRAME,
  ACQUISITION_IMAGE_SHORT, ACQUISITION_IMAGE_TINY, ACQUISITION_IMAGE_LONG,
  ACQUISITION_CANCEL_WAIT, ACQUISITION_CANCEL_WORKER, ACQUISITION_CANCEL_PUBLICATION, ACQUISITION_BUILD_REFUSAL,
  ACQUISITION_PREP_ROM, ACQUISITION_PREP_RAW, ACQUISITION_PREP_TRAILING,
  ACQUISITION_PREP_EXTENT, ACQUISITION_PREP_IO, ACQUISITION_CANCEL_PREP, ACQUISITION_CANCEL_START } AcquisitionCase;
static AcquisitionCase selected_acquisition;
static struct {
  AcquisitionCase kind;
  guint transfers, events, commands, destroyed, works_freed, worker_calls;
  guint interrupt_timeout, preparation, opcode;
  gboolean preparation_reply;
  ValidityNativeOpen *open;
  ValidityCalibrationState *calibration;
  gint64 now;
  gboolean done, worker_waiting, worker_release, no_image_seen;
  /* Firmware-flagged bad images served, and Windows' sensitivity P the next
   * capture program must carry (100, minus 10 per bad image; below 10 it
   * starts again from 100), modelled independently of the driver. */
  guint bad_served, expected_p;
  guint bulk_out, bulk_at_no_image, finish, finish_from;
  guint finger_up_cmds, finger_up_reply, cancel_stops;
  ValidityAcquisitionOutcome outcome;
  GMutex mutex;
  GCond condition;
  GCancellable *cancel;
  ValidityFeatureExtractResult *features;
  GError *error;
} acquisition;
static guint beta_no_image (void) { return (beta_case == BETA_TEST_NO_IMAGE && acquisition.no_image_seen) + acquisition.bad_served; }

typedef enum {
  SUCCESS, LATE_CANCEL, RESET_FAILURE, CLAIM_FAILURE, GEOMETRY_FAILURE,
  ENDPOINT_KIND_FAILURE, ENDPOINT_ADDRESS_FAILURE, ENDPOINT_PACKET_FAILURE, READMIT_FAILURE, PLAIN_STATUS, PLAIN_ROM, TLS_AUTH, CAL_STATUS, CAL_ROM, CAL_RAW,
  IO_FAILURE, SHORT_OUT, BAD_IN, CANCEL_HANDOFF, CANCEL_RESET, CANCEL_CLAIM,
  RELEASE_FAILURE, HANDLE_FAILURE, CLOSE_RELEASE_FAILURE
} Case;
static struct {
  Case kind;
  guint at, transfers, pending, resets, claims, releases, closes;
  guint plain, calibration, raw, complete_calls, tls_freed, calibration_freed, context_freed;
  guint8 opcode;
  gboolean initialized, done, success, claimed, publication, cached, fresh;
  gboolean selected_template;
  FpDevice *device;
  GCancellable *cancel;
  GError *error;
} run;

static void
tracked_cleanse (void *p, size_t size)
{
  if (size == sizeof (ValidityStrictTls)) run.tls_freed++;
  if (size == sizeof (ValidityCalibrationOperation)) run.calibration_freed++;
  if (size == sizeof (ValidityNativeOpen)) run.context_freed++;
  if (size == sizeof (ValidityAcquisition)) acquisition.destroyed++;
  if (size == sizeof (ValidityExtractionWork)) acquisition.works_freed++;
  OPENSSL_cleanse (p,size);
}
static gboolean refuse (GError **error, const gchar *message)
{ g_set_error_literal (error,G_IO_ERROR,G_IO_ERROR_FAILED,message); return FALSE; }
static gboolean fake_reset (GUsbDevice *usb, GError **error)
{
  g_assert_true (g_usb_device_is_emulated (usb)); run.resets++;
  if (run.kind == CANCEL_RESET) g_cancellable_cancel (run.cancel);
  return run.kind == RESET_FAILURE ? refuse (error,"synthetic reset failure") : TRUE;
}
static gboolean fake_claim (GUsbDevice *usb, gint iface, GUsbDeviceClaimInterfaceFlags flags, GError **error)
{
  (void)usb; g_assert_cmpint (iface, ==, 0); g_assert_cmpuint (flags, ==, 0);
  run.claims++; g_assert_false (run.claimed);
  if (run.kind == CLAIM_FAILURE) return refuse (error,"synthetic claim failure");
  run.claimed=TRUE;
  if (run.kind == CANCEL_CLAIM) g_cancellable_cancel (run.cancel);
  return TRUE;
}
static gboolean fake_release (GUsbDevice *usb, gint iface, GUsbDeviceClaimInterfaceFlags flags, GError **error)
{
  (void)usb; (void)flags; g_assert_cmpint (iface, ==, 0);
  g_assert_true (run.claimed); run.releases++;
  if (run.kind == RELEASE_FAILURE || run.kind == CLOSE_RELEASE_FAILURE)
    return refuse (error,"synthetic release failure");
  run.claimed=FALSE; return TRUE;
}
static gboolean tracked_close (GUsbDevice *usb, GError **error)
{
  run.closes++;
  if (run.kind == HANDLE_FAILURE) return refuse (error,"synthetic close failure");
  gboolean result=g_usb_device_close (usb,error);
  if (result) run.claimed=FALSE;
  return result;
}

static void
tracked_open_complete (FpDevice *device, GError *error)
{
  FpiDeviceValidity0088 *self=FPI_DEVICE_VALIDITY_0088 (device);
  run.complete_calls++;
  g_assert_cmpuint (run.pending, ==, 0);
  g_assert_null (self->calibration_ssm);
  if (self->native_open) { g_assert_null (self->native_open->parent); g_assert_null (self->native_open->tls_child); }
  if (error == NULL)
    {
      g_assert_true (self->session.cipher_active);
      g_assert_nonnull (self->native_open->snapshot);
      g_assert_cmpuint (run.tls_freed, ==, 1);
      g_assert_cmpuint (run.context_freed, ==, 0);
      if (run.cached)
        {
          g_assert_cmpuint (run.transfers, ==, 14);
          g_assert_cmpuint (run.calibration_freed, ==, 0);
          g_assert_null (self->calibration_state);
          g_assert_false (self->native_open->prepared);
        }
      else
        {
          ValidityCalibrationView view;
          g_assert_cmpuint (run.transfers, ==, 42);
          g_assert_cmpuint (run.tls_freed, ==, 1); g_assert_cmpuint (run.calibration_freed, ==, 1);
          g_assert_cmpuint (run.context_freed, ==, 0);
          g_assert_true (validity_calibration_state_view (self->calibration_state,&view));
          g_assert_cmpint (view.stage, ==, VALIDITY_CALIBRATION_COMPLETE);
          for (guint i=0; i<8512; i++) { g_assert_cmpuint (view.s80[i], ==, 128); g_assert_cmpuint (view.baseline[i], ==, 73); }
          g_assert_nonnull (self->native_open->snapshot);
          const ValidityCaptureResources *resources=&self->native_open->resources;
          g_assert_cmpuint (resources->word0e, ==, run.selected_template ? 333 : 11);
          g_assert_cmpuint (resources->word9c, ==, run.selected_template ? 0 : 7);
          g_assert_cmpuint (resources->threshold0, ==, run.selected_template ? 400 : 11);
          g_assert_cmpuint (resources->threshold1, ==, run.selected_template ? 380 : 22);
          g_assert_cmpuint (resources->byte3, ==, run.selected_template ? 50 : 33);
          g_assert_cmpuint (resources->byte4, ==, run.selected_template ? 100 : 44);
          for (guint i=0; i<56; i++)
            g_assert_cmpuint (resources->static_data.data[i], ==, run.selected_template ? 12+i : 0);
          if (run.selected_template)
            {
              g_autofree gchar *sha256=g_compute_checksum_for_data (G_CHECKSUM_SHA256,
                  resources->template.data,resources->template.length);
              g_assert_cmpstr (sha256, ==, synthetic_template_sha256);
            }
        }
      run.publication=TRUE;
    }
  else
    {
      g_assert_null (self->native_open); g_assert_null (self->calibration_state);
      g_assert_false (self->session.cipher_active); g_assert_null (self->session.handshake_hash_ctx);
      g_assert_cmpuint (run.closes, ==, 1);
      if (run.kind == RELEASE_FAILURE || run.kind == HANDLE_FAILURE)
        { g_assert_true (self->native_cleanup_failed); g_assert_nonnull (strstr (error->message,"synthetic")); }
    }
  fpi_device_open_complete (device,error);
  /* Deterministically hit public cancellation after driver publication and
   * before libfprint returns OPEN from idle. The caller must still close. */
  if (run.kind == LATE_CANCEL && error == NULL) g_cancellable_cancel (run.cancel);
}

static const guint8 calibration_opcodes[] = {0x1a,6,0x5b,1,0x19,0x75,0x6f,0x1a,6,0x5b,6,2,2};
static GByteArray *
response_for (FpiUsbTransfer *t)
{
  if (run.transfers <= 10)
    {
      if (t->endpoint == 1)
        {
          run.opcode=native_plain_opcodes[run.plain++];
          g_assert_cmpuint (t->buffer[0], ==, run.opcode);
          g_assert_cmpuint (t->length, ==, run.opcode == 6 ? 661 : 1);
          if (run.opcode == 6) g_assert_cmpmem (t->buffer+1,660,validity_init_msg4_payload,660);
          return NULL;
        }
      guint8 plain[24576]; gsize size=test_calibration_response (run.opcode,plain);
      if (run.opcode == 0x1a) plain[0]=plain[1]=0;
      if (run.kind == PLAIN_STATUS && run.opcode == 0x5b) plain[0]=1;
      if (run.kind == PLAIN_ROM && run.opcode == 1) plain[13]=0;
      GByteArray *response=g_byte_array_new (); append (response,plain,size); return response;
    }
  if (run.transfers <= 14)
    {
      if (run.transfers == 11) { test_tls_first (&peer,t->buffer,t->length,0); return NULL; }
      if (run.transfers == 12)
        {
          if (run.fresh) peer.first->data[47]=0x0b; /* Fresh Certificate is forbidden. */
          return g_byte_array_ref (peer.first);
        }
      if (run.transfers == 13)
        { test_tls_second (&peer,t->buffer,t->length,run.kind == TLS_AUTH ? TEST_TLS_BAD_VERIFY : TEST_TLS_OK); return NULL; }
      return g_byte_array_ref (peer.final);
    }
  if (t->endpoint == 1)
    {
      GByteArray *plain=test_tls_read_record (&peer,t->buffer,t->length,0x17);
      g_assert_cmpuint (run.calibration, <, G_N_ELEMENTS (calibration_opcodes));
      run.opcode=calibration_opcodes[run.calibration++]; g_assert_cmpuint (plain->data[0], ==, run.opcode);
      if (run.opcode == 6) g_assert_cmpuint (plain->len, ==, run.calibration == 11 ? 10501 : 661);
      if (run.opcode == 0x6f)
        { guint8 request[9]; validity_calibration_request_encode (request); g_assert_cmpmem (plain->data,plain->len,request,9); }
      if (run.opcode == 2) g_assert_cmpuint (plain->len, ==, run.calibration == 12 ? 1929 : 10281);
      g_byte_array_unref (plain); return NULL;
    }
  guint8 plain[24576]; gsize size=test_calibration_response (run.opcode,plain);
  if (run.kind == CAL_STATUS && run.opcode == 0x75) plain[0]=1;
  if (run.kind == CAL_ROM && run.opcode == 1) plain[13]=0;
  return test_tls_record (&peer,0x17,plain,size);
}

/* The light a touch or an action ends with: any light program but the scan
 * one, which belongs to a preparation. Its duration identifies it. */
static struct { guint32 last; gboolean reply; } test_light;
static gboolean
test_light_transfer (FpiUsbTransfer *t)
{
  if (t->endpoint == 1)
    {
      g_autoptr(GByteArray) plain=test_tls_read_record (&peer,t->buffer,t->length,0x17);
      guint32 duration=plain->len == 125 ? plain->data[1] | (plain->data[2]<<8) | (plain->data[3]<<16) : 0;
      if (plain->data[0] != 0x39 || duration == 180000) return FALSE;
      g_assert_true (duration == 500 || duration == 750 || duration == 1);
      test_light.last=duration; test_light.reply=TRUE; t->actual_length=t->length;
    }
  else if (test_light.reply && t->endpoint == 0x81)
    {
      const guint8 ok[2]={0};
      g_autoptr(GByteArray) response=test_tls_record (&peer,0x17,ok,2);
      memcpy (t->buffer,response->data,response->len); t->actual_length=response->len;
      test_light.reply=FALSE;
    }
  else return FALSE;
  g_assert_cmpuint (run.pending, ==, 1); run.pending--;
  t->callback (t,t->device,t->user_data,NULL);
  fpi_usb_transfer_unref (t); return TRUE;
}

static gboolean complete_acquisition_transfer (gpointer data);
static gboolean
sim_transfer (FpiUsbTransfer *t)
{
  GError *error=NULL;
  gint64 now_ms=acquisition.now/1000;
  if (t->endpoint == 0x83)
    {
      TestReaderEvent ev;
      if (sim->state == TEST_READER_GONE)
        error=g_error_new_literal (G_USB_DEVICE_ERROR,G_USB_DEVICE_ERROR_NO_DEVICE,"simulated reader gone");
      else if (test_reader_interrupt (sim,acquisition.interrupt_timeout ? now_ms+acquisition.interrupt_timeout : G_MAXINT64,&ev))
        {
          acquisition.now=MAX (acquisition.now,ev.at*1000); memcpy (t->buffer,ev.status,5); t->actual_length=5;
          g_string_append_printf (sim_log,"@%" G_GINT64_FORMAT " %02x%02x%02x ",ev.at,ev.status[0],ev.status[1],ev.status[2]);
          if (sim_scenario == 3 && !sim_cancelled && ev.status[0] == 2)
            {
              /* The client cancels as the finger lands: the pending interrupt
               * read ends cancelled, the capture stays armed on the reader. */
              sim_cancelled=TRUE;
              g_string_append (sim_log,"CANCEL ");
              g_cancellable_cancel (fpi_device_get_cancellable (t->device));
              t->actual_length=0;
              error=g_error_new_literal (G_IO_ERROR,G_IO_ERROR_CANCELLED,"simulated cancel at contact");
            }
        }
      else
        {
          /* A read with no deadline on a reader that will raise nothing more
           * would wait forever: the scenario is wrong. */
          if (acquisition.interrupt_timeout == 0) g_error ("reader model: endless wait (%s)",sim_log->str);
          acquisition.now+=(gint64) acquisition.interrupt_timeout*1000; t->actual_length=0;
          error=g_error_new_literal (G_USB_DEVICE_ERROR,G_USB_DEVICE_ERROR_TIMED_OUT,"simulated quiet reader");
        }
    }
  else if (t->endpoint == 1)
    {
      GByteArray *plain=test_tls_read_record (&peer,t->buffer,t->length,0x17);
      guint8 op=plain->data[0];
      acquisition.bulk_out++;
      g_string_append_printf (sim_log,"%02x%s ",op,op == 0x51 && plain->len >= 3 && plain->data[2] == 0 && plain->data[1] == 0 ? "/0" : "");
      sim_reply_len=test_reader_command (sim,now_ms,plain->data,plain->len,sim_reply,sizeof sim_reply);
      if (sim_scenario == 4 && op == 2 && test_reader_control (plain->data,plain->len) == 0x13)
        {
          /* The client cancels while the finger-up program is on the wire. */
          g_string_append (sim_log,"CANCEL ");
          g_cancellable_cancel (fpi_device_get_cancellable (t->device));
        }
      if (sim_reply_len && op != 2 && op != 0x51 && op != 4 && op != 0x52 && op != 0x17 && op != 5)
        sim_reply_len=test_calibration_response (op,sim_reply);
      if (sim_reply_len == 8082)
        {
          put16 (sim_reply+2,0x1f8c); put16 (sim_reply+6,56); put16 (sim_reply+8,144); put16 (sim_reply+12,8);
          test_feature_image (1,sim_reply+18);
        }
      g_byte_array_unref (plain);
      acquisition.now+=1000;
    }
  else if (sim_reply_len == 0)
    error=g_error_new_literal (G_USB_DEVICE_ERROR,G_USB_DEVICE_ERROR_NO_DEVICE,"simulated reader gone");
  else
    {
      GByteArray *response=test_tls_record (&peer,0x17,sim_reply,sim_reply_len);
      memcpy (t->buffer,response->data,response->len); t->actual_length=response->len;
      g_byte_array_unref (response);
    }
  t->callback (t,t->device,t->user_data,error);
  fpi_usb_transfer_unref (t); return G_SOURCE_REMOVE;
}
static gboolean
complete_transfer (gpointer data)
{
  FpiUsbTransfer *t=data; GError *error=NULL;
  g_assert_cmpuint (run.pending, ==, 1); run.pending--;
  g_assert_cmpint (fpi_device_get_current_action (t->device), ==, FPI_DEVICE_ACTION_OPEN);
  g_assert_true (run.claimed); g_assert_cmpuint (run.complete_calls, ==, 0);
  t->actual_length=t->length;
  if (t->endpoint == 0x82)
    {
      run.raw++; memset (t->buffer,run.raw == 1 ? 128 : 73,t->length);
      if (run.kind == CAL_RAW) t->actual_length--;
    }
  else
    {
      GByteArray *response=response_for (t);
      if (response)
        { memcpy (t->buffer,response->data,response->len); t->actual_length=response->len; g_byte_array_unref (response); }
    }
  if (run.transfers == run.at)
    {
      if (run.kind == IO_FAILURE || run.kind == RELEASE_FAILURE || run.kind == HANDLE_FAILURE)
        error=g_error_new_literal (G_IO_ERROR,G_IO_ERROR_FAILED,"synthetic transport failure");
      if (run.kind == SHORT_OUT) t->actual_length--;
      if (run.kind == BAD_IN) t->actual_length=t->length+1;
      if (run.kind == CANCEL_HANDOFF) g_cancellable_cancel (run.cancel);
    }
  t->callback (t,t->device,t->user_data,error);
  fpi_usb_transfer_unref (t); return G_SOURCE_REMOVE;
}
static void
fake_submit (FpiUsbTransfer *t, guint timeout, GCancellable *cancel, FpiUsbTransferCallback cb, gpointer data)
{
  if (acquisition.kind != ACQUISITION_OFF)
    {
      g_assert_cmpuint (run.pending, ==, 0); run.pending++;
      g_assert_cmpint (fpi_device_get_current_action (t->device), ==,
          beta_enrolling () ? FPI_DEVICE_ACTION_ENROLL :
          beta_case == BETA_TEST_IDENTIFY || beta_case == BETA_TEST_SIM ? FPI_DEVICE_ACTION_IDENTIFY : FPI_DEVICE_ACTION_VERIFY);
      g_assert_false (g_cancellable_is_cancelled (cancel));
      if (t->type == FP_TRANSFER_INTERRUPT)
        {
          g_assert_cmpuint (t->endpoint, ==, 0x83);
          g_autoptr(GPtrArray) interfaces=g_usb_device_get_interfaces (fpi_device_get_usb_device (t->device),NULL);
          gboolean declared=FALSE;
          g_assert_nonnull (interfaces);
          for (guint i=0; i<interfaces->len; i++)
            {
              GUsbInterface *interface=g_ptr_array_index (interfaces,i);
              if (g_usb_interface_get_number (interface) != 0 || g_usb_interface_get_alternate (interface) != 0)
                continue;
              g_autoptr(GPtrArray) endpoints=g_usb_interface_get_endpoints (interface);
              g_assert_nonnull (endpoints);
              for (guint j=0; j<endpoints->len; j++)
                {
                  GUsbEndpoint *endpoint=g_ptr_array_index (endpoints,j);
                  if (g_usb_endpoint_get_address (endpoint) == t->endpoint)
                    { g_assert_cmpuint (g_usb_endpoint_get_kind (endpoint), ==, 5); declared=TRUE; }
                }
            }
          g_assert_true (declared);
          if (sim) { acquisition.interrupt_timeout=timeout; acquisition.transfers++; t->callback=cb; t->user_data=data;
                     test_idle (complete_acquisition_transfer,t); return; }
          /* No deadline until contact (the second status here); then 2 s from
           * contact for verify and identify, none for enrollment. Nothing is
           * read after no image. */
          g_assert_false (acquisition.no_image_seen && acquisition.finish < 4);
          if (acquisition.events < 2 || beta_enrolling ()) g_assert_cmpuint (timeout, ==, 0);
          else { g_assert_cmpuint (timeout, >, 0); g_assert_cmpuint (timeout, <=, 2000); }
          acquisition.interrupt_timeout=timeout;
        }
      else
        {
          g_assert_cmpint (t->type, ==, FP_TRANSFER_BULK);
          g_assert_true (t->endpoint == 1 || t->endpoint == 0x81);
          g_assert_cmpuint (timeout, ==, 5000);
        }
      acquisition.transfers++; t->callback=cb; t->user_data=data;
      test_idle (complete_acquisition_transfer,t); return;
    }
  g_assert_cmpuint (run.pending, ==, 0); g_assert_cmpuint (timeout, ==, 5000);
  g_assert_false (g_cancellable_is_cancelled (cancel));
  g_assert_true (run.claimed); run.pending++; run.transfers++;
  g_assert_cmpuint (run.transfers, <=, 42);
  t->callback=cb; t->user_data=data; test_idle (complete_transfer,t);
}
static guint8 *test_capture_build (const ValidityCaptureResources *resources,
    const ValidityCaptureInputs *inputs, gsize *length, GError **error)
{
  if (acquisition.kind == ACQUISITION_BUILD_REFUSAL)
    {
      *length=0;
      g_set_error_literal (error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"synthetic ordinary builder refusal");
      return NULL;
    }
  return validity_capture_build_rom33 (resources,inputs,length,error);
}
static gint64 test_time (void) { return acquisition.kind ? acquisition.now : g_get_monotonic_time (); }
/* A driver delay passes on the virtual clock too (the real timer still runs). */
#undef fpi_ssm_jump_to_state_delayed
static void test_jump_delayed (FpiSsm *ssm, int state, int delay)
{
  if (acquisition.kind) acquisition.now += (gint64) delay * 1000;
  fpi_ssm_jump_to_state_delayed (ssm, state, delay);
}
static void test_task_data (GTask *task, gpointer data, GDestroyNotify destroy)
{
  g_task_set_task_data (task,data,destroy);
  if (data == NULL && acquisition.kind == ACQUISITION_CANCEL_PUBLICATION)
    g_cancellable_cancel (acquisition.cancel);
}
static gboolean release_worker (gpointer unused)
{
  (void) unused;
  g_assert_false (acquisition.done); g_assert_cmpuint (acquisition.destroyed, ==, 0);
  g_cancellable_cancel (acquisition.cancel);
  g_assert_nonnull (FPI_DEVICE_VALIDITY_0088 (run.device)->acquisition_ssm);
  g_mutex_lock (&acquisition.mutex);
  acquisition.worker_release=TRUE; g_cond_signal (&acquisition.condition);
  g_mutex_unlock (&acquisition.mutex);
  return G_SOURCE_REMOVE;
}
/* A finger captured twice without moving exhausted the real matcher's budget
 * on hardware (2026-12-15). Synthetic features never do, so the exact-repeat
 * case reports that outcome for byte-identical samples; every other
 * comparison runs the real matcher. */
/* The first descriptor byte of record 20 for a placement's distinct records
 * (test_extract); placement 0 keeps the extractor's own descriptors. */
static guint8
test_placement_byte (guint placement)
{
  return (guint8) g_int_hash ((gint[]) { (gint) (placement * 4099 + 20 * 31) });
}

/* Which enrollment placement a sample carries; 0 for the first, unmoved one. */
static guint
test_placement (const ValidityFeatureRecord *records)
{
  for (guint p = 1; p < VALIDITY_BETA_ATTEMPTS + VALIDITY_BETA_MIN_VIEWS; p++)
    if (records[20].descriptor[0] == test_placement_byte (p))
      return p;
  return 0;
}

/* The held case: placements 3-6 are far placements no retained view supports;
 * only placement 7 reaches them. Four are held, so the oldest (3) is dropped,
 * and placement 7 links the other three into the print. */
#define TEST_HELD_FIRST 3
#define TEST_HELD_LAST 6
#define TEST_HELD_LINK 7
#define TEST_HELD_LINKED (TEST_HELD_LAST - TEST_HELD_FIRST)

static gboolean
test_far (guint placement)
{
  return placement >= TEST_HELD_FIRST && placement <= TEST_HELD_LAST;
}

/* The restart cases: after a genuine first touch, two (or three) touches of
 * another finger anchor the print; genuine touches then restart it. */
static guint
test_wrong_last (void)
{
  return beta_case == BETA_TEST_RESTART ? 2 : beta_case == BETA_TEST_RESTART_FULL ? 3 : 0;
}

/* Held touches a progress report at this stage has already counted as views. */
static guint
test_linked (gint stages)
{
  return beta_case == BETA_TEST_HELD && stages > TEST_HELD_FIRST + 1 ?
         MIN ((guint) stages - TEST_HELD_FIRST - 1, TEST_HELD_LINKED) : 0;
}

static ValidityFeatureMatchStatus
test_match_pair (const ValidityFeatureRecord *query, gsize query_count,
                 const ValidityFeatureRecord *gallery, gsize gallery_count,
                 const ValidityFeatureMatchLimits *limits,
                 ValidityFeatureMatchResult **out_result, ValidityFeatureMatchFailure *out_failure)
{
  if ((beta_case == BETA_TEST_HELD_EXACT || beta_case == BETA_TEST_SWITCH_OFF || beta_case == BETA_TEST_VERIFY_EXACT) &&
      query_count == gallery_count &&
      !memcmp (query, gallery, query_count * sizeof (*query)))
    {
      *out_result = NULL;
      return VALIDITY_FEATURE_MATCH_WORK_LIMIT;
    }
  ValidityFeatureMatchStatus status = validity_feature_match_pair (query, query_count, gallery, gallery_count,
                                                                 limits, out_result, out_failure);
  /* A fourth placement that only the later views reach: no support from the
   * first view (the only one without placement descriptors). */
  if (beta_case == BETA_TEST_CHAIN && status == VALIDITY_FEATURE_MATCH_OK && query_count > 20 && gallery_count > 20 &&
      query[20].descriptor[0] == test_placement_byte (3) && !test_placement (gallery))
    (*out_result)->L = 0;
  if (beta_case == BETA_TEST_HELD && status == VALIDITY_FEATURE_MATCH_OK && query_count > 20 && gallery_count > 20)
    {
      guint q = test_placement (query), g = test_placement (gallery);
      if ((test_far (q) && g != TEST_HELD_LINK) || (test_far (g) && q != TEST_HELD_LINK))
        (*out_result)->L = 0;
    }
  if (beta_force_L >= 0 && status == VALIDITY_FEATURE_MATCH_OK)
    {
      (*out_result)->L = beta_force_L;
      (*out_result)->aligned_median = beta_force_median;
    }
  return status;
}

static ValidityFeatureExtractStatus
test_extract (const guint8 *raw, gsize size, const ValidityFeatureExtractResources *resources,
              ValidityFeatureExtractResult **out)
{
  guint8 expected[8064]; test_feature_image (acquisition.kind == ACQUISITION_EMPTY ? 0 : 1,expected);
  g_assert_cmpmem (raw,size,expected,sizeof expected);
  ValidityFeatureExtractStatus status=validity_feature_extract (raw,size,resources,out);
  /* Give each enrollment capture a distinct placement, like a real new touch:
   * placements share their first 20 records (support well above 6, below the
   * resting-finger level); elsewhere they carry their own descriptors at
   * moved positions, so the aligned overlap holds only the shared area (the
   * same positions with other descriptors would be a different finger). The
   * duplicate case is a finger left resting: the third capture repeats the
   * second placement with one record nudged, so it is near but not identical. */
  gboolean repeat = (beta_case == BETA_TEST_DUPLICATE || beta_case == BETA_TEST_HELD_EXACT) &&
                    acquisition.worker_calls == 2;
  guint placement = repeat ? 1 : acquisition.worker_calls;
  /* Windows' overlap switch-off: after three views, two partial contacts and
   * then repeated placements over the first view's area (near it, as the
   * duplicate case). Six refusals switch the overlap test off; the next
   * repeat is admitted. */
  gboolean switch_off = beta_case == BETA_TEST_SWITCH_OFF;
  gboolean replaced = switch_off && acquisition.worker_calls >= 5 && acquisition.worker_calls <= 9;
  if (replaced)
    placement = 0;
  if (sim)
    {
      /* The reader model's touches: one placement per touch, the same
       * features for every capture of a resting touch. */
      placement = 0;
      for (gsize t = 0; t < sim->n_touches; t++)
        if (sim->touches[t].down <= sim->last_image_at) placement = t;
    }
  if ((beta_enrolling () || sim) && placement > 0)
    for (guint i = 20; i < (*out)->count; i++)
      {
        for (guint b = 0; b < 16; b++)
          (*out)->records[i].descriptor[b] = (guint8) g_int_hash ((gint[]) { (gint) (placement * 4099 + i * 31 + b) });
        (*out)->records[i].y = ((*out)->records[i].y + 28) % 56;
      }
  /* Another finger: the shared area carries other descriptors, the same for
   * each of its touches, so they support each other and no genuine touch. */
  if (acquisition.worker_calls >= 1 && acquisition.worker_calls <= test_wrong_last ())
    for (guint i = 0; i < 20 && i < (*out)->count; i++)
      for (guint b = 0; b < 16; b++)
        (*out)->records[i].descriptor[b] ^= 0x5a;
  /* The last switch-off repeat is exact: it exhausts the comparison budget
   * after the overlap test is off, and is admitted as a view. */
  if (((beta_case == BETA_TEST_DUPLICATE && acquisition.worker_calls == 2) ||
       (replaced && acquisition.worker_calls < 9)) && (*out)->count > 20)
    (*out)->records[20].x = ((*out)->records[20].x + 1) % 144;
  /* A partial first contact: keep one record under the enrollment floor. */
  if ((beta_case == BETA_TEST_LOW_QUALITY && acquisition.worker_calls == 0) ||
      (switch_off && (acquisition.worker_calls == 3 || acquisition.worker_calls == 4)))
    (*out)->count = VALIDITY_BETA_MIN_QUALITY_RECORDS - 1;
  /* Another finger first, or five mutually inconsistent first touches that
   * overflow the candidate slots, each with one uniform descriptor fill. */
  static const guint8 fills[] = { 0x00, 0xff, 0x0f, 0xf0, 0x33 };
  gint fill = beta_case == BETA_TEST_WRONG_FIRST && acquisition.worker_calls == 0 ? 0xff :
              beta_case == BETA_TEST_CANDIDATES && acquisition.worker_calls < G_N_ELEMENTS (fills) ?
              fills[acquisition.worker_calls] : -1;
  if (fill >= 0)
    for (guint i = 0; i < (*out)->count; i++)
      memset ((*out)->records[i].descriptor, fill, 16);
  /* A third capture of another finger, inconsistent with the print; for the
   * forced case every touch after the fourth. */
  if ((beta_case == BETA_TEST_INCONSISTENT && acquisition.worker_calls == 2) ||
      (beta_case == BETA_TEST_FORCED && acquisition.worker_calls >= VALIDITY_BETA_MIN_VIEWS) ||
      /* Two views when the attempts run out: enrollment continues until it
       * holds four, then completes at once. */
      (beta_case == BETA_TEST_FORCED_SHORT && acquisition.worker_calls >= 2 &&
       acquisition.worker_calls < VALIDITY_BETA_ATTEMPTS + 2))
    for (guint i = 0; i < (*out)->count; i++)
      memset ((*out)->records[i].descriptor, 0xff, 16);
  /* A partial verification contact, one record under the verification floor. */
  if (beta_case == BETA_TEST_LOW_VERIFY)
    (*out)->count = VALIDITY_BETA_MIN_VERIFY_RECORDS - 1;
  if (beta_case == BETA_TEST_WRONG || beta_wrong_query)
    for (guint i = 0; i < (*out)->count; i++)
      memset ((*out)->records[i].descriptor, 0xff, 16);
  g_mutex_lock (&acquisition.mutex); acquisition.worker_calls++;
  if (acquisition.kind == ACQUISITION_CANCEL_WORKER)
    {
      acquisition.worker_waiting=TRUE;
      g_idle_add (release_worker,NULL);
      while (!acquisition.worker_release) g_cond_wait (&acquisition.condition,&acquisition.mutex);
    }
  g_mutex_unlock (&acquisition.mutex);
  return status;
}
static gboolean
complete_acquisition_transfer (gpointer data)
{
  FpiUsbTransfer *t=data; GError *error=NULL;
  FpiDeviceValidity0088 *self=FPI_DEVICE_VALIDITY_0088 (t->device);
  if (self->acquisition_ssm == NULL)
    {
      /* Between acquisitions the action only sets the light. */
      if (sim) { run.pending--; t->actual_length=t->length; return sim_transfer (t); }
      gboolean light=test_light_transfer (t);
      g_assert_true (light);
      return G_SOURCE_REMOVE;
    }
  g_assert_true (self->native_open == acquisition.open);
  g_assert_true (self->calibration_state == acquisition.calibration);
  ValidityCalibrationView view;
  g_assert_true (validity_calibration_state_view (self->calibration_state,&view));
  g_assert_cmpint (view.stage, ==, VALIDITY_CALIBRATION_COMPLETE);
  g_assert_true (self->session.cipher_active); g_assert_nonnull (self->acquisition_ssm);
  g_assert_true (self->native_open->acquisition_spent);
  g_assert_cmpuint (run.pending, ==, 1);
  if (acquisition.kind == ACQUISITION_CANCEL_PREP)
    {
      g_cancellable_cancel (acquisition.cancel);
      g_assert_false (acquisition.done); g_assert_cmpuint (acquisition.destroyed, ==, 0);
    }
  run.pending--; t->actual_length=t->length;
  if (sim) return sim_transfer (t);
  if (acquisition.finger_up_reply)
    {
      /* The finger-up wait's replies: program ack, no finger, stop pair. */
      guint8 plain[8]={0};
      GByteArray *response=test_tls_record (&peer,0x17,plain,acquisition.finger_up_reply);
      memcpy (t->buffer,response->data,response->len); t->actual_length=response->len;
      g_byte_array_unref (response); acquisition.finger_up_reply=0;
      t->callback (t,t->device,t->user_data,error);
      fpi_usb_transfer_unref (t); return G_SOURCE_REMOVE;
    }
  if (acquisition.preparation < 11 || acquisition.preparation_reply)
    {
      const guint8 opcodes[]={0x1a,6,0x5b,1,0x19,0x75,0x39,0x1a,6,0x5b,6};
      if (t->endpoint == 1)
        {
          GByteArray *plain=test_tls_read_record (&peer,t->buffer,t->length,0x17);
          FpiDeviceValidity0088 *owner=FPI_DEVICE_VALIDITY_0088 (t->device);
          if (acquisition.preparation == 0 && !acquisition.preparation_reply && plain->data[0] != 0x1a &&
              plain->data[0] != 0x39)
            {
              /* Windows' finger-up wait before a verify or identify that follows
               * the last capture closely: control-0x13 program, four
               * finger-state polls, then the stop pair. */
              static const guint8 sequence[]={2,0x17,0x17,0x17,0x17,4,0x52};
              g_assert_false (beta_enrolling ());
              g_assert_cmpuint (acquisition.finger_up_cmds, <, sizeof sequence);
              g_assert_cmpuint (plain->data[0], ==, sequence[acquisition.finger_up_cmds]);
              if (acquisition.finger_up_cmds == 0)
                {
                  ValidityCalibrationView up;
                  g_assert_true (validity_calibration_state_view (owner->calibration_state,&up));
                  ValidityCaptureInputs input={.s68={up.s68,56},.s80={up.s80,8512},.baseline={up.baseline,8512},
                    .rows=0,.argument6=1,.finger_up=TRUE,.c230=100,.c234=200,.c238=40};
                  gsize length; g_autofree guint8 *expected=validity_capture_build_rom33 (&owner->native_open->resources,&input,&length,NULL);
                  g_assert_nonnull (expected); g_assert_cmpmem (plain->data,plain->len,expected,length);
                }
              else g_assert_cmpuint (plain->len, ==, 1);
              acquisition.finger_up_reply=plain->data[0] == 0x17 ? 7 : 2;
              acquisition.finger_up_cmds++; acquisition.bulk_out++;
              g_byte_array_unref (plain);
              t->callback (t,t->device,t->user_data,error);
              fpi_usb_transfer_unref (t); return G_SOURCE_REMOVE;
            }
          if (acquisition.preparation == 0)
            {
              /* A finger-up wait, when one ran, was complete. */
              g_assert_true (acquisition.finger_up_cmds == 0 || acquisition.finger_up_cmds == 7);
              acquisition.finger_up_cmds=0;
            }
          guint index=acquisition.preparation++;
          acquisition.bulk_out++;
          if (index == 0) beta_preparations++;
          if (index == 0 && owner->native_open->capture_cached)
            {
              /* Later captures of an OPEN send the scan setup alone. */
              index=6; acquisition.preparation=11;
            }
          acquisition.opcode=opcodes[index]; acquisition.preparation_reply=TRUE;
          g_assert_cmpuint (plain->data[0], ==, acquisition.opcode);
          if (index == 10)
            {
              g_assert_cmpuint (plain->len, ==, VALIDITY_ENROLL_HOSTPART_BLOB_LEN+1);
              g_assert_cmpmem (plain->data+1,plain->len-1,
                  validity_enroll_hostpart_blob,VALIDITY_ENROLL_HOSTPART_BLOB_LEN);
            }
          else if (acquisition.opcode == 6)
            g_assert_cmpmem (plain->data+1,plain->len-1,validity_init_msg4_payload,VALIDITY_INIT_MSG4_PAYLOAD_LEN);
          else if (acquisition.opcode == 0x39) g_assert_cmpuint (plain->len, ==, 125);
          else g_assert_cmpuint (plain->len, ==, 1);
          g_byte_array_unref (plain);
          if (acquisition.kind == ACQUISITION_PREP_EXTENT) t->actual_length--;
          if (acquisition.kind == ACQUISITION_PREP_IO)
            error=g_error_new_literal (G_IO_ERROR,G_IO_ERROR_FAILED,"synthetic preparation transport failure");
        }
      else
        {
          guint8 plain[24576]; gsize size=test_calibration_response (acquisition.opcode,plain);
          if (acquisition.kind == ACQUISITION_PREP_ROM && acquisition.opcode == 1) plain[13]=0;
          GByteArray *response=acquisition.kind == ACQUISITION_PREP_RAW ?
              g_byte_array_new_take (g_memdup2 (plain,size),size) : test_tls_record (&peer,0x17,plain,size);
          if (acquisition.kind == ACQUISITION_PREP_TRAILING) append (response,(const guint8 *)"x",1);
          memcpy (t->buffer,response->data,response->len); t->actual_length=response->len;
          g_byte_array_unref (response); acquisition.preparation_reply=FALSE;
        }
      t->callback (t,t->device,t->user_data,error);
      fpi_usb_transfer_unref (t); return G_SOURCE_REMOVE;
    }
  if (t->endpoint == 0x83)
    {
      /* Stale readiness, fresh detection, then readiness. Repeated captures
       * must start without detection inherited from the previous attempt. */
      const guint8 events[][3] = {{3,0x42,4},{2,0,0},{3,0x42,4}};
      /* A finger lifting mid-capture: the third status ends the capture
       * without an image (03 20 07); the driver must then finish it. */
      gboolean no_image = acquisition.kind == ACQUISITION_TERMINAL ||
                          (beta_case == BETA_TEST_NO_IMAGE && acquisition.destroyed == 0);
      g_assert_cmpuint (acquisition.events, <, 3);
      if (acquisition.kind == ACQUISITION_DEADLINE && acquisition.events == 2)
        {
          /* No image within the 2 s capture loop: the transfer times out and
           * the driver stops the capture (04, 52) and ends with no image. */
          acquisition.events++; acquisition.now+=2000000; t->actual_length=0;
          error=g_error_new_literal (G_USB_DEVICE_ERROR,G_USB_DEVICE_ERROR_TIMED_OUT,"synthetic capture loop timeout");
          acquisition.no_image_seen=TRUE; acquisition.bulk_at_no_image=acquisition.bulk_out;
          acquisition.finish=acquisition.finish_from=2;
          goto delivered;
        }
      memcpy (t->buffer,events[acquisition.events++],3); t->actual_length=3;
      acquisition.now+=1000000;
      if (no_image && acquisition.events == 3)
        {
          t->buffer[1]=0x20; t->buffer[2]=7;
          acquisition.no_image_seen=TRUE; acquisition.bulk_at_no_image=acquisition.bulk_out;
        }
    delivered:
      /* A ready status that arrives after the loop deadline is still taken. */
      if (acquisition.kind == ACQUISITION_LATE_READY && acquisition.events == 3) acquisition.now+=300000000;
      if (acquisition.kind == ACQUISITION_CANCEL_WAIT) g_cancellable_cancel (acquisition.cancel);
      /* Cancel while the re-armed second acquisition waits for a placement. */
      if (beta_case == BETA_TEST_WAIT_CANCEL && acquisition.destroyed == 1 && acquisition.events == 1)
        g_cancellable_cancel (acquisition.cancel);
    }
  else if (t->endpoint == 1)
    {
      GByteArray *plain=test_tls_read_record (&peer,t->buffer,t->length,0x17);
      acquisition.bulk_out++;
      if (acquisition.no_image_seen && acquisition.finish < 4)
        {
          /* Windows' finishing sequence for an image-less capture, nothing else:
           * zero-length 0x51 (answered 7), the read, then the stop pair. */
          static const guint8 probe[]={0x51,0,0,0,0}, read[]={0x51,0,0x20,0,0}, stop[]={4}, stop_end[]={0x52};
          static const struct { const guint8 *bytes; gsize size; } expected[]={
            {probe,sizeof probe},{read,sizeof read},{stop,1},{stop_end,1}};
          g_assert_cmpuint (acquisition.bulk_out, ==, acquisition.bulk_at_no_image + acquisition.finish - acquisition.finish_from + 1);
          g_assert_cmpmem (plain->data,plain->len,expected[acquisition.finish].bytes,expected[acquisition.finish].size);
          g_byte_array_unref (plain);
          goto sent;
        }
      if (g_cancellable_is_cancelled (fpi_device_get_cancellable (t->device)))
        {
          /* Cancelled with the capture armed: the stop pair, nothing else. */
          static const guint8 stops[]={4,0x52};
          g_assert_cmpuint (acquisition.cancel_stops, <, 2);
          g_assert_cmpuint (plain->len, ==, 1);
          g_assert_cmpuint (plain->data[0], ==, stops[acquisition.cancel_stops++]);
          g_byte_array_unref (plain);
          goto sent;
        }
      acquisition.commands++;
      if (acquisition.commands == 1)
        {
          /* Compare complete builder output using explicit selected inputs,
           * independently assembled from the generated session's known planes. */
          guint8 s68[56], s80[8512], baseline[8512];
          for (guint i=0; i<56; i++) s68[i]=i;
          memset (s80,128,sizeof s80); memset (baseline,73,sizeof baseline);
          ValidityCaptureInputs input={.s68={s68,56},.s80={s80,8512},.baseline={baseline,8512},
            .rows=0,.argument6=beta_enrolling (),.enrollment_hold=beta_enrolling (),.c230=160,.c234=260,
            .c238=acquisition.expected_p ? acquisition.expected_p : 100};
          gsize length; g_autofree guint8 *expected=validity_capture_build_rom33 (&self->native_open->resources,&input,&length,NULL);
          g_assert_nonnull (expected); g_assert_cmpmem (plain->data,plain->len,expected,length);
        }
      else
        { const guint8 expected[]={0x51,0,0x20,0,0}; g_assert_cmpmem (plain->data,plain->len,expected,sizeof expected); }
      g_byte_array_unref (plain);
      if (acquisition.kind == ACQUISITION_EXTENT) t->actual_length=0;
    sent: ;
    }
  else
    {
      guint8 plain[8083]={0}; gsize size=acquisition.kind == ACQUISITION_ACK ? 3 : 2;
      gboolean rearm=FALSE;
      if (acquisition.no_image_seen && acquisition.finish < 4)
        {
          /* The probe answers 7 (Windows then reads); the read is empty. */
          if (acquisition.finish == 0) { plain[0]=7; size=6; }
          else if (acquisition.finish == 1) size=6;
          rearm=++acquisition.finish == 4 && beta_case == BETA_TEST_NO_IMAGE;
        }
      else if (acquisition.commands == 2)
        {
          put16 (plain+2,0x1f8c); put16 (plain+6,56); put16 (plain+8,144); put16 (plain+12,8);
          /* Blank images: the empty case, and the unclear case's first seven captures. */
          test_feature_image (acquisition.kind == ACQUISITION_EMPTY ||
                              (beta_case == BETA_TEST_UNCLEAR && acquisition.destroyed < 7) ? 0 : 1,plain+18); size=8082;
          /* Firmware header flags: seven too-fast touches, or three bad images. */
          if (beta_case == BETA_TEST_TOO_FAST && acquisition.destroyed < 7) put32 (plain+14,2);
          if (beta_case == BETA_TEST_BAD_IMAGE && acquisition.bad_served < 3)
            {
              put32 (plain+14,0x80200000u); acquisition.bad_served++; rearm=TRUE; /* silent re-arm */
              acquisition.expected_p = acquisition.expected_p < 10 ? 100 : acquisition.expected_p - 10;
            }
          if (acquisition.kind == ACQUISITION_FRAME) plain[8]=0;
          if (acquisition.kind >= ACQUISITION_IMAGE_SHORT && acquisition.kind <= ACQUISITION_IMAGE_LONG)
            {
              for (guint i=18; i<sizeof plain; i++) plain[i]=i%2 ? 0xa7 : 0x17;
              size=acquisition.kind == ACQUISITION_IMAGE_SHORT ? 8081 :
                   acquisition.kind == ACQUISITION_IMAGE_TINY ? 8 : 8083;
              if (size == 8) memset (plain+2,0xa7,6);
            }
        }
      GByteArray *response=test_tls_record (&peer,0x17,plain,size);
      if (acquisition.kind == ACQUISITION_TRAILING) append (response,(const guint8 *)"x",1);
      memcpy (t->buffer,response->data,response->len); t->actual_length=response->len;
      g_byte_array_unref (response);
      if (rearm)
        {
          /* The action re-arms with no progress report: start the fake
           * reader's next capture from scratch. */
          acquisition.preparation = acquisition.commands = acquisition.events = acquisition.interrupt_timeout = 0;
          acquisition.preparation_reply = FALSE;
        }
    }
  t->callback (t,t->device,t->user_data,error);
  fpi_usb_transfer_unref (t); return G_SOURCE_REMOVE;
}
static void acquisition_parent_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  FpiDeviceValidity0088 *self=FPI_DEVICE_VALIDITY_0088 (device);
  g_assert_true (self->native_open == acquisition.open);
  g_assert_true (self->calibration_state == acquisition.calibration);
  g_assert_true (self->session.cipher_active);
  g_assert_null (self->acquisition_ssm);
  g_assert_cmpuint (acquisition.destroyed, ==, acquisition.kind == ACQUISITION_CANCEL_START ? 0 : 1);
  g_assert_cmpuint (run.pending, ==, 0);
  if (acquisition.kind == ACQUISITION_CANCEL_START)
    {
      g_assert_false (FPI_DEVICE_VALIDITY_0088 (device)->native_open->acquisition_spent);
      g_assert_cmpuint (acquisition.transfers, ==, 0);
    }
  else
    {
      ValidityFeatureExtractResult *second=NULL; GError *refusal=NULL;
      guint transfers=acquisition.transfers;
      g_assert_true (FPI_DEVICE_VALIDITY_0088 (device)->native_open->acquisition_spent);
      g_assert_false (validity_start_native_acquisition (ssm,&second,&acquisition.outcome,&refusal));
      g_assert_error (refusal,G_IO_ERROR,G_IO_ERROR_BUSY);
      g_assert_null (second); g_assert_cmpuint (acquisition.transfers, ==, transfers);
      g_clear_error (&refusal);
    }
  if (acquisition.kind >= ACQUISITION_PREP_ROM && acquisition.kind <= ACQUISITION_CANCEL_PREP)
    {
      g_assert_cmpuint (acquisition.preparation, ==, acquisition.kind == ACQUISITION_PREP_ROM ? 4 : 1);
      g_assert_cmpuint (acquisition.commands, ==, 0); g_assert_cmpuint (acquisition.worker_calls, ==, 0);
    }
  else if (acquisition.kind != ACQUISITION_CANCEL_START)
    g_assert_cmpuint (acquisition.preparation, ==, 11);
  if (acquisition.kind == ACQUISITION_BUILD_REFUSAL)
    { g_assert_cmpuint (acquisition.transfers, ==, 22); g_assert_cmpuint (acquisition.commands, ==, 0); }
  if (error == NULL && (acquisition.kind == ACQUISITION_TERMINAL || acquisition.kind == ACQUISITION_DEADLINE))
    {
      /* No image: nothing extracted or published, nothing sent after it. */
      g_assert_cmpint (acquisition.outcome, ==, VALIDITY_ACQUISITION_NO_IMAGE);
      g_assert_null (acquisition.features); g_assert_cmpuint (acquisition.worker_calls, ==, 0);
      g_assert_cmpuint (acquisition.bulk_out, ==, acquisition.bulk_at_no_image + 4 - acquisition.finish_from);
      g_assert_cmpuint (acquisition.finish, ==, 4);
      g_assert_cmpuint (acquisition.events, ==, 3);
      error=fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED);
    }
  else if (error == NULL && acquisition.kind == ACQUISITION_EMPTY)
    {
      /* A blank image fails Windows' row-activity test: refused before
       * extraction, nothing published. */
      g_assert_cmpint (acquisition.outcome, ==, VALIDITY_ACQUISITION_REFUSED_IMAGE);
      g_assert_null (acquisition.features); g_assert_cmpuint (acquisition.worker_calls, ==, 0);
      error=fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED);
    }
  else if (error == NULL)
    {
      g_assert_cmpint (acquisition.outcome, ==, VALIDITY_ACQUISITION_IMAGE);
      g_assert_cmpuint (acquisition.worker_calls, ==, 1); g_assert_cmpuint (acquisition.works_freed, ==, 1);
      test_feature_expected (acquisition.kind == ACQUISITION_EMPTY ? 0 : 1,acquisition.features);
      validity_feature_extract_result_free (g_steal_pointer (&acquisition.features));
      error=fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED);
    }
  else
    {
      g_assert_null (acquisition.features); acquisition.error=g_error_copy (error);
      if (acquisition.kind >= ACQUISITION_IMAGE_SHORT && acquisition.kind <= ACQUISITION_IMAGE_LONG)
        {
          guint length=acquisition.kind == ACQUISITION_IMAGE_SHORT ? 8081 :
                       acquisition.kind == ACQUISITION_IMAGE_TINY ? 8 : 8083;
          g_autofree gchar *expected=g_strdup_printf (
              "fingerprint image record has %u bytes; expected 8082",length);
          g_assert_error (error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA);
          g_assert_cmpstr (error->message, ==, expected);
          g_assert_cmpuint (acquisition.worker_calls, ==, 0);
          g_assert_cmpuint (acquisition.works_freed, ==, 1);
          g_assert_cmpuint (acquisition.commands, ==, 2);
        }
      if (acquisition.kind == ACQUISITION_PREP_ROM) g_assert_error (error,G_IO_ERROR,G_IO_ERROR_NOT_SUPPORTED);
      if (acquisition.kind >= ACQUISITION_PREP_RAW && acquisition.kind <= ACQUISITION_PREP_EXTENT)
        g_assert_error (error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA);
      if (acquisition.kind == ACQUISITION_PREP_IO) g_assert_error (error,G_IO_ERROR,G_IO_ERROR_FAILED);
      if (acquisition.kind == ACQUISITION_CANCEL_PREP || acquisition.kind == ACQUISITION_CANCEL_START)
        g_assert_error (error,G_IO_ERROR,G_IO_ERROR_CANCELLED);
      /* A cancel with a capture armed stops it first (`04`, `52`). */
      if (acquisition.kind == ACQUISITION_CANCEL_WAIT)
        {
          g_assert_error (error,G_IO_ERROR,G_IO_ERROR_CANCELLED);
          g_assert_cmpuint (acquisition.cancel_stops, ==, 2);
        }
    }
  fpi_device_verify_complete (device,error);
}
static void acquisition_parent_state (FpiSsm *ssm, FpDevice *device)
{
  if (fpi_ssm_get_cur_state (ssm) == 1) { fpi_ssm_mark_completed (ssm); return; }
  GError *error=NULL;
  /* Refusal before preparation leaves the same OPEN available and submits nothing. */
  ValidityFeatureExtractResult *occupied=(ValidityFeatureExtractResult *) ssm;
  g_assert_false (validity_start_native_acquisition (ssm,&occupied,&acquisition.outcome,&error));
  g_assert_error (error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT); g_clear_error (&error);
  g_assert_false (FPI_DEVICE_VALIDITY_0088 (device)->native_open->acquisition_spent);
  g_assert_cmpuint (acquisition.transfers, ==, 0);
  if (acquisition.kind == ACQUISITION_CANCEL_START)
    {
      g_cancellable_cancel (acquisition.cancel);
      g_assert_false (validity_start_native_acquisition (ssm,&acquisition.features,&acquisition.outcome,&error));
      g_assert_error (error,G_IO_ERROR,G_IO_ERROR_CANCELLED); fpi_ssm_mark_failed (ssm,error); return;
    }
  g_assert_true (validity_start_native_acquisition (ssm,&acquisition.features,&acquisition.outcome,&error));
  if (FPI_DEVICE_VALIDITY_0088 (device)->acquisition_ssm != NULL)
    {
      g_assert_false (validity_start_native_acquisition (ssm,&acquisition.features,&acquisition.outcome,&error));
      g_assert_error (error,G_IO_ERROR,G_IO_ERROR_BUSY); g_clear_error (&error);
    }
}
static void native_verify (FpDevice *device)
{ fpi_ssm_start (fpi_ssm_new (device,acquisition_parent_state,2),acquisition_parent_done); }
static void verify_done (GObject *object, GAsyncResult *result, gpointer data)
{
  (void) data; GError *error=NULL;
  g_assert_false (fp_device_verify_finish (FP_DEVICE (object),result,NULL,NULL,&error));
  if (acquisition.kind == ACQUISITION_SUCCESS || acquisition.kind == ACQUISITION_EMPTY)
    g_assert_error (error,FP_DEVICE_ERROR,FP_DEVICE_ERROR_NOT_SUPPORTED);
  else g_assert_nonnull (error);
  g_clear_error (&error); acquisition.done=TRUE;
}
static void initialized (GObject *object, GAsyncResult *result, gpointer data)
{
  (void)data; GError *error=NULL;
  run.device=FP_DEVICE (g_async_initable_new_finish (G_ASYNC_INITABLE (object),result,&error));
  g_assert_no_error (error); g_assert_nonnull (run.device); run.initialized=TRUE;
}
static FpDevice *
new_device (void)
{
  GError *error=NULL;
  g_autoptr(GUsbContext) context=g_usb_context_new (&error); g_assert_no_error (error);
  g_autoptr(JsonParser) parser=json_parser_new ();
  /* Descriptor kind5 is bDescriptorType, not a transfer type. Endpoint83
   * packet64 remains fabricated; interrupt operation is asserted at submission. */
  const gchar *json="{\"UsbDevices\":[{\"PlatformId\":\"generated-native-open\",\"IdVendor\":1739,\"IdProduct\":136,"
    "\"DeviceClass\":255,\"DeviceSubClass\":16,\"DeviceProtocol\":255,\"UsbInterfaces\":[{\"InterfaceNumber\":0,\"AlternateSetting\":0,"
    "\"UsbEndpoints\":[{\"EndpointAddress\":1,\"DescriptorType\":5,\"MaxPacketSize\":64},"
    "{\"EndpointAddress\":129,\"DescriptorType\":5,\"MaxPacketSize\":64},"
    "{\"EndpointAddress\":130,\"DescriptorType\":5,\"MaxPacketSize\":64},"
    "{\"EndpointAddress\":131,\"DescriptorType\":5,\"MaxPacketSize\":64}]}]}]}";
  g_assert_true (json_parser_load_from_data (parser,json,-1,&error)); g_assert_no_error (error);
  JsonObject *root=json_node_get_object (json_parser_get_root (parser));
  if (run.kind == GEOMETRY_FAILURE)
    json_object_set_int_member (json_array_get_object_element (json_object_get_array_member (root,"UsbDevices"),0),"IdProduct",1);
  JsonObject *device=json_array_get_object_element (json_object_get_array_member (root,"UsbDevices"),0);
  JsonObject *interface=json_array_get_object_element (json_object_get_array_member (device,"UsbInterfaces"),0);
  JsonObject *endpoint=json_array_get_object_element (json_object_get_array_member (interface,"UsbEndpoints"),0);
  if (run.kind == ENDPOINT_KIND_FAILURE) json_object_set_int_member (endpoint,"DescriptorType",2);
  if (run.kind == ENDPOINT_ADDRESS_FAILURE) json_object_set_int_member (endpoint,"EndpointAddress",2);
  if (run.kind == ENDPOINT_PACKET_FAILURE) json_object_set_int_member (endpoint,"MaxPacketSize",32);
  g_assert_true (g_usb_context_load (context,root,&error)); g_assert_no_error (error);
  GUsbDevice *usb=g_usb_context_find_by_platform_id (context,"generated-native-open",&error); g_assert_no_error (error);
  g_assert_true (g_usb_device_is_emulated (usb));
  g_assert_cmpuint (g_type_from_name ("FpDevice"), ==, FP_TYPE_DEVICE);
  run.initialized=FALSE;
  g_async_initable_new_async (fpi_device_validity_0088_get_type (),0,NULL,initialized,NULL,"fpi-usb-device",usb,NULL);
  while (!run.initialized) g_main_context_iteration (NULL,TRUE);
  return run.device;
}
static void open_done (GObject *object, GAsyncResult *result, gpointer data)
{
  (void)data; run.success=fp_device_open_finish (FP_DEVICE (object),result,&run.error); run.done=TRUE;
}
static void assert_handle_closed (FpDevice *device)
{
  GError *error=NULL; GUsbDevice *usb=fpi_device_get_usb_device (device);
  g_assert_true (g_usb_device_open (usb,&error)); g_assert_no_error (error);
  g_assert_true (g_usb_device_close (usb,&error)); g_assert_no_error (error);
}

static void exercise_acquisition (FpDevice *device);
static void exercise_beta (FpDevice *device);
static gchar *cached_store (void);
static void remove_cached_store (const gchar *store);
static void
exercise (Case kind, guint at)
{
  memset (&run,0,sizeof run); run.kind=kind; run.at=at; test_tls_reset (&peer);
  g_autoptr(FpDevice) device=new_device ();
  FpiDeviceValidity0088 *self=FPI_DEVICE_VALIDITY_0088 (device);
  guint8 template[1688], static_data[56]; ValidityCaptureResources resources;
  test_calibration_resources (template,static_data,&resources);
  ValidityPairingSnapshot *snapshot=test_tls_snapshot (&peer), *original=snapshot;
  GError *error=NULL;
  g_autofree gchar *store=NULL, *template_path=NULL, *template_sha256=NULL;
  if (beta_case != BETA_TEST_OFF)
    {
      /* Registered beta uses the file selector, actual loader and cached TLS. */
      store=cached_store ();
      template_path=g_build_filename (store,"capture-template",NULL);
      g_assert_true (g_file_set_contents (template_path,(const gchar *)template,1688,&error));
      g_assert_no_error (error);
      template_sha256=g_compute_checksum_for_data (G_CHECKSUM_SHA256,template,1688);
      synthetic_template_sha256=template_sha256;
      g_setenv ("VALIDITY0088_CAPTURE_TEMPLATE_FILE",template_path,TRUE);
      run.selected_template=TRUE;
      validity_pairing_snapshot_free (snapshot); snapshot=NULL;
    }
  else
    {
      /* Structural refusal retains caller ownership; success transfers it. */
      template[0]=0;
      g_assert_false (validity_prepare_native_open (device,&resources,&snapshot,&error));
      g_assert_nonnull (error); g_clear_error (&error); g_assert_true (snapshot == original);
      test_calibration_resources (template,static_data,&resources);
      g_assert_true (validity_prepare_native_open (device,&resources,&snapshot,&error));
      g_assert_no_error (error); g_assert_null (snapshot);
      snapshot=test_tls_snapshot (&peer); original=snapshot;
      g_assert_false (validity_prepare_native_open (device,&resources,&snapshot,&error));
      g_assert_error (error,G_IO_ERROR,G_IO_ERROR_BUSY); g_clear_error (&error);
      g_assert_true (snapshot == original); validity_pairing_snapshot_free (snapshot); snapshot=NULL;
      memset (template,0,1688); memset (static_data,0xff,56); resources.word0e=999;
      if (kind == READMIT_FAILURE) self->native_open->template[0]=0;
    }
  run.cancel=g_cancellable_new ();
  if (kind == CAL_STATUS) g_test_expect_message ("libfprint",G_LOG_LEVEL_WARNING,"*unexpected device status*");
  FpDeviceClass *klass=FP_DEVICE_GET_CLASS (device);
  g_assert_true (klass->open == validity_open && klass->close == validity_close);
  fp_device_open (device,run.cancel,open_done,NULL);
  while (!run.done) g_main_context_iteration (NULL,TRUE);
  if (kind == CAL_STATUS) g_test_assert_expected_messages ();
  g_assert_cmpuint (run.complete_calls, ==, 1);
  if (kind == READMIT_FAILURE)
    {
      g_assert_cmpuint (run.resets, ==, 0); g_assert_cmpuint (run.claims, ==, 0);
      g_assert_cmpuint (run.transfers, ==, 0);
    }
  if (kind == PLAIN_ROM || kind == CAL_ROM)
    g_assert_error (run.error,G_IO_ERROR,G_IO_ERROR_NOT_SUPPORTED);
  if (kind >= GEOMETRY_FAILURE && kind <= ENDPOINT_PACKET_FAILURE)
    {
      g_assert_error (run.error,G_IO_ERROR,G_IO_ERROR_NOT_SUPPORTED);
      g_assert_cmpuint (run.resets, ==, 0); g_assert_cmpuint (run.claims, ==, 0);
      g_assert_cmpuint (run.transfers, ==, 0);
    }
  g_assert_true (run.success == (kind == SUCCESS || kind == CLOSE_RELEASE_FAILURE));
  if (run.publication)
    {
      g_assert_true (fp_device_is_open (device));
      if (kind == LATE_CANCEL) g_assert_error (run.error,G_IO_ERROR,G_IO_ERROR_CANCELLED);
      g_clear_error (&run.error);
      if (kind == SUCCESS && selected_acquisition != ACQUISITION_OFF) exercise_acquisition (device);
      if (kind == SUCCESS && beta_case != BETA_TEST_OFF) exercise_beta (device);
      gboolean closed=fp_device_close_sync (device,NULL,&error);
      g_assert_true (closed == (kind != CLOSE_RELEASE_FAILURE));
      if (!closed) { g_assert_nonnull (error); g_clear_error (&error); g_assert_true (self->native_cleanup_failed); }
      g_assert_cmpuint (run.closes, ==, 0);
      g_assert_cmpuint (run.releases, ==, 1); g_assert_cmpuint (run.context_freed, ==, 1);
      g_assert_null (self->native_open); g_assert_null (self->calibration_state);
      g_assert_false (self->session.cipher_active); g_assert_false (fp_device_is_open (device));
      assert_handle_closed (device); run.claimed=FALSE;
    }
  else
    {
      g_assert_false (fp_device_is_open (device)); g_assert_nonnull (run.error);
      if (run.claims && kind != CLAIM_FAILURE) g_assert_cmpuint (run.releases, ==, 1);
      else g_assert_cmpuint (run.releases, ==, 0);
      g_clear_error (&run.error);
      if (kind == HANDLE_FAILURE)
        { g_assert_true (g_usb_device_close (fpi_device_get_usb_device (device),&error)); g_assert_no_error (error); }
      else assert_handle_closed (device);
    }
  if (kind == RELEASE_FAILURE || kind == HANDLE_FAILURE || kind == CLOSE_RELEASE_FAILURE)
    {
      snapshot=test_tls_snapshot (&peer); original=snapshot;
      test_calibration_resources (template,static_data,&resources);
      g_assert_false (validity_prepare_native_open (device,&resources,&snapshot,&error));
      g_assert_error (error,G_IO_ERROR,G_IO_ERROR_BUSY); g_clear_error (&error);
      g_assert_true (snapshot == original); validity_pairing_snapshot_free (snapshot);
    }
  g_clear_object (&run.cancel);
  if (store != NULL)
    {
      g_unsetenv ("VALIDITY0088_CAPTURE_TEMPLATE_FILE");
      synthetic_template_sha256=NULL;
      g_assert_cmpint (g_remove (template_path), ==, 0);
      remove_cached_store (store);
    }
}

static void unexpected_match (FpDevice *device, FpPrint *match, FpPrint *print,
                              gpointer data, GError *error)
{
  (void)device; (void)match; (void)print; (void)data; (void)error;
  g_error ("native acquisition published a biometric result");
}
static void exercise_acquisition (FpDevice *device)
{
  acquisition.kind=selected_acquisition; acquisition.now=1000000;
  acquisition.open=FPI_DEVICE_VALIDITY_0088 (device)->native_open;
  acquisition.calibration=FPI_DEVICE_VALIDITY_0088 (device)->calibration_state;
  g_mutex_init (&acquisition.mutex); g_cond_init (&acquisition.condition);
  acquisition.cancel=g_cancellable_new ();
  FpPrint *print=fp_print_new (device);
  fpi_print_set_type (print,FPI_PRINT_RAW);
  FpDeviceClass *klass=FP_DEVICE_GET_CLASS (device);
  klass->verify=native_verify;
  fp_device_verify (device,print,acquisition.cancel,unexpected_match,NULL,NULL,verify_done,NULL);
  while (!acquisition.done) g_main_context_iteration (NULL,TRUE);
  if (acquisition.kind != ACQUISITION_SUCCESS && acquisition.kind != ACQUISITION_EMPTY &&
      acquisition.kind != ACQUISITION_TERMINAL && acquisition.kind != ACQUISITION_DEADLINE &&
      acquisition.kind != ACQUISITION_LATE_READY)
    g_assert_nonnull (acquisition.error);
  if (acquisition.kind == ACQUISITION_TERMINAL || acquisition.kind == ACQUISITION_DEADLINE)
    { g_assert_true (acquisition.no_image_seen); g_assert_null (acquisition.error); }
  if (acquisition.kind == ACQUISITION_CANCEL_WORKER)
    { g_assert_true (acquisition.worker_waiting); g_assert_cmpuint (acquisition.works_freed, ==, 1); }
  g_clear_error (&acquisition.error); g_clear_object (&acquisition.cancel); g_object_unref (print);
  klass->verify=validity_verify;
  g_mutex_clear (&acquisition.mutex); g_cond_clear (&acquisition.condition);
  acquisition.kind=ACQUISITION_OFF;
}
static void
beta_enroll_progress (FpDevice *device, gint stages, FpPrint *print, gpointer data, GError *error)
{
  (void) device; (void) data;
  g_assert_null (print);
  g_assert_null (FPI_DEVICE_VALIDITY_0088 (device)->acquisition_ssm);
  acquisition.preparation = acquisition.commands = acquisition.events = acquisition.interrupt_timeout = 0;
  if (error)
    {
      /* A refused view is a retry at the unchanged stage count. */
      g_assert_true (error->domain == FP_DEVICE_RETRY);
      beta_retry_code = error->code;
      g_assert_cmpint (stages, ==, (gint) beta_progress);
      beta_retries++;
      beta_retry_stage = stages;
      g_free (beta_retry_message);
      beta_retry_message = g_strdup (error->message);
      g_assert_cmpuint (acquisition.destroyed, ==, beta_progress + beta_retries + beta_no_image ());
      return;
    }
  /* Completed stages are reported 1..N-1; the final view completes the enroll. */
  beta_progress++;
  g_assert_cmpint (stages, ==, (gint) beta_progress);
  g_assert_cmpint (stages, <, VALIDITY_BETA_VIEWS);
  g_assert_cmpuint (acquisition.destroyed + test_linked (stages), ==, beta_progress + beta_retries + beta_no_image ());
  /* Fault injection targets the first inter-view handoff only. */
  if (stages != 1)
    return;
  if (beta_case == BETA_TEST_IO)
    acquisition.kind = ACQUISITION_PREP_IO;
  if (beta_case == BETA_TEST_PROGRESS_CANCEL)
    g_cancellable_cancel (acquisition.cancel);
}

static void
beta_enroll_finished (GObject *device, GAsyncResult *result, gpointer data)
{
  (void) data;
  beta_enrolled = fp_device_enroll_finish (FP_DEVICE (device), result, &beta_error);
  beta_action_done = TRUE;
}

static void
beta_verify_finished (GObject *device, GAsyncResult *result, gpointer data)
{
  (void) data;
  beta_verify_ok = fp_device_verify_finish (FP_DEVICE (device), result, &beta_verify_match, NULL, &beta_error);
  beta_action_done = TRUE;
}

static void
beta_cancel_on_final_finger_status (FpDevice *device, GParamSpec *property, gpointer data)
{
  (void) property;
  if (fp_device_get_finger_status (device) == FP_FINGER_STATUS_NONE)
    g_cancellable_cancel (data);
}

static void
beta_verify_again (FpDevice *device, GCancellable *cancel)
{
  beta_action_done = FALSE;
  fp_device_verify (device, beta_print, cancel, NULL, NULL, NULL, beta_verify_finished, NULL);
  while (!beta_action_done)
    g_main_context_iteration (beta_test_context, TRUE);
}

static gboolean beta_identify_ok;
static FpPrint *beta_identify_match;

static void
beta_identify_finished (GObject *device, GAsyncResult *result, gpointer data)
{
  (void) data;
  beta_identify_ok = fp_device_identify_finish (FP_DEVICE (device), result, &beta_identify_match, NULL, &beta_error);
  beta_action_done = TRUE;
}

static void
beta_identify_again (FpDevice *device, GPtrArray *gallery)
{
  beta_action_done = FALSE;
  g_clear_object (&beta_identify_match);
  fp_device_identify (device, gallery, NULL, NULL, NULL, NULL, beta_identify_finished, NULL);
  while (!beta_action_done)
    g_main_context_iteration (beta_test_context, TRUE);
}

static void
exercise_beta_identify (FpDevice *device)
{
  /* Gallery order: an incompatible print, the enrolled print, then a copy of it.
   * Identify skips the incompatible print and takes the first matching one. */
  g_autoptr(FpPrint) raw = g_object_ref_sink (fp_print_new (device));
  fpi_print_set_type (raw, FPI_PRINT_RAW);
  g_autoptr(GVariant) payload = NULL;
  g_object_get (beta_print, "fpi-data", &payload, NULL);
  g_autoptr(FpPrint) copy = g_object_ref_sink (fp_print_new (device));
  fpi_print_set_type (copy, FPI_PRINT_RAW);
  g_object_set (copy, "fpi-data", payload, NULL);
  g_autoptr(GPtrArray) gallery = g_ptr_array_new ();
  g_ptr_array_add (gallery, raw);
  g_ptr_array_add (gallery, beta_print);
  g_ptr_array_add (gallery, copy);
  beta_identify_again (device, gallery);
  g_assert_no_error (beta_error);
  g_assert_true (beta_identify_ok);
  g_assert_true (beta_identify_match == beta_print);
  g_assert_cmpuint (acquisition.destroyed, ==, 1);

  /* A clean identify readmits another; a wrong finger matches no print. */
  acquisition.preparation = acquisition.commands = acquisition.events = 0;
  beta_wrong_query = TRUE;
  beta_identify_again (device, gallery);
  beta_wrong_query = FALSE;
  g_assert_no_error (beta_error);
  g_assert_true (beta_identify_ok);
  g_assert_null (beta_identify_match);
  g_assert_cmpuint (acquisition.destroyed, ==, 2);

  /* An empty gallery (fprintd's duplicate check before a first enrollment):
   * still captures and reports no match. */
  g_ptr_array_set_size (gallery, 0);
  acquisition.preparation = acquisition.commands = acquisition.events = 0;
  guint before = acquisition.transfers;
  beta_identify_again (device, gallery);
  g_assert_no_error (beta_error);
  g_assert_true (beta_identify_ok);
  g_assert_null (beta_identify_match);
  g_assert_cmpuint (acquisition.transfers, >, before);
  g_assert_cmpuint (acquisition.destroyed, ==, 3);

  /* Verification is readmitted after a clean identify. */
  acquisition.preparation = acquisition.commands = acquisition.events = 0;
  beta_case = BETA_TEST_VERIFY;
  beta_verify_again (device, NULL);
  beta_case = BETA_TEST_IDENTIFY;
  g_assert_no_error (beta_error);
  g_assert_true (beta_verify_ok && beta_verify_match);
  g_assert_cmpuint (acquisition.destroyed, ==, 4);

  /* The decision weighs the fitted support with the aligned descriptor
   * median: a view supports the query when L >= 4 and the median is at most
   * 4L + 12. L 8 at a chance-level median is refused (counting alone accepted
   * it); L 4 with close descriptors is accepted. */
  static const struct { gint L; guint median; gboolean match; } line[] = {
    { 8, 45, FALSE }, { 8, 44, TRUE }, { 4, 28, TRUE }, { 4, 29, FALSE },
    { 3, 0, FALSE }, { 30, VALIDITY_FEATURE_MATCH_NO_MEDIAN, FALSE } };
  for (guint i = 0; i < G_N_ELEMENTS (line); i++)
    {
      acquisition.preparation = acquisition.commands = acquisition.events = 0;
      beta_force_L = line[i].L;
      beta_force_median = line[i].median;
      beta_case = BETA_TEST_VERIFY;
      beta_verify_again (device, NULL);
      beta_case = BETA_TEST_IDENTIFY;
      g_assert_no_error (beta_error);
      g_assert_true (beta_verify_ok);
      g_assert_cmpint (beta_verify_match, ==, line[i].match);
    }
  beta_force_L = -1;

  /* fprintd's enrollment: identify, then enroll in the same OPEN. */
  acquisition.preparation = acquisition.commands = acquisition.events = 0;
  acquisition.destroyed = 0;
  beta_progress = beta_retries = 0;
  beta_case = BETA_TEST_ENROLL;
  beta_action_done = FALSE;
  g_autoptr(FpPrint) fresh = g_object_ref_sink (fp_print_new (device));
  fp_device_enroll (device, fresh, NULL, beta_enroll_progress, NULL, NULL, beta_enroll_finished, NULL);
  while (!beta_action_done)
    g_main_context_iteration (beta_test_context, TRUE);
  beta_case = BETA_TEST_IDENTIFY;
  g_assert_no_error (beta_error);
  g_autoptr(FpPrint) enrolled = g_steal_pointer (&beta_enrolled);
  g_assert_nonnull (enrolled);
  g_assert_cmpuint (beta_progress, ==, VALIDITY_BETA_VIEWS - 1);
  g_assert_cmpuint (acquisition.destroyed, ==, VALIDITY_BETA_VIEWS);
  g_assert_cmpuint (beta_retries, ==, 0);

  /* The match decision fails closed: a verification whose comparison with a
   * stored view exhausts the work budget is an error, never a match. */
  acquisition.preparation = acquisition.commands = acquisition.events = 0;
  beta_case = BETA_TEST_VERIFY_EXACT;
  beta_verify_again (device, NULL);
  beta_case = BETA_TEST_IDENTIFY;
  g_assert_false (beta_verify_ok && beta_verify_match);
  g_assert_error (beta_error, G_IO_ERROR, G_IO_ERROR_FAILED);
  g_clear_error (&beta_error);
}

static void
exercise_beta (FpDevice *device)
{
  GError *error = NULL;
  memset (&acquisition, 0, sizeof acquisition);
  acquisition.kind = ACQUISITION_SUCCESS;
  acquisition.now = 1000000;
  acquisition.open = FPI_DEVICE_VALIDITY_0088 (device)->native_open;
  acquisition.calibration = FPI_DEVICE_VALIDITY_0088 (device)->calibration_state;
  acquisition.cancel = g_cancellable_new ();
  g_mutex_init (&acquisition.mutex);
  g_cond_init (&acquisition.condition);
  g_assert_cmpint (fp_device_get_nr_enroll_stages (device), ==, VALIDITY_BETA_VIEWS);
  /* Public async operations must run entirely on their thread-default context. */
  beta_test_context = g_main_context_new ();
  g_main_context_push_thread_default (beta_test_context);
  beta_action_done = FALSE;
  /* Selection is immutable after construction/OPEN. */
  g_unsetenv ("VALIDITY0088_ISOLATED_BETA");
  if (beta_case == BETA_TEST_VERIFY || beta_case == BETA_TEST_WRONG ||
      beta_case == BETA_TEST_LOW_VERIFY || beta_case == BETA_TEST_BAD_PRINT)
    {
      gboolean match = FALSE;
      guint before = acquisition.transfers;
      fp_device_verify (device, beta_print, acquisition.cancel, NULL, NULL, NULL, beta_verify_finished, NULL);
      while (!beta_action_done) g_main_context_iteration (beta_test_context, TRUE);
      gboolean ok = beta_verify_ok;
      match = beta_verify_match;
      error = g_steal_pointer (&beta_error);
      if (beta_case == BETA_TEST_BAD_PRINT)
        {
          g_assert_false (ok);
          g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_DATA_INVALID);
          g_assert_cmpuint (acquisition.transfers, ==, before);
        }
      else if (beta_case == BETA_TEST_LOW_VERIFY)
        {
          /* A refused capture is a retry and leaves the session ready. */
          g_assert_false (ok);
          g_assert_error (error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_GENERAL);
          g_assert_cmpstr (error->message, ==, "low-quality captured view");
          g_assert_cmpuint (acquisition.destroyed, ==, 1);
          g_clear_error (&error);
          acquisition.preparation = acquisition.commands = acquisition.events = 0;
          before = acquisition.transfers;
          beta_verify_again (device, NULL);
          error = g_steal_pointer (&beta_error);
          g_assert_false (beta_verify_ok);
          g_assert_error (error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_GENERAL);
          g_assert_cmpuint (acquisition.transfers, >, before);
          g_assert_cmpuint (acquisition.destroyed, ==, 2);
        }
      else
        {
          g_assert_true (ok); g_assert_no_error (error);
          g_assert_true (match == (beta_case == BETA_TEST_VERIFY));
          g_assert_cmpuint (acquisition.destroyed, ==, 1);
          if (beta_case == BETA_TEST_WRONG)
            {
              acquisition.preparation = acquisition.commands = acquisition.events = 0;
              beta_case = BETA_TEST_VERIFY;
              beta_verify_again (device, NULL);
              beta_case = BETA_TEST_WRONG;
              g_assert_no_error (beta_error);
              g_assert_true (beta_verify_ok && beta_verify_match);
              g_assert_cmpuint (test_light.last, ==, 500);
              g_assert_cmpuint (acquisition.destroyed, ==, 2);
              g_assert_cmpuint (acquisition.events, ==, 3);

              acquisition.preparation = acquisition.commands = acquisition.events = 0;
              acquisition.kind = ACQUISITION_PREP_IO;
              beta_verify_again (device, NULL);
              g_assert_false (beta_verify_ok);
              g_assert_error (beta_error, G_IO_ERROR, G_IO_ERROR_FAILED);
            }
          else
            {
              /* Incompatible typed policy must preserve clean readmission. */
              g_autoptr(GVariant) payload=NULL;
              g_object_get (beta_print,"fpi-data",&payload,NULL);
              g_autoptr(GVariant) views=NULL;
              const gchar *policy, *profile;
              g_variant_get (payload,"(&s&s@aay)",&policy,&profile,&views);
              g_object_set (beta_print,"fpi-data",
                  g_variant_new ("(ss@aay)","wrong-policy",profile,views),NULL);
              before=acquisition.transfers;
              beta_verify_again (device,NULL);
              g_assert_false (beta_verify_ok);
              g_assert_error (beta_error,FP_DEVICE_ERROR,FP_DEVICE_ERROR_DATA_INVALID);
              g_assert_cmpuint (acquisition.transfers, ==, before);
              g_clear_error (&beta_error);
              /* A view count the policy does not allow must also refuse before
               * I/O: the current and previous policies below their minimum, the
               * four-view policy with anything but four. */
              g_assert_cmpuint (g_variant_n_children (views), ==, VALIDITY_BETA_VIEWS);
              static const struct { const gchar *policy; gsize n; } refused[] = {
                { VALIDITY_BETA_POLICY, VALIDITY_BETA_MIN_VIEWS - 1 },
                { VALIDITY_BETA_POLICY_V2, VALIDITY_BETA_MIN_VIEWS - 1 },
                { VALIDITY_BETA_POLICY_V1, VALIDITY_BETA_V1_VIEWS + 1 },
                { VALIDITY_BETA_POLICY_V1, VALIDITY_BETA_VIEWS },
              };
              for (guint r = 0; r <= G_N_ELEMENTS (refused); r++)
                {
                  /* The last round builds an earlier four-view print: still verified. */
                  const gchar *with = r < G_N_ELEMENTS (refused) ? refused[r].policy : VALIDITY_BETA_POLICY_V1;
                  gsize n = r < G_N_ELEMENTS (refused) ? refused[r].n : VALIDITY_BETA_V1_VIEWS;
                  GVariantBuilder subset;
                  g_variant_builder_init (&subset, G_VARIANT_TYPE ("aay"));
                  for (gsize v = 0; v < n; v++)
                    {
                      g_autoptr(GVariant) view = g_variant_get_child_value (views, v);
                      g_variant_builder_add_value (&subset, view);
                    }
                  g_object_set (beta_print,"fpi-data",
                      g_variant_new ("(ss@aay)",with,profile,g_variant_builder_end (&subset)),NULL);
                  if (r == G_N_ELEMENTS (refused))
                    break;
                  beta_verify_again (device,NULL);
                  g_assert_false (beta_verify_ok);
                  g_assert_error (beta_error,FP_DEVICE_ERROR,FP_DEVICE_ERROR_DATA_INVALID);
                  g_assert_cmpuint (acquisition.transfers, ==, before);
                  g_clear_error (&beta_error);
                }
              acquisition.preparation = acquisition.commands = acquisition.events = 0;
              beta_verify_again (device,NULL);
              g_assert_no_error (beta_error);
              g_assert_true (beta_verify_ok && beta_verify_match);
              g_assert_cmpuint (acquisition.destroyed, ==, 2);

              acquisition.preparation = acquisition.commands = acquisition.events = 0;
              gulong status = g_signal_connect (device, "notify::finger-status",
                  G_CALLBACK (beta_cancel_on_final_finger_status), acquisition.cancel);
              beta_verify_again (device, acquisition.cancel);
              g_signal_handler_disconnect (device, status);
              g_assert_false (beta_verify_ok);
              g_assert_error (beta_error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
              g_assert_cmpuint (acquisition.destroyed, ==, 3);
              g_clear_error (&beta_error);

              /* That cancel came after a complete capture: the reader is idle
               * and the next verification runs in the same OPEN. */
              g_assert_cmpint (FPI_DEVICE_VALIDITY_0088 (device)->native_open->beta_state, ==, VALIDITY_BETA_READY);
              acquisition.preparation = acquisition.commands = acquisition.events = 0;
              beta_verify_again (device, NULL);
              g_assert_no_error (beta_error);
              g_assert_true (beta_verify_ok && beta_verify_match);
              g_assert_cmpuint (acquisition.destroyed, ==, 4);

              /* A twelve-view print of the previous policy (the L >= 6 rule) is
               * still verified: stored views do not depend on the decision rule. */
              g_object_set (beta_print,"fpi-data",
                  g_variant_new ("(ss@aay)",VALIDITY_BETA_POLICY_V2,profile,views),NULL);
              acquisition.preparation = acquisition.commands = acquisition.events = 0;
              beta_verify_again (device, NULL);
              g_assert_no_error (beta_error);
              g_assert_true (beta_verify_ok && beta_verify_match);
              g_assert_cmpuint (acquisition.destroyed, ==, 5);

              /* A transport failure, by contrast, spends the OPEN. */
              acquisition.preparation = acquisition.commands = acquisition.events = 0;
              acquisition.kind = ACQUISITION_PREP_IO;
              beta_verify_again (device, NULL);
              acquisition.kind = ACQUISITION_SUCCESS;
              g_assert_false (beta_verify_ok);
              g_assert_error (beta_error, G_IO_ERROR, G_IO_ERROR_FAILED);
              g_assert_cmpint (FPI_DEVICE_VALIDITY_0088 (device)->native_open->beta_state, !=, VALIDITY_BETA_READY);
            }
          g_clear_error (&beta_error);
          before = acquisition.transfers;
          beta_verify_again (device, NULL);
          error = g_steal_pointer (&beta_error);
          g_assert_false (beta_verify_ok);
          g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_BUSY);
          g_assert_cmpuint (acquisition.transfers, ==, before);
        }
    }
  else if (beta_case == BETA_TEST_IDENTIFY)
    exercise_beta_identify (device);
  else if (beta_case == BETA_TEST_SIM)
    {
      /* Scenario 0: a brief tap that lifts before the image, then a full touch.
       * Scenario 1: a finger resting from 1.5 s to 4 s, then a new touch.
       * After the first identification, identify again as fprintd does: at
       * once, and again at once after each retry. */
      static const TestReaderTouch tap[] = { { 1500, 1540 }, { 4000, 5000 } };
      static const TestReaderTouch rest[] = { { 1500, 4000 }, { 6000, 7000 } };
      static const TestReaderTouch touches[] = { { 1500, 2500 }, { 4000, 5000 } };
      TestReader reader;
      test_reader_init (&reader,sim_scenario == 1 ? rest : sim_scenario >= 2 ? touches : tap,2,&sim_assume);
      sim=&reader; sim_log=g_string_new (NULL); sim_cancelled=FALSE;
      g_autoptr(GPtrArray) gallery = g_ptr_array_new ();
      beta_identify_again (device, gallery);
      sim_result.resting_retries=0;
      if (sim_scenario == 3)
        {
          g_assert_false (beta_identify_ok);
          g_assert_error (beta_error,G_IO_ERROR,G_IO_ERROR_CANCELLED);
          g_clear_error (&beta_error);
          g_string_append (sim_log,"| ");
          beta_identify_again (device, gallery);
        }
      if (sim_scenario == 4 && beta_identify_ok)
        {
          g_string_append (sim_log,"| ");
          beta_identify_again (device, gallery);
          sim_result.ready=FPI_DEVICE_VALIDITY_0088 (device)->native_open->beta_state == VALIDITY_BETA_READY;
        }
      if (sim_scenario == 1 && beta_identify_ok)
        do
          {
            g_string_append (sim_log,"| ");
            g_clear_error (&beta_error);
            beta_identify_again (device, gallery);
            if (!beta_identify_ok)
              {
                g_assert_error (beta_error,FP_DEVICE_RETRY,FP_DEVICE_RETRY_REMOVE_FINGER);
                g_assert_cmpint (reader.last_image_at, <, 4000);
                sim_result.resting_retries++;
              }
          }
        while (!beta_identify_ok && sim_result.resting_retries < 20);
      sim=NULL;
      sim_result.finger_up_programs=reader.finger_up_programs; sim_result.state_polls=reader.state_polls;
      sim_result.last_image_at=reader.last_image_at; sim_result.full_preparations=reader.full_preparations;
      sim_result.ended_at=reader.ended_at; sim_result.handled_at=reader.handled_at;
      sim_result.gone=reader.state == TEST_READER_GONE; sim_result.reason=reader.gone_reason;
      sim_result.captures=reader.captures; sim_result.no_images=reader.no_images; sim_result.images=reader.images;
      sim_result.done_ok=beta_identify_ok;
      g_free (sim_result.error); sim_result.error=beta_error ? g_strdup (beta_error->message) : NULL;
      g_clear_error (&beta_error);
      g_test_message ("reader model: %s", sim_log->str);
      g_string_free (sim_log,TRUE);
    }
  else
    {
      g_autoptr(FpPrint) fresh = g_object_ref_sink (fp_print_new (device));
      beta_progress = beta_retries = beta_retry_stage = 0;
      beta_preparations = 0;
      acquisition.no_image_seen = FALSE; acquisition.bulk_out = acquisition.bulk_at_no_image = acquisition.finish = 0;
      acquisition.bad_served = 0;
      /* Start the bad-image case at P 25: 15, 5, then the one-second reset to 100. */
      acquisition.expected_p = beta_case == BETA_TEST_BAD_IMAGE ? 25 : 100;
      FPI_DEVICE_VALIDITY_0088 (device)->sensitivity = acquisition.expected_p;
      beta_retry_code = -1;
      g_clear_pointer (&beta_retry_message, g_free);
      fp_device_enroll (device, fresh, acquisition.cancel, beta_enroll_progress, NULL, NULL, beta_enroll_finished, NULL);
      while (!beta_action_done) g_main_context_iteration (beta_test_context, TRUE);
      g_autoptr(FpPrint) enrolled = g_steal_pointer (&beta_enrolled);
      error = g_steal_pointer (&beta_error);
      if (beta_case < BETA_TEST_PROGRESS_CANCEL)
        {
          /* A refused touch is retried and enrollment still completes. An
           * uncorroborated first view is replaced rather than locking it. */
          static const struct { BetaCase c; guint retries, stage; gint code; const gchar *message; } retried[] = {
            { BETA_TEST_DUPLICATE, 1, 2, FP_DEVICE_RETRY_REMOVE_FINGER, "finger still on the sensor" },
            /* An exact repeat exhausts the comparison budget, as on hardware. */
            { BETA_TEST_HELD_EXACT, 1, 2, FP_DEVICE_RETRY_REMOVE_FINGER, "finger still on the sensor" },
            { BETA_TEST_LOW_QUALITY, 1, 0, FP_DEVICE_RETRY_GENERAL, "low-quality enrollment view" },
            { BETA_TEST_INCONSISTENT, 1, 2, FP_DEVICE_RETRY_GENERAL, "enrollment view inconsistent with the print" },
            { BETA_TEST_WRONG_FIRST, 1, 1, FP_DEVICE_RETRY_GENERAL, "enrollment view inconsistent with the print" },
            { BETA_TEST_CANDIDATES, 5, 1, FP_DEVICE_RETRY_GENERAL, "enrollment view inconsistent with the print" },
            /* Windows' forced completion: the 18th touch completes with the
             * four views held instead of being reported as a retry. */
            { BETA_TEST_FORCED, VALIDITY_BETA_ATTEMPTS - VALIDITY_BETA_MIN_VIEWS - 1, VALIDITY_BETA_MIN_VIEWS,
              FP_DEVICE_RETRY_GENERAL, "enrollment view inconsistent with the print" },
            { BETA_TEST_SWITCH_OFF, 6 /* Windows, study L7 §4.2 */, 3,
              FP_DEVICE_RETRY_REMOVE_FINGER, "finger still on the sensor" },
            /* Seven images refused for quality are retried but are no
             * attempts: twelve views still fit in the 18-attempt bound. */
            { BETA_TEST_UNCLEAR, 7, 0, FP_DEVICE_RETRY_GENERAL, "finger image not clear enough" },
            /* The firmware's too-fast flag: also refused before matching and
             * no attempt, so seven of them still leave room for twelve views. */
            { BETA_TEST_TOO_FAST, 7, 0, FP_DEVICE_RETRY_TOO_SHORT, "finger moved too fast" },
            { BETA_TEST_FORCED_SHORT, VALIDITY_BETA_ATTEMPTS, 2,
              FP_DEVICE_RETRY_GENERAL, "enrollment view inconsistent with the print" },
            /* Four far placements are held; a later view links the last three. */
            { BETA_TEST_HELD, TEST_HELD_LAST - TEST_HELD_FIRST + 1, TEST_HELD_FIRST,
              FP_DEVICE_RETRY_GENERAL, "enrollment view inconsistent with the print" },
            /* Two wrong touches anchor a two-view print; the third genuine
             * touch after them restarts it at stage 3. */
            { BETA_TEST_RESTART, 3, 2, FP_DEVICE_RETRY_GENERAL, "enrollment view inconsistent with the print" },
            /* Three wrong touches: the restart keeps three views and is a retry. */
            { BETA_TEST_RESTART_FULL, 4, 3, FP_DEVICE_RETRY_GENERAL, "enrollment restarted from consistent touches" },
          };
          gboolean forced = beta_case == BETA_TEST_FORCED;
          guint views = forced || beta_case == BETA_TEST_FORCED_SHORT ? VALIDITY_BETA_MIN_VIEWS : VALIDITY_BETA_VIEWS;
          /* The forced completion's last touch is scored but not reported. */
          guint unreported = forced ? 1 : 0;
          /* Held touches that joined the print were reported as retries first. */
          guint linked = test_linked (VALIDITY_BETA_VIEWS);
          guint expected_retries = 0;
          for (guint i = 0; i < G_N_ELEMENTS (retried); i++)
            if (retried[i].c == beta_case)
              {
                expected_retries = retried[i].retries;
                g_assert_cmpuint (beta_retry_stage, ==, retried[i].stage);
                g_assert_cmpstr (beta_retry_message, ==, retried[i].message);
                g_assert_cmpint (beta_retry_code, ==, retried[i].code);
              }
          g_assert_no_error (error); g_assert_nonnull (enrolled);
          g_assert_cmpuint (beta_retries, ==, expected_retries);
          g_assert_cmpuint (beta_progress, ==, forced ? views : views - 1);
          /* A no-image capture is re-armed in the same action without a
           * report or a view; every capture runs the full preparation. */
          g_assert_cmpuint (acquisition.destroyed + linked, ==, views + expected_retries + unreported + beta_no_image ());
          g_assert_true (beta_case != BETA_TEST_NO_IMAGE || acquisition.no_image_seen);
          g_assert_cmpuint (beta_preparations, ==, acquisition.destroyed);
          /* A refused image is never extracted. */
          g_assert_cmpuint (acquisition.worker_calls + linked, ==, views + expected_retries + unreported -
                                                          (beta_case == BETA_TEST_UNCLEAR || beta_case == BETA_TEST_TOO_FAST ?
                                                           expected_retries : 0));
          /* Bad images are captured again silently and lower P (Windows). */
          g_assert_cmpuint (acquisition.bad_served, ==, beta_case == BETA_TEST_BAD_IMAGE ? 3 : 0);
          g_assert_cmpuint (FPI_DEVICE_VALIDITY_0088 (device)->sensitivity, ==, acquisition.expected_p);
          FPI_DEVICE_VALIDITY_0088 (device)->sensitivity = acquisition.expected_p = 100;
          /* No uniform-fill (wrong or scattered) touch reaches the print. */
          ValidityBetaPrint *kept = g_new0 (ValidityBetaPrint, 1);
          g_assert_true (validity_beta_decode (enrolled, kept));
          g_assert_cmpuint (kept->n_views, ==, views);
          guint far = 0;
          for (guint v = 0; v < kept->n_views; v++)
            {
              g_assert_cmpint (memcmp (kept->views[v].records[0].descriptor,
                                       kept->views[v].records[1].descriptor, 16), !=, 0);
              far += beta_case == BETA_TEST_HELD && test_far (test_placement (kept->views[v].records));
              /* The dropped held touch never joins. */
              g_assert_true (beta_case != BETA_TEST_HELD || test_placement (kept->views[v].records) != TEST_HELD_FIRST);
              /* A restarted print holds only the genuine touches after the wrong ones. */
              g_assert_true (!test_wrong_last () || test_placement (kept->views[v].records) > test_wrong_last ());
            }
          g_assert_cmpuint (far, ==, linked);
          g_free (kept);
        }
      if (beta_case == BETA_TEST_ENROLL)
        {
          guint8 *serialized = NULL; gsize size;
          g_assert_true (fp_print_serialize (enrolled, &serialized, &size, &error));
          g_assert_no_error (error);
          beta_print = fp_print_deserialize (serialized, size, &error);
          g_assert_no_error (error); g_assert_nonnull (beta_print);
          OPENSSL_cleanse (serialized, size); g_free (serialized);
        }
      else if (beta_case >= BETA_TEST_PROGRESS_CANCEL)
        {
          g_assert_null (enrolled); g_assert_nonnull (error);
          if (beta_case == BETA_TEST_PROGRESS_CANCEL || beta_case == BETA_TEST_WAIT_CANCEL)
            {
              /* Cancelled in the progress callback, or while the rearmed
               * acquisition waits for the next placement. */
              g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
              g_assert_cmpuint (acquisition.destroyed, ==, beta_case == BETA_TEST_WAIT_CANCEL ? 2 : 1);
            }
          if (beta_case == BETA_TEST_IO)
            {
              g_assert_error (error,G_IO_ERROR,G_IO_ERROR_FAILED);
              g_assert_cmpuint (beta_progress, ==, 1);
              g_assert_cmpuint (acquisition.destroyed, ==, 2);
            }
        }
      g_clear_error (&error);
      guint before=acquisition.transfers;
      if (enrolled)
        {
          /* A clean enrollment leaves the session ready: verify the new print. */
          BetaCase enrolled_case = beta_case;
          FpPrint *saved = beta_print;
          acquisition.preparation = acquisition.commands = acquisition.events = 0;
          beta_case = BETA_TEST_VERIFY;
          beta_print = enrolled;
          beta_verify_again (device, NULL);
          beta_print = saved;
          beta_case = enrolled_case;
          g_assert_no_error (beta_error);
          g_assert_true (beta_verify_ok && beta_verify_match);
          g_assert_cmpuint (acquisition.transfers, >, before);
        }
      else if (beta_case == BETA_TEST_PROGRESS_CANCEL || beta_case == BETA_TEST_WAIT_CANCEL)
        {
          /* A cancel stops any armed capture and leaves the session ready:
           * the next verification runs in the same OPEN. */
          g_assert_cmpint (FPI_DEVICE_VALIDITY_0088 (device)->native_open->beta_state, ==, VALIDITY_BETA_READY);
          BetaCase cancelled_case = beta_case;
          acquisition.preparation = acquisition.commands = acquisition.events = 0;
          beta_case = BETA_TEST_VERIFY;
          beta_verify_again (device, NULL);
          beta_case = cancelled_case;
          g_assert_no_error (beta_error);
          g_assert_true (beta_verify_ok && beta_verify_match);
          g_assert_cmpuint (acquisition.transfers, >, before);
        }
      else
        {
          /* A failed enrollment needs a fresh OPEN. */
          beta_verify_again (device,NULL);
          g_assert_false (beta_verify_ok);
          g_assert_error (beta_error,FP_DEVICE_ERROR,FP_DEVICE_ERROR_BUSY);
          g_assert_cmpuint (acquisition.transfers, ==, before);
        }
      g_clear_error (&beta_error);
    }
  g_main_context_pop_thread_default (beta_test_context);
  beta_retired_context = g_steal_pointer (&beta_test_context);
  g_clear_error (&error);
  g_assert_null (FPI_DEVICE_VALIDITY_0088 (device)->acquisition_ssm);
  g_assert_cmpuint (run.pending, ==, 0);
  g_clear_object (&acquisition.cancel);
  g_mutex_clear (&acquisition.mutex); g_cond_clear (&acquisition.condition);
  acquisition.kind = ACQUISITION_OFF;
}

static void
isolated_beta (void)
{
  for (BetaCase c = BETA_TEST_ENROLL; c <= BETA_TEST_IO; c++)
    {
      beta_case = c;
      g_setenv ("VALIDITY0088_ISOLATED_BETA", "1", TRUE);
      exercise (SUCCESS, 0);
      g_clear_pointer (&beta_retired_context, g_main_context_unref);
    }
  g_clear_object (&beta_print);
  g_clear_pointer (&beta_retry_message, g_free);
  g_clear_object (&beta_identify_match);
  /* Incompatible legacy/raw payload is refused without USB. */
  g_setenv ("VALIDITY0088_ISOLATED_BETA", "1", TRUE);
  g_autoptr(FpDevice) device = new_device ();
  beta_print = g_object_ref_sink (fp_print_new (device));
  fpi_print_set_type (beta_print, FPI_PRINT_RAW);
  beta_case = BETA_TEST_BAD_PRINT;
  exercise (SUCCESS, 0);
  g_clear_pointer (&beta_retired_context, g_main_context_unref);
  g_clear_object (&beta_print);
  beta_case = BETA_TEST_OFF;
  g_unsetenv ("VALIDITY0088_ISOLATED_BETA");
}

static void
run_sim (const TestReaderAssumptions *assume)
{
  memset (&sim_result,0,sizeof sim_result);
  sim_assume=*assume;
  beta_case=BETA_TEST_SIM;
  g_setenv ("VALIDITY0088_ISOLATED_BETA","1",TRUE);
  exercise (SUCCESS,0);
  g_clear_pointer (&beta_retired_context,g_main_context_unref);
  beta_case=BETA_TEST_OFF;
  g_unsetenv ("VALIDITY0088_ISOLATED_BETA");
}
/* The reader model with Windows' assumptions: a tap that lifts before the
 * image must leave the reader on the bus and the identification must still
 * end with the next touch's image. */
static void
sim_no_image (void)
{
  run_sim (&test_reader_windows);
  g_test_message ("gone=%d reason=%s captures=%u no_images=%u images=%u ok=%d error=%s",
                  sim_result.gone,sim_result.reason,sim_result.captures,sim_result.no_images,
                  sim_result.images,sim_result.done_ok,sim_result.error);
  g_assert_cmpuint (sim_result.no_images, ==, 1);
  g_assert_false (sim_result.gone);
  g_assert_cmpuint (sim_result.images, ==, 1);
  g_assert_true (sim_result.done_ok);
  /* One full preparation per OPEN; the re-arm sends the scan setup alone. */
  g_assert_cmpuint (sim_result.full_preparations, ==, 1);
}
/* A finger left resting after an identification. Windows' one-pass finger-up
 * wait runs (program accepted, the poll sees the finger, the reader ends the
 * program with reasons 5 and 6, stop pair) and the resting finger is captured
 * again: on this reader the wait does not wait for the lift (live,
 * 2026-12-15). The re-capture is the same contact as the last scored touch,
 * so it is reported as remove-finger, never as another no-match; fprintd
 * retries at once, until the lift; the new touch is then scored normally. */
static void
sim_finger_up (void)
{
  sim_scenario=1;
  run_sim (&test_reader_windows);
  sim_scenario=0;
  g_test_message ("gone=%d captures=%u images=%u finger_up=%u retries=%u last=%" G_GINT64_FORMAT " ok=%d error=%s",
                  sim_result.gone,sim_result.captures,sim_result.images,sim_result.finger_up_programs,
                  sim_result.resting_retries,sim_result.last_image_at,sim_result.done_ok,sim_result.error);
  g_assert_false (sim_result.gone);
  g_assert_cmpuint (sim_result.resting_retries, >=, 1);
  g_assert_cmpuint (sim_result.images, ==, sim_result.resting_retries + 2);
  g_assert_cmpint (sim_result.last_image_at, >=, 6000); /* the new touch, scored */
  g_assert_true (sim_result.done_ok);
}
/* Every image-less ending is acted on at once (not at the 2 s deadline):
 * 7 no image, 6 stop, 8 too fast. The driver finishes the capture and
 * re-arms; the next touch is captured. */
static void
sim_stop_reason (void)
{
  static const guint8 reasons[] = { 7, 6, 8 };
  for (guint i = 0; i < G_N_ELEMENTS (reasons); i++)
    {
      TestReaderAssumptions a = test_reader_windows;
      a.lift_reason = reasons[i];
      run_sim (&a);
      g_test_message ("reason %u: gone=%d images=%u ended %" G_GINT64_FORMAT " handled %" G_GINT64_FORMAT " ok=%d",
                      reasons[i], sim_result.gone, sim_result.images, sim_result.ended_at,
                      sim_result.handled_at, sim_result.done_ok);
      g_assert_false (sim_result.gone);
      g_assert_cmpuint (sim_result.no_images, ==, 1);
      g_assert_cmpuint (sim_result.images, ==, 1);
      g_assert_true (sim_result.done_ok);
      g_assert_cmpint (sim_result.handled_at, >=, sim_result.ended_at);
      g_assert_cmpint (sim_result.handled_at - sim_result.ended_at, <, 100);
    }
}
/* A client cancel while the capture is armed (at contact) stops it on the
 * reader, `04` `52`, so the OPEN stays usable: the next identification arms a
 * new capture over an idle reader and captures the next touch. */
static void
sim_cancel (void)
{
  sim_scenario=3;
  run_sim (&test_reader_windows);
  sim_scenario=0;
  g_test_message ("gone=%d reason=%s captures=%u images=%u ok=%d error=%s",sim_result.gone,sim_result.reason,
                  sim_result.captures,sim_result.images,sim_result.done_ok,sim_result.error);
  g_assert_false (sim_result.gone);
  g_assert_cmpuint (sim_result.captures, ==, 2);
  g_assert_cmpuint (sim_result.images, ==, 1);
  g_assert_true (sim_result.done_ok);
}
/* Windows' error path: an unknown reply status reboots the reader (`05 02 00`)
 * and the action fails as a device error. */
static void
sim_reboot (void)
{
  TestReaderAssumptions a = test_reader_windows;
  a.probe_status = 3;
  run_sim (&a);
  g_test_message ("gone=%d reason=%s error=%s", sim_result.gone, sim_result.reason, sim_result.error);
  g_assert_true (sim_result.gone);
  g_assert_cmpstr (sim_result.reason, ==, "rebooted");
  g_assert_false (sim_result.done_ok);
  g_assert_nonnull (strstr (sim_result.error, "refused to finish"));
}
/* A cancel that arrives while the reader refuses the finger-up program does
 * not hide the failure: the reboot still runs (`05 02 00`), the action fails
 * as a device error, and the OPEN is not left ready. */
static void
sim_finger_up_refused_cancel (void)
{
  TestReaderAssumptions a = test_reader_windows;
  a.finger_up_status = 3;
  sim_scenario=4;
  run_sim (&a);
  sim_scenario=0;
  g_test_message ("gone=%d reason=%s ready=%d error=%s",sim_result.gone,sim_result.reason,sim_result.ready,sim_result.error);
  g_assert_true (sim_result.gone);
  g_assert_cmpstr (sim_result.reason, ==, "rebooted");
  g_assert_false (sim_result.done_ok);
  g_assert_false (sim_result.ready);
  g_assert_nonnull (strstr (sim_result.error, "refused the finger-up program"));
}
/* Image-read statuses: 1 repeats the read and still gets the image; 4 stops
 * the capture (no image) and the next touch is captured. */
static void
sim_image_read (void)
{
  static const guint8 statuses[] = { 1, 7, 4 };
  for (guint i = 0; i < G_N_ELEMENTS (statuses); i++)
    {
      TestReaderAssumptions a = test_reader_windows;
      a.first_read_status = statuses[i];
      sim_scenario = 2;
      run_sim (&a);
      sim_scenario = 0;
      g_test_message ("read status %u: gone=%d captures=%u images=%u ok=%d error=%s", statuses[i],
                      sim_result.gone, sim_result.captures, sim_result.images, sim_result.done_ok, sim_result.error);
      g_assert_false (sim_result.gone);
      g_assert_true (sim_result.done_ok);
      g_assert_cmpuint (sim_result.captures, ==, statuses[i] == 4 ? 2 : 1);
    }
}
static void capture_and_extract (void)
{
  for (AcquisitionCase c=ACQUISITION_SUCCESS; c<=ACQUISITION_CANCEL_START; c++)
    {
      if (c >= ACQUISITION_IMAGE_SHORT && c <= ACQUISITION_IMAGE_LONG) continue;
      memset (&acquisition,0,sizeof acquisition); selected_acquisition=c;
      exercise (SUCCESS,0);
    }
  selected_acquisition=ACQUISITION_OFF;
}

/* Run malformed image lengths through native strict TLS, decoder and cleanup.
 * The recognizable synthetic pixel pattern must never appear in diagnostics. */
static void image_log (const gchar *domain, GLogLevelFlags level,
                       const gchar *message, gpointer data)
{
  (void) data;
  g_assert_null (strstr (message,"17a717a7"));
  g_assert_null (strstr (message,"a7a7a7a7"));
  g_log_default_handler (domain,level,message,NULL);
}
static void image_diagnostics (void)
{
  guint handler=g_log_set_handler ("libfprint",G_LOG_LEVEL_DEBUG | G_LOG_LEVEL_INFO,
                                   image_log,NULL);
  for (AcquisitionCase c=ACQUISITION_IMAGE_SHORT; c<=ACQUISITION_IMAGE_LONG; c++)
    {
      memset (&acquisition,0,sizeof acquisition); selected_acquisition=c;
      exercise (SUCCESS,0);
    }
  selected_acquisition=ACQUISITION_OFF;
  g_log_remove_handler ("libfprint",handler);
}
/* The first three endpoints mirror the sanitized cached target descriptor:
 * endpoint descriptor kind5, ordered01/81/82 and packet64. This exercises the
 * actual GUsb objects and geometry owner before any reset, claim or transfer. */
static void descriptor_geometry (void)
{
  memset (&run,0,sizeof run); run.kind=SUCCESS;
  g_autoptr(FpDevice) device=new_device ();
  GError *error=NULL;
  gboolean accepted=validity_calibration_geometry_validate (device,&error);
  g_assert_cmpuint (run.resets, ==, 0); g_assert_cmpuint (run.claims, ==, 0);
  g_assert_cmpuint (run.transfers, ==, 0);
  g_assert_no_error (error); g_assert_true (accepted);
}
static void complete_lifecycle (void) { exercise (SUCCESS,0); exercise (LATE_CANCEL,0); }
static void failures (void)
{
  for (Case c=RESET_FAILURE; c<=CAL_RAW; c++) exercise (c,0);
  exercise (RELEASE_FAILURE,1); exercise (HANDLE_FAILURE,1); exercise (CLOSE_RELEASE_FAILURE,0);
  const guint points[] = {1,2,10,11,14,15,16,39,42};
  for (guint i=0; i<G_N_ELEMENTS (points); i++) exercise (IO_FAILURE,points[i]);
  exercise (SHORT_OUT,1); exercise (BAD_IN,2);
}
static void cancellation (void)
{
  const guint points[] = {1,2,10,11,12,14,15,16,39,42};
  for (guint i=0; i<G_N_ELEMENTS (points); i++) exercise (CANCEL_HANDOFF,points[i]);
  exercise (CANCEL_RESET,0); exercise (CANCEL_CLAIM,0);
}
static void retry_after_failure (void)
{
  memset (&run,0,sizeof run); run.kind=RESET_FAILURE;
  g_autoptr(FpDevice) device=new_device ();
  for (guint attempt=0; attempt<2; attempt++)
    {
      guint8 template[1688], static_data[56]; ValidityCaptureResources resources;
      test_calibration_resources (template,static_data,&resources);
      ValidityPairingSnapshot *snapshot=test_tls_snapshot (&peer);
      g_assert_true (validity_prepare_native_open (device,&resources,&snapshot,NULL));
      run.cancel=g_cancellable_new ();
      fp_device_open (device,run.cancel,open_done,NULL);
      while (!run.done) g_main_context_iteration (NULL,TRUE);
      if (attempt == 0)
        {
          g_assert_false (run.success); g_assert_nonnull (run.error);
          g_assert_cmpuint (run.closes, ==, 1); g_assert_cmpuint (run.releases, ==, 0);
          g_assert_false (FPI_DEVICE_VALIDITY_0088 (device)->native_cleanup_failed);
        }
      else
        {
          g_assert_true (run.success); g_assert_no_error (run.error);
          g_assert_true (fp_device_close_sync (device,NULL,NULL)); assert_handle_closed (device);
          g_assert_cmpuint (run.releases, ==, 1);
        }
      g_clear_object (&run.cancel); g_clear_error (&run.error);
      memset (&run,0,sizeof run); run.kind=SUCCESS; test_tls_reset (&peer);
    }
}
static void prepared_finalize (void)
{
  memset (&run,0,sizeof run); run.kind=SUCCESS;
  FpDevice *device=new_device ();
  guint8 template[1688], static_data[56]; ValidityCaptureResources resources;
  test_calibration_resources (template,static_data,&resources);
  ValidityPairingSnapshot *snapshot=test_tls_snapshot (&peer);
  g_assert_true (validity_prepare_native_open (device,&resources,&snapshot,NULL)); g_assert_null (snapshot);
  g_object_unref (device); g_assert_cmpuint (run.context_freed, ==, 1); g_assert_cmpuint (run.resets, ==, 0);
}

/* Keep generated credentials on disk for the actual registered OPEN route.
 * Existing prepared tests intentionally remove their source store instead. */
static gchar *cached_store (void)
{
  ValidityPairingSnapshot *snapshot=test_tls_snapshot (&peer);
  ValidityPairingSnapshotView view=validity_pairing_snapshot_get_view (snapshot);
  gchar *store=g_strdup (g_getenv ("VALIDITY0088_STORAGE_DIR"));
  g_assert_cmpint (g_mkdir (store,0700), ==, 0);
  BIO *bio=BIO_new (BIO_s_mem ());
  g_assert_cmpint (PEM_write_bio_PrivateKey (bio,view.host_key,NULL,NULL,0,NULL,NULL), ==, 1);
  char *pem; long size=BIO_get_mem_data (bio,&pem);
  const guint8 *bytes[]={view.cert_blob,(guint8 *)pem,view.device_pubkey,view.host_uuid,view.pair_uuid};
  gsize sizes[]={184,size,64,16,16};
  for (guint i=0; i<5; i++)
    {
      g_autofree gchar *path=g_build_filename (store,names[i],NULL);
      g_assert_true (g_file_set_contents (path,(const gchar *)bytes[i],sizes[i],NULL));
    }
  g_autofree gchar *marker=g_build_filename (store,"unrelated-marker",NULL);
  g_assert_true (g_file_set_contents (marker,"preserve",8,NULL));
  BIO_free (bio); validity_pairing_snapshot_free (snapshot); return store;
}

/* Observe bytes, directory membership, modes, inode and mtime. Reads may
 * update atime; any delete/recreate or same-byte replacement must still fail. */
static gchar *store_identity (const gchar *store)
{
  GChecksum *hash=g_checksum_new (G_CHECKSUM_SHA256);
  g_autoptr(GDir) dir=g_dir_open (store,0,NULL);
  g_assert_nonnull (dir);
  GList *files=NULL; const gchar *name;
  while ((name=g_dir_read_name (dir))) files=g_list_prepend (files,g_strdup (name));
  files=g_list_sort (files,(GCompareFunc)g_strcmp0);
  for (GList *item=files; item; item=item->next)
    {
      g_autofree gchar *path=g_build_filename (store,item->data,NULL), *bytes=NULL;
      gsize length; GStatBuf info;
      g_assert_cmpint (g_stat (path,&info), ==, 0);
      g_assert_true (g_file_get_contents (path,&bytes,&length,NULL));
      g_autofree gchar *metadata=g_strdup_printf ("%s:%lu:%lu:%ld:%ld:",
          (gchar *)item->data,(gulong)info.st_mode,(gulong)info.st_ino,
          (glong)info.st_mtime,(glong)info.st_mtim.tv_nsec);
      g_checksum_update (hash,(guint8 *)metadata,strlen (metadata));
      g_checksum_update (hash,(guint8 *)bytes,length);
    }
  g_list_free_full (files,g_free);
  gchar *identity=g_strdup (g_checksum_get_string (hash)); g_checksum_free (hash); return identity;
}

static void remove_cached_store (const gchar *store)
{
  g_autoptr(GDir) dir=g_dir_open (store,0,NULL);
  const gchar *name;
  while ((name=g_dir_read_name (dir)))
    {
      g_autofree gchar *file=g_build_filename (store,name,NULL);
      g_assert_cmpint (g_remove (file), ==, 0);
    }
  g_assert_cmpint (g_rmdir (store), ==, 0);
}

static void
beta_requires_template (void)
{
  memset (&run, 0, sizeof run);
  test_tls_reset (&peer);
  g_autofree gchar *store = cached_store ();
  g_autofree gchar *before = store_identity (store);
  g_setenv ("VALIDITY0088_STORAGE_DIR", store, TRUE);
  g_setenv ("VALIDITY0088_ISOLATED_BETA", "1", TRUE);
  g_unsetenv ("VALIDITY0088_CAPTURE_TEMPLATE_FILE");
  g_autoptr(FpDevice) device = new_device ();
  g_autoptr(GError) error = NULL;
  g_assert_false (fp_device_open_sync (device, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
  g_assert_cmpuint (run.resets, ==, 0);
  g_assert_cmpuint (run.transfers, ==, 0);
  g_assert_null (FPI_DEVICE_VALIDITY_0088 (device)->native_open);
  g_autofree gchar *after = store_identity (store);
  g_assert_cmpstr (before, ==, after);
  remove_cached_store (store);
  g_unsetenv ("VALIDITY0088_ISOLATED_BETA");
  g_unsetenv ("VALIDITY0088_STORAGE_DIR");
}

static void unsupported_actions (FpDevice *device)
{
  g_autoptr(FpPrint) print=fp_print_new (device);
  fpi_print_set_type (print,FPI_PRINT_RAW);
  guint transfers=run.transfers;
  GError *error=NULL; gboolean match=TRUE;
  g_assert_false (fp_device_verify_sync (device,print,NULL,NULL,NULL,&match,NULL,&error));
  g_assert_error (error,FP_DEVICE_ERROR,FP_DEVICE_ERROR_NOT_SUPPORTED); g_clear_error (&error);
  g_autoptr(FpPrint) fresh=fp_print_new (device);
  g_object_ref_sink (fresh);
  FpPrint *enrolled=fp_device_enroll_sync (device,fresh,NULL,NULL,NULL,&error);
  g_assert_null (enrolled); g_assert_error (error,FP_DEVICE_ERROR,FP_DEVICE_ERROR_NOT_SUPPORTED);
  g_clear_error (&error); g_assert_cmpuint (run.transfers, ==, transfers);
}

static void registered_cached_lifecycle (void)
{
  const gchar *controls[]={"VALIDITY0088_FORCE_REPAIR","VALIDITY0088_ALLOW_CLASS4_PAIRING",
    "VALIDITY0088_FLASH_LIVE","VALIDITY0088_ENABLE_EXPERIMENTAL_MATCHER","VALIDITY0088_BOUNDED_INIT",
    "VALIDITY0088_STORAGE_DIR"};
  gchar *saved[G_N_ELEMENTS (controls)];
  for (guint i=0; i<G_N_ELEMENTS (controls); i++) saved[i]=g_strdup (g_getenv (controls[i]));
  for (guint i=1; i<4; i++) g_setenv (controls[i],"1",TRUE);
  g_unsetenv (controls[4]);
  const gchar *force[]={NULL,"0","","false","unknown","1"};
  /* Invalid stores stop before physical effects; valid stores ignore every
   * former repair spelling and both persistent and matcher activation flags. */
  for (guint variant=0; variant<13; variant++)
    {
      memset (&run,0,sizeof run); run.kind=variant == 10 ? LATE_CANCEL : SUCCESS;
      if (variant == 12) run.kind=CLOSE_RELEASE_FAILURE;
      run.cached=TRUE; run.fresh=variant == 9; test_tls_reset (&peer);
      g_autofree gchar *store=cached_store ();
      g_autofree gchar *path=g_build_filename (store,names[variant == 2 ? 4 : 0],NULL);
      if (variant == 0) g_assert_cmpint (g_remove (path), ==, 0);
      if (variant == 1) g_assert_true (g_file_set_contents (path,"corrupt",7,NULL));
      if (variant == 2)
        { guint8 uuid[16]={0x99}; g_assert_true (g_file_set_contents (path,(gchar *)uuid,16,NULL)); }
      const gchar *value=force[variant >= 3 && variant <= 8 ? variant-3 : 5];
      if (value) g_setenv (controls[0],value,TRUE); else g_unsetenv (controls[0]);
      if (variant == 11) g_setenv (controls[4],"1",TRUE);
      g_autofree gchar *before=store_identity (store);
      g_autoptr(FpDevice) device=new_device ();
      FpDeviceClass *klass=FP_DEVICE_GET_CLASS (device);
      g_assert_true (klass->open == validity_open && klass->close == validity_close);
      run.cancel=g_cancellable_new ();
      /* Reopen the same object to prove ordinary context and claim retirement. */
      for (guint attempt=0; attempt<(variant == 3 ? 2 : 1); attempt++)
        {
          fp_device_open (device,run.cancel,open_done,NULL);
          while (!run.done) g_main_context_iteration (NULL,TRUE);
          if (variant < 3)
            {
              g_assert_false (run.success); g_assert_nonnull (run.error);
              g_assert_cmpuint (run.resets, ==, 0); g_assert_cmpuint (run.claims, ==, 0);
              g_assert_cmpuint (run.transfers, ==, 0);
            }
          else if (variant == 9 || variant == 11)
            {
              g_assert_false (run.success); g_assert_nonnull (run.error);
              g_assert_cmpuint (run.transfers, ==, variant == 9 ? 12 : 10);
              g_assert_cmpuint (run.releases, ==, 1);
            }
          else
            {
              g_assert_true (run.publication); g_assert_true (fp_device_is_open (device));
              if (variant == 10) g_assert_error (run.error,G_IO_ERROR,G_IO_ERROR_CANCELLED);
              else { g_assert_true (run.success); g_assert_no_error (run.error); }
              unsupported_actions (device);
              g_assert_true (fp_device_close_sync (device,NULL,NULL) == (variant != 12));
              g_assert_null (FPI_DEVICE_VALIDITY_0088 (device)->native_open);
              g_assert_cmpuint (run.releases, ==, 1); g_assert_cmpuint (run.context_freed, ==, 1);
              if (variant == 12)
                {
                  /* Failed release leaves sticky uncertainty even after public
                   * close retires the handle. A valid cache cannot admit retry. */
                  FpiDeviceValidity0088 *self=FPI_DEVICE_VALIDITY_0088 (device);
                  g_assert_true (self->native_cleanup_failed);
                  run.done=FALSE; run.publication=FALSE;
                  fp_device_open (device,run.cancel,open_done,NULL);
                  while (!run.done) g_main_context_iteration (NULL,TRUE);
                  g_assert_false (run.success); g_assert_nonnull (run.error);
                  g_assert_true (self->native_cleanup_failed);
                  g_assert_cmpuint (run.resets, ==, 1); g_assert_cmpuint (run.claims, ==, 1);
                  g_assert_cmpuint (run.transfers, ==, 14); g_assert_null (self->native_open);
                }
            }
          g_autofree gchar *after=store_identity (store); g_assert_cmpstr (before, ==, after);
          g_assert_cmpstr (g_getenv (controls[0]), ==, value);
          assert_handle_closed (device); g_clear_error (&run.error);
          if (attempt == 0 && variant == 3)
            { g_clear_object (&run.cancel); memset (&run,0,sizeof run); run.cached=TRUE; run.kind=SUCCESS; test_tls_reset (&peer); run.cancel=g_cancellable_new (); }
        }
      g_clear_object (&run.cancel);
      remove_cached_store (store);
      g_unsetenv (controls[4]);
    }
  for (guint i=0; i<G_N_ELEMENTS (controls); i++)
    { if (saved[i]) g_setenv (controls[i],saved[i],TRUE); else g_unsetenv (controls[i]); g_free (saved[i]); }
}

static void registered_calibrated_lifecycle (void)
{
  static const gchar selector[]="VALIDITY0088_CAPTURE_TEMPLATE_FILE";
  static const gchar bounded_init[]="VALIDITY0088_BOUNDED_INIT";
  const gchar *const refusal[]={
    "absolute path", "cannot open capture template", "regular file", "regular file",
    "cannot open capture template", "regular file", "regular file", "identity mismatch",
    "unsupported ROM33 template layout", "conflicts with bounded initialization"
  };
  enum { RELATIVE, MISSING, DIRECTORY, FIFO, SYMLINK, SHORT, LONG, WRONG, MALFORMED,
    CONFLICT, EMPTY, PREPARED, CALIBRATED, CALIBRATION_FAILURE, CALIBRATION_CANCEL };
  g_autoptr(GError) error=NULL;
  g_autofree gchar *dir=g_dir_make_tmp ("validity-capture-template-XXXXXX",&error);
  g_assert_no_error (error);
  g_autofree gchar *path=g_build_filename (dir,"template",NULL);
  g_autofree gchar *link=g_build_filename (dir,"link",NULL);

  g_unsetenv (bounded_init);
  for (guint variant=RELATIVE; variant<=CALIBRATION_CANCEL; variant++)
    {
      memset (&run,0,sizeof run);
      run.kind=variant == CALIBRATION_FAILURE ? CAL_RAW :
          variant == CALIBRATION_CANCEL ? CANCEL_HANDOFF : SUCCESS;
      run.at=39;
      run.cached=variant == EMPTY;
      run.selected_template=variant >= CALIBRATED;
      test_tls_reset (&peer);
      g_autofree gchar *store=cached_store ();
      g_autofree gchar *before=store_identity (store);
      g_autoptr(FpDevice) device=new_device ();
      FpiDeviceValidity0088 *self=FPI_DEVICE_VALIDITY_0088 (device);
      guint8 template[1689]={0}, static_data[56];
      ValidityCaptureResources resources;
      test_calibration_resources (template,static_data,&resources);
      if (variant == MALFORMED)
        template[0]=0;
      g_autofree gchar *sha256=g_compute_checksum_for_data (G_CHECKSUM_SHA256,template,1688);
      synthetic_template_sha256=sha256;
      if (variant == WRONG)
        template[0]=0;

      if (variant == FIFO)
        g_assert_cmpint (mkfifo (path,0600), ==, 0);
      else if (variant >= SYMLINK)
        {
          gsize length=variant == SHORT ? 1687 : variant == LONG ? 1689 : 1688;
          g_assert_true (g_file_set_contents (path,(const gchar *)template,length,&error));
          g_assert_no_error (error);
          g_assert_cmpint (g_chmod (path,0400), ==, 0);
          if (variant == SYMLINK)
            g_assert_cmpint (symlink (path,link), ==, 0);
        }
      if (variant == CONFLICT || variant == PREPARED)
        g_setenv (bounded_init,"1",TRUE);
      const gchar *selected=path;
      if (variant == RELATIVE || variant == PREPARED) selected="relative-template";
      if (variant == DIRECTORY) selected=dir;
      if (variant == SYMLINK) selected=link;
      if (variant == EMPTY) selected="";
      g_setenv (selector,selected,TRUE);
      g_autofree gchar *template_before=run.selected_template ? store_identity (dir) : NULL;
      if (variant == PREPARED)
        {
          ValidityPairingSnapshot *snapshot=NULL;
          g_assert_true (validity_pairing_snapshot_load (&snapshot,&error));
          g_assert_true (validity_prepare_native_open (device,&resources,&snapshot,&error));
          g_assert_no_error (error);
          g_assert_null (snapshot);
        }

      run.cancel=g_cancellable_new ();
      fp_device_open (device,run.cancel,open_done,NULL);
      while (!run.done) g_main_context_iteration (NULL,TRUE);
      g_assert_cmpuint (run.complete_calls, ==, 1);
      if (variant <= CONFLICT)
        {
          g_assert_false (run.success);
          g_assert_nonnull (run.error);
          g_assert_nonnull (strstr (run.error->message,refusal[variant]));
          g_assert_cmpuint (run.transfers, ==, 0);
          g_assert_cmpuint (run.resets, ==, 0);
          g_assert_cmpuint (run.claims, ==, 0);
          g_assert_cmpuint (run.releases, ==, 0);
        }
      else
        {
          g_assert_cmpuint (run.resets, ==, 1);
          g_assert_cmpuint (run.claims, ==, 1);
          if (variant >= CALIBRATION_FAILURE)
            {
              g_assert_false (run.success);
              g_assert_false (run.publication);
              g_assert_nonnull (run.error);
              if (variant == CALIBRATION_CANCEL)
                g_assert_error (run.error,G_IO_ERROR,G_IO_ERROR_CANCELLED);
              g_assert_cmpuint (run.transfers, >, 14);
              g_assert_cmpuint (run.calibration_freed, ==, 1);
            }
          else
            {
              g_assert_true (run.success);
              g_assert_no_error (run.error);
              unsupported_actions (device);
              g_assert_true (fp_device_close_sync (device,NULL,&error));
              g_assert_no_error (error);
            }
          g_assert_cmpuint (run.releases, ==, 1);
          g_assert_cmpuint (run.context_freed, ==, 1);
        }
      g_assert_false (fp_device_is_open (device));
      g_assert_null (self->native_open);
      g_assert_null (self->calibration_state);
      g_assert_false (self->session.cipher_active);
      assert_handle_closed (device);
      g_autofree gchar *after=store_identity (store);
      g_assert_cmpstr (after, ==, before);
      if (template_before != NULL)
        {
          g_autofree gchar *template_after=store_identity (dir);
          g_assert_cmpstr (template_after, ==, template_before);
        }
      g_clear_object (&run.cancel);
      g_clear_error (&run.error);
      synthetic_template_sha256=NULL;
      remove_cached_store (store);
      if (variant == SYMLINK) g_assert_cmpint (g_remove (link), ==, 0);
      if (variant >= FIFO) g_assert_cmpint (g_remove (path), ==, 0);
      g_unsetenv (bounded_init);
    }
  g_unsetenv (selector);
  g_assert_cmpint (g_rmdir (dir), ==, 0);
}

int main (int argc, char **argv)
{
  g_test_init (&argc,&argv,NULL);
  g_autofree gchar *hostpart_override=g_strdup (g_getenv ("VALIDITY0088_ENROLL_HOSTPART_CMD"));
  g_setenv ("VALIDITY0088_ENROLL_HOSTPART_CMD","/nonexistent/native-test-must-ignore-hostpart",TRUE);
  /* Default fixtures must not inherit beta mode; beta cases opt in explicitly. */
  g_unsetenv ("VALIDITY0088_ISOLATED_BETA");
  g_unsetenv ("VALIDITY0088_CAPTURE_TEMPLATE_FILE");
  test_tls_init (&peer);
  FpDeviceClass *klass=g_type_class_ref (fpi_device_validity_0088_get_type ());
  g_assert_true (klass->open == validity_open && klass->close == validity_close);
  g_assert_true (klass->verify == validity_verify && klass->enroll == validity_enroll);
  g_test_add_func ("/native-open/registered-cached-lifecycle",registered_cached_lifecycle);
  g_test_add_func ("/native-open/registered-calibrated-lifecycle",registered_calibrated_lifecycle);
  g_test_add_func ("/native-open/descriptor-geometry",descriptor_geometry);
  g_test_add_func ("/native-open/composed-public-lifecycle",complete_lifecycle);
  g_test_add_func ("/native-open/capture-and-extract",capture_and_extract);
  g_test_add_func ("/native-open/isolated-beta",isolated_beta);
  g_test_add_func ("/native-open/reader-model/no-image",sim_no_image);
  g_test_add_func ("/native-open/reader-model/finger-up",sim_finger_up);
  g_test_add_func ("/native-open/reader-model/reboot",sim_reboot);
  g_test_add_func ("/native-open/reader-model/finger-up-refused-cancel",sim_finger_up_refused_cancel);
  g_test_add_func ("/native-open/reader-model/cancel",sim_cancel);
  g_test_add_func ("/native-open/reader-model/stop-reason",sim_stop_reason);
  g_test_add_func ("/native-open/reader-model/image-read",sim_image_read);
  g_test_add_func ("/native-open/beta-requires-template",beta_requires_template);
  g_test_add_func ("/native-open/image-diagnostics",image_diagnostics);
  g_test_add_func ("/native-open/failures-and-cleanup",failures);
  g_test_add_func ("/native-open/cancellation",cancellation);
  g_test_add_func ("/native-open/prepared-finalization",prepared_finalize);
  g_test_add_func ("/native-open/retry-after-failed-open",retry_after_failure);
  int result=g_test_run (); test_tls_clear (&peer); g_type_class_unref (klass);
  if (hostpart_override) g_setenv ("VALIDITY0088_ENROLL_HOSTPART_CMD",hostpart_override,TRUE);
  else g_unsetenv ("VALIDITY0088_ENROLL_HOSTPART_CMD");
  return result;
}
