/*
 * validity.c — Kensington VeriMark (06CB:0088) libfprint driver
 *
 * Top-level driver: GObject class, device lifecycle, handshake
 * state machine. Delegates crypto to validity-crypto.c and command
 * building to validity-commands.c.
 *
 * Historical protocol and capture work used the attached revision 1.54 reader.
 * The isolated enrollment/verification beta requires explicit resource admission.
 * See docs/overview.md for hardware evidence and activation limits.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#define FP_COMPONENT "validity"

#include "drivers_api.h"
#include "validity.h"
#include "validity-protocol.h"
#include "validity-calibration.h"
#include "validity-native-open.h"
#include "validity-feature-extract.h"
#include "validity-feature-profile.h"
#include "validity-private.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

gboolean
validity_usb_write (FpDevice     *dev,
                    const guint8 *data,
                    gsize         len,
                    GError      **error)
{
  GUsbDevice *udev = fpi_device_get_usb_device (dev);
  gsize transferred = 0;

  if (g_usb_device_get_vid (udev) != 0x06cb ||
      g_usb_device_get_pid (udev) != 0x0088)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   "refusing to write to unexpected USB device %04x:%04x",
                   g_usb_device_get_vid (udev),
                   g_usb_device_get_pid (udev));
      return FALSE;
    }

  if (!g_usb_device_bulk_transfer (
          udev, VALIDITY_EP_CMD_OUT,
          (guint8 *) data, len, &transferred,
          VALIDITY_USB_SEND_TIMEOUT,
          fpi_device_get_cancellable (dev), error))
    return FALSE;

  if (transferred != len)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "USB OUT extent %zu differs from requested %zu",
                   transferred, len);
      return FALSE;
    }

  return TRUE;
}

#ifndef VALIDITY_USB_WRITE_TEST_OWNER

/* ===========================================================================
 * Driver class
 * ========================================================================= */

G_DEFINE_TYPE (FpiDeviceValidity0088, fpi_device_validity_0088, FP_TYPE_DEVICE);

static const FpIdEntry validity_id_table[] = {
  { .vid = 0x06CB, .pid = 0x0088, .driver_data = 0 },  /* Kensington VeriMark */
  /* Siblings (uncomment when validated):
   * { .vid = 0x06CB, .pid = 0x0081, .driver_data = 0 },
   * { .vid = 0x06CB, .pid = 0x009A, .driver_data = 0 },
   */
  { .vid = 0, .pid = 0, .driver_data = 0 }
};

/* ===========================================================================
 * USB transport helpers
 *
 * libfprint provides FpiUsbTransfer (built on gusb / libusb). We use
 * bulk OUT on endpoint 0x01 and bulk IN on endpoint 0x81 for the
 * command channel. EP 0x83 is the interrupt-event channel.
 *
 * For brevity, the helpers below are synchronous wrappers. A real
 * production driver should use the async FpiSsm-based pattern to
 * avoid blocking the main loop. See egismoc / goodixmoc for examples.
 * ========================================================================= */

gboolean
validity_usb_read (FpDevice  *dev,
                   guint8    *buf,
                   gsize      max_len,
                   gsize     *out_len,
                   GError   **error)
{
  GUsbDevice *udev = fpi_device_get_usb_device (dev);
  return g_usb_device_bulk_transfer (
      udev, VALIDITY_EP_CMD_IN,
      buf, max_len, out_len,
      VALIDITY_USB_RECV_TIMEOUT,
      fpi_device_get_cancellable (dev), error);
}

static gchar *
validity_hex_prefix (const guint8 *data,
                     gsize         len,
                     gsize         max_len)
{
  GString *hex = g_string_sized_new (MIN (len, max_len) * 2 + 4);

  for (gsize i = 0; i < MIN (len, max_len); i++)
    g_string_append_printf (hex, "%02x", data[i]);
  if (len > max_len)
    g_string_append (hex, "...");

  return g_string_free (hex, FALSE);
}

static gboolean
validity_read_app_plaintext (FpDevice  *dev,
                             guint8   **out_plain,
                             gsize     *out_len,
                             GError   **error)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (dev);
  guint8 rsp[VALIDITY_MAX_RECV_LEN];
  gsize rsp_len = 0;

  if (!validity_usb_read (dev, rsp, sizeof (rsp), &rsp_len, error))
    return FALSE;

  if (rsp_len < 5 ||
      rsp[0] != VALIDITY_CT_APPLICATION_DATA ||
      rsp[1] != 0x03 || rsp[2] != 0x03)
    {
      g_autofree gchar *hex = validity_hex_prefix (rsp, rsp_len, 32);
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "expected TLS app_data record, got %zu B: %s",
                   rsp_len, hex);
      return FALSE;
    }

  guint16 body_len = ((guint16) rsp[3] << 8) | rsp[4];
  if ((gsize) body_len + 5 > rsp_len)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "truncated TLS app_data record: body=%u usb=%zu",
                   body_len, rsp_len);
      return FALSE;
    }

  *out_plain = validity_decrypt_record (&self->session,
                                        VALIDITY_CT_APPLICATION_DATA,
                                        rsp + 5, body_len, out_len);
  if (*out_plain == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "failed to decrypt TLS app_data response");
      return FALSE;
    }

  return TRUE;
}

gboolean
validity_exchange_app_plaintext (FpDevice     *dev,
                                 const guint8 *plain,
                                 gsize         plain_len,
                                 guint8      **out_rsp,
                                 gsize        *out_rsp_len,
                                 GError      **error)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (dev);
  g_autofree guint8 *record = NULL;
  gsize record_len = 0;

  if (!self->session.cipher_active)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED,
                           "TLS app_data requested before cipher activation");
      return FALSE;
    }

  record = validity_encrypt_record (&self->session,
                                    VALIDITY_CT_APPLICATION_DATA,
                                    plain, plain_len, &record_len);
  if (record == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                           "validity_encrypt_record(app_data) failed");
      return FALSE;
    }

  if (!validity_usb_write (dev, record, record_len, error))
    return FALSE;

  return validity_read_app_plaintext (dev, out_rsp, out_rsp_len, error);
}

/* Every encrypted response begins with a two-byte status. Success and the
 * explicitly allowed nothing-to-commit response are handled below; every
 * other status remains an unknown protocol error. */
static gboolean
validity_validate_status (const gchar  *label,
                          const guint8 *rsp,
                          gsize         rsp_len,
                          gboolean      allow_nothing_to_commit,
                          GError      **error)
{
  guint16 status = 0;
  GError *decode_error = NULL;

  if (!validity_response_status_decode (rsp, rsp_len, &status,
                                        &decode_error))
    {
      g_propagate_error (
          error,
          fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                    "%s: %s", label,
                                    decode_error->message));
      g_clear_error (&decode_error);
      return FALSE;
    }

  if (status == 0x0000)
    return TRUE;

  if (status == 0x0491 && allow_nothing_to_commit)
    {
      fp_dbg ("%s: cleanup had nothing to commit", label);
      return TRUE;
    }

  fp_warn ("%s: unexpected device status 0x%04x (%s) — please report",
           label, status, "unknown status");
  g_propagate_error (
      error,
      fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                "%s: device returned status 0x%04x (%s)",
                                label, status, "unknown status"));
  return FALSE;
}

/* ===========================================================================
 * Plaintext init phase
 *
 * Exact order observed from the signed Windows driver:
 *   1. INIT_MSG4       (= wire 0x06 + 660 B static payload)
 *   2. setup command   (= wire 0x5b)
 *   3. INIT_MSG1       (= wire 0x01, RomInfo.get)
 *   4. INIT_MSG2       (= wire 0x19)
 *   5. session setup   (= wire 0x1a)
 * ========================================================================= */

static gboolean
validity_require_success_status (guint8        opcode,
                                 const guint8 *response,
                                 gsize         response_len,
                                 GError      **error)
{
  if (response_len >= 2 && response[0] == 0x00 && response[1] == 0x00)
    return TRUE;

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
               "opcode 0x%02x rejected: status %02x %02x "
               "(%zu B response)",
               opcode,
               response_len > 0 ? response[0] : 0xff,
               response_len > 1 ? response[1] : 0xff,
               response_len);
  return FALSE;
}

/* Strict asynchronous exchanges for native preparation and acquisition. */

typedef void (*ValidityAsyncRecvCb) (FpDevice     *device,
                                     FpiSsm       *ssm,
                                     const guint8 *plain,
                                     gsize         plain_len);

typedef struct {
  FpiSsm              *ssm;
  ValidityAsyncRecvCb  cb;
  const gchar         *label;
  gboolean             allow_nothing_to_commit;
  gboolean             any_status; /* the callback decodes the status itself */
} ValidityExchangeCtx;

typedef struct {
  guint8 *data;
  gsize length;
} ValidityResponseBuffer;

static void
validity_response_buffer_clear (ValidityResponseBuffer *buffer)
{
  if (buffer->data != NULL)
    OPENSSL_cleanse (buffer->data, buffer->length);
  g_free (buffer->data);
}
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (ValidityResponseBuffer, validity_response_buffer_clear)

static void
validity_async_recv_cb (FpiUsbTransfer *transfer,
                        FpDevice       *device,
                        gpointer        userdata,
                        GError         *error)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  g_autofree ValidityExchangeCtx *ctx = userdata;
  g_auto(ValidityResponseBuffer) response = { 0 };
  guint8 *plain;
  gsize plain_len = 0;
  const guint8 *rsp;
  gsize rsp_len;
  guint16 body_len;
  GError *status_error = NULL;

  if (error)
    {
      fpi_ssm_mark_failed (ctx->ssm, error);
      return;
    }

  if (transfer->actual_length <= 0 || transfer->actual_length > transfer->length)
    {
      fpi_ssm_mark_failed (ctx->ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                                                        "native TLS receive extent refusal"));
      return;
    }
  rsp = transfer->buffer;
  rsp_len = transfer->actual_length;

  if (rsp_len < 5 ||
      rsp[0] != VALIDITY_CT_APPLICATION_DATA ||
      rsp[1] != 0x03 || rsp[2] != 0x03)
    {
      fpi_ssm_mark_failed (ctx->ssm,
          g_error_new (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "%s: expected TLS app_data record (%zu B)", ctx->label, rsp_len));
      return;
    }

  body_len = ((guint16) rsp[3] << 8) | rsp[4];
  if ((gsize) body_len + 5 != rsp_len)
    {
      fpi_ssm_mark_failed (ctx->ssm,
          g_error_new (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "%s: truncated TLS app_data: body=%u usb=%zu",
                       ctx->label, body_len, rsp_len));
      return;
    }

  plain = validity_decrypt_record (&self->session,
                                   VALIDITY_CT_APPLICATION_DATA,
                                   rsp + 5, body_len, &plain_len);
  response.data = plain;
  response.length = plain_len;
  if (plain == NULL)
    {
      fpi_ssm_mark_failed (ctx->ssm,
          g_error_new (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "%s: failed to decrypt TLS app_data", ctx->label));
      return;
    }

  fp_dbg ("%s: got %zu B plaintext response", ctx->label, plain_len);

  if (ctx->any_status && plain_len < 2)
    {
      fpi_ssm_mark_failed (ctx->ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
          "%s: response is shorter than its status", ctx->label));
      return;
    }
  if (!ctx->any_status &&
      !validity_validate_status (ctx->label, plain, plain_len,
                                 ctx->allow_nothing_to_commit, &status_error))
    {
      fpi_ssm_mark_failed (ctx->ssm, status_error);
      return;
    }

  if (ctx->cb != NULL)
    ctx->cb (device, ctx->ssm, plain, plain_len);
  else
    fpi_ssm_next_state (ctx->ssm);
}

static void
validity_async_send_cb (FpiUsbTransfer *transfer,
                        FpDevice       *device,
                        gpointer        userdata,
                        GError         *error)
{
  ValidityExchangeCtx *ctx = userdata;
  FpiUsbTransfer *recv;

  if (error)
    {
      fpi_ssm_mark_failed (ctx->ssm, error);
      g_free (ctx);
      return;
    }

  if (transfer->actual_length != transfer->length)
    {
      fpi_ssm_mark_failed (ctx->ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                                                        "native TLS send extent refusal"));
      g_free (ctx);
      return;
    }
  recv = fpi_usb_transfer_new (device);
  fpi_usb_transfer_fill_bulk (recv, VALIDITY_EP_CMD_IN, VALIDITY_MAX_RECV_LEN);
  fpi_usb_transfer_submit (recv, VALIDITY_USB_RECV_TIMEOUT, NULL, validity_async_recv_cb, ctx);
}

/* Submit one encrypted round-trip: encrypt plain, USB OUT, USB IN, decrypt.
 * The round-trip is atomic: it ignores cancellation (each transfer is bounded
 * by its USB timeout), so a reply is never left unread for the next command
 * to receive. Callers honour cancellation before starting one, at state entry.
 * If cb is NULL: on success, advance ssm to next state (after the
 * 2-byte status word check); on error, mark ssm failed.
 * If cb is non-NULL: invoke cb with the decrypted plaintext; cb owns the
 * SSM state transition. */
static void
validity_ssm_exchange_full (FpiSsm              *ssm,
                            FpDevice            *device,
                            const gchar         *label,
                            const guint8        *plain,
                            gsize                plain_len,
                            ValidityAsyncRecvCb  cb,
                            gboolean             any_status)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  ValidityExchangeCtx *ctx;
  FpiUsbTransfer *send;
  guint8 *record;
  gsize record_len = 0;

  if (!self->session.cipher_active)
    {
      fpi_ssm_mark_failed (ssm,
          g_error_new_literal (G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED,
                               "TLS app_data requested before cipher activation"));
      return;
    }

  record = validity_encrypt_record (&self->session,
                                    VALIDITY_CT_APPLICATION_DATA,
                                    plain, plain_len, &record_len);
  if (record == NULL)
    {
      fpi_ssm_mark_failed (ssm,
          g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED,
                               "validity_encrypt_record(app_data) failed"));
      return;
    }

  fp_dbg ("%s: send %zu B plaintext opcode 0x%02x",
          label, plain_len, plain_len > 0 ? plain[0] : 0xff);

  ctx = g_new (ValidityExchangeCtx, 1);
  ctx->ssm          = ssm;
  ctx->cb           = cb;
  ctx->label        = label;
  ctx->allow_nothing_to_commit =
      plain_len > 0 && plain[0] == VALIDITY_OP_ENROLL_SESSION;
  ctx->any_status = any_status;

  send = fpi_usb_transfer_new (device);
  fpi_usb_transfer_fill_bulk_full (send, VALIDITY_EP_CMD_OUT,
                                   record, record_len, g_free);
  fpi_usb_transfer_submit (send, VALIDITY_USB_SEND_TIMEOUT, NULL, validity_async_send_cb, ctx);
}

static void
validity_ssm_exchange (FpiSsm              *ssm,
                       FpDevice            *device,
                       const gchar         *label,
                       const guint8        *plain,
                       gsize                plain_len,
                       ValidityAsyncRecvCb  cb)
{
  validity_ssm_exchange_full (ssm, device, label, plain, plain_len, cb, FALSE);
}

static void
validity_rom_info_response_cb (FpDevice     *device,
                               FpiSsm       *ssm,
                               const guint8 *plain,
                               gsize         plain_len)
{
  ValidityRomInfo rom_info;
  GError *error = NULL;

  (void) device;

  if (!validity_parse_rom_info_response (&rom_info,
                                         plain, plain_len, &error))
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  if (!validity_rom_info_is_supported_capture_family (&rom_info))
    {
      fpi_ssm_mark_failed (ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                                                   "unsupported calibration ROM family"));
      return;
    }

  fpi_ssm_next_state (ssm);
}

static void
validity_sensor_info_response_cb (FpDevice     *device,
                                  FpiSsm       *ssm,
                                  const guint8 *plain,
                                  gsize         plain_len)
{
  guint16 sensor_minor;
  guint16 sensor_major;

  (void) device;

  if (plain_len < 10 || plain[0] != 0 || plain[1] != 0)
    {
      fpi_ssm_mark_failed (ssm,
          g_error_new (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "sensor-info response has invalid shape/status (%zu B)",
                       plain_len));
      return;
    }

  sensor_minor = (guint16) plain[6] | ((guint16) plain[7] << 8);
  sensor_major = (guint16) plain[8] | ((guint16) plain[9] << 8);
  fp_info ("sensor info: major=0x%04x minor=0x%04x",
           sensor_major, sensor_minor);
  fpi_ssm_next_state (ssm);
}

/* --- Native calibration preparation: called by the prepared native OPEN parent. --- */
typedef enum {
  CAL_S_CLEANUP_1, CAL_S_MSG4_1, CAL_S_5B_1, CAL_S_ROM,
  CAL_S_MSG2, CAL_S_SENSOR, CAL_S_RECORDS, CAL_S_CLEANUP_2,
  CAL_S_MSG4_2, CAL_S_5B_2, CAL_S_HOSTPART, CAL_S_INITIAL_COMMAND,
  CAL_S_INITIAL_RAW, CAL_S_LATER_COMMAND, CAL_S_BASELINE_RAW,
  CAL_S_RELEASE, CAL_NUM_STATES,
} ValidityCalibrationPrepState;

typedef struct {
  ValidityCaptureResources resources;
  guint8 template[1688], static_data[56];
  ValidityCalibrationRecords records;
  ValidityCalibrationState *initial, *complete;
  GCancellable *cancellable;
  gboolean baseline_success;
} ValidityCalibrationOperation;

static void
validity_calibration_operation_free (gpointer data)
{
  ValidityCalibrationOperation *operation = data;
  validity_calibration_state_free (operation->initial);
  validity_calibration_state_free (operation->complete);
  g_clear_object (&operation->cancellable);
  OPENSSL_cleanse (operation, sizeof (*operation));
  g_free (operation);
}

static gboolean
validity_calibration_geometry_validate (FpDevice *device, GError **error)
{
  GUsbDevice *usb = fpi_device_get_usb_device (device);
  g_autoptr(GPtrArray) interfaces = NULL;

  if (usb == NULL || g_usb_device_get_vid (usb) != 0x06cb ||
      g_usb_device_get_pid (usb) != 0x0088 ||
      g_usb_device_get_device_class (usb) != 0xff ||
      g_usb_device_get_device_subclass (usb) != 0x10 ||
      g_usb_device_get_device_protocol (usb) != 0xff)
    goto unsupported;
  interfaces = g_usb_device_get_interfaces (usb, error);
  if (interfaces == NULL)
    return FALSE;
  for (guint i = 0; i < interfaces->len; i++)
    {
      GUsbInterface *interface = g_ptr_array_index (interfaces, i);
      g_autoptr(GPtrArray) endpoints = NULL;
      if (g_usb_interface_get_number (interface) != 0 ||
          g_usb_interface_get_alternate (interface) != 0)
        continue;
      endpoints = g_usb_interface_get_endpoints (interface);
      if (endpoints == NULL || endpoints->len < 3)
        goto unsupported;
      for (guint j = 0; j < 3; j++)
        {
          const guint8 addresses[] = {0x01, 0x81, 0x82};
          GUsbEndpoint *endpoint = g_ptr_array_index (endpoints, j);
          /* GUsb kind is bDescriptorType; bmAttributes is not exposed here. */
          if (g_usb_endpoint_get_address (endpoint) != addresses[j] ||
              g_usb_endpoint_get_kind (endpoint) != 5 ||
              g_usb_endpoint_get_maximum_packet_size (endpoint) != 64)
            goto unsupported;
        }
      return TRUE;
    }
unsupported:
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                       "unsupported calibration USB geometry");
  return FALSE;
}

static void
validity_calibration_response_cb (FpDevice *device, FpiSsm *ssm,
                                  const guint8 *plain, gsize length)
{
  ValidityCalibrationOperation *operation = fpi_ssm_get_data (ssm);
  GError *error = NULL;
  (void) device;
  if (fpi_ssm_get_cur_state (ssm) == CAL_S_RECORDS)
    {
      if (!validity_calibration_response_decode (plain, length, &operation->records,
                                                  NULL, &error))
        goto failed;
      if (!operation->records.has_s68 || !operation->records.has_reference)
        {
          error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                                      "selected calibration records are absent");
          goto failed;
        }
    }
  else if (!validity_calibration_ack_validate (plain, length, &error))
    goto failed;
  fpi_ssm_next_state (ssm);
  return;
failed:
  fpi_ssm_mark_failed (ssm, error);
}

static void
validity_calibration_raw_cb (FpiUsbTransfer *transfer, FpDevice *device,
                             gpointer data, GError *error)
{
  FpiSsm *ssm = data;
  ValidityCalibrationOperation *operation = fpi_ssm_get_data (ssm);
  ValidityCalibrationStatus status = VALIDITY_CALIBRATION_TRANSFER_UNSUPPORTED;
  (void) device;
  if (error == NULL && g_cancellable_is_cancelled (operation->cancellable))
    error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                "calibration raw read cancelled");
  if (error == NULL && transfer->length == VALIDITY_CALIBRATION_TRANSFER_LENGTH &&
      transfer->actual_length == VALIDITY_CALIBRATION_TRANSFER_LENGTH)
    {
      ValidityCalibrationTransfer raw = {
        transfer->buffer, transfer->length, transfer->length, transfer->actual_length
      };
      if (fpi_ssm_get_cur_state (ssm) == CAL_S_INITIAL_RAW)
        status = validity_calibration_initial (&operation->records, &raw,
                                                 &operation->initial, NULL);
      else
        {
          status = validity_calibration_baseline (operation->initial, &raw,
                                                   &operation->complete, NULL);
          operation->baseline_success = status == VALIDITY_CALIBRATION_OK;
        }
    }
  /* The library releases the submitted transfer after this callback returns. */
  OPENSSL_cleanse (transfer->buffer, transfer->length);
  if (error == NULL && status != VALIDITY_CALIBRATION_OK)
    error = g_error_new (G_IO_ERROR,
        status == VALIDITY_CALIBRATION_ALLOCATION_FAILURE ? G_IO_ERROR_NO_SPACE : G_IO_ERROR_INVALID_DATA,
        "calibration stage refused (%u)", status);
  if (error != NULL)
    fpi_ssm_mark_failed (ssm, error);
  else
    fpi_ssm_next_state (ssm);
}

static void
validity_calibration_prep_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  ValidityCalibrationOperation *operation = fpi_ssm_get_data (ssm);
  ValidityCalibrationPrepState state = fpi_ssm_get_cur_state (ssm);
  GError *error = NULL;
  g_autofree guint8 *command = NULL;
  gsize length = 1;
  guint8 opcode = 0, request[VALIDITY_CALIBRATION_REQUEST_LENGTH];
  ValidityAsyncRecvCb callback = NULL;

  if (state == CAL_S_RELEASE)
    {
      if (fpi_ssm_get_error (ssm) == NULL)
        {
          if (g_cancellable_is_cancelled (operation->cancellable))
            error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                        "calibration preparation cancelled");
          else if (operation->baseline_success && operation->complete != NULL)
            self->calibration_state = g_steal_pointer (&operation->complete);
          else
            error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED,
                                        "calibration preparation incomplete");
        }
      self->calibration_ssm = NULL;
      /* Completion may synchronously destroy the parent or finish OPEN. */
      fpi_ssm_set_data (ssm, NULL, NULL);
      if (error != NULL)
        fpi_ssm_mark_failed (ssm, error);
      else
        fpi_ssm_next_state (ssm);
      return;
    }
  if (g_cancellable_is_cancelled (operation->cancellable))
    {
      fpi_ssm_mark_failed (ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                                   "calibration preparation cancelled"));
      return;
    }
  switch (state)
    {
    case CAL_S_CLEANUP_1: case CAL_S_CLEANUP_2:
      opcode = VALIDITY_OP_ENROLL_SESSION;
      break;
    case CAL_S_MSG4_1: case CAL_S_MSG4_2:
      command = validity_wrap_wire_frame (VALIDITY_OP_INIT_MSG4,
          validity_init_msg4_payload, VALIDITY_INIT_MSG4_PAYLOAD_LEN, &length);
      break;
    case CAL_S_5B_1: case CAL_S_5B_2:
      opcode = VALIDITY_OP_UNKNOWN_5B;
      break;
    case CAL_S_ROM:
      opcode = VALIDITY_OP_INIT_MSG1;
      callback = validity_rom_info_response_cb;
      break;
    case CAL_S_MSG2:
      opcode = VALIDITY_OP_INIT_MSG2;
      break;
    case CAL_S_SENSOR:
      opcode = VALIDITY_OP_UNKNOWN_75;
      callback = validity_sensor_info_response_cb;
      break;
    case CAL_S_RECORDS:
      validity_calibration_request_encode (request);
      callback = validity_calibration_response_cb;
      break;
    case CAL_S_HOSTPART:
      command = validity_wrap_wire_frame (VALIDITY_OP_INIT_MSG4,
          validity_enroll_hostpart_blob, VALIDITY_ENROLL_HOSTPART_BLOB_LEN, &length);
      break;
    case CAL_S_INITIAL_COMMAND: case CAL_S_LATER_COMMAND:
      {
        ValidityCaptureSpan s68 = {operation->records.s68, 56}, s80 = {NULL, 0};
        if (state == CAL_S_LATER_COMMAND)
          {
            ValidityCalibrationView view;
            validity_calibration_state_view (operation->initial, &view);
            s68 = (ValidityCaptureSpan) {view.s68, 56};
            s80 = (ValidityCaptureSpan) {view.s80, 8512};
          }
        command = validity_capture_build_calibration_rom33 (operation->resources.template,
            operation->resources.static_data, s68, s80, &length, &error);
        callback = validity_calibration_response_cb;
      }
      break;
    case CAL_S_INITIAL_RAW: case CAL_S_BASELINE_RAW:
      {
        guint8 *raw = g_try_malloc0 (VALIDITY_CALIBRATION_TRANSFER_LENGTH);
        FpiUsbTransfer *transfer;
        if (raw == NULL)
          {
            fpi_ssm_mark_failed (ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_NO_SPACE,
                                                         "unable to allocate calibration transfer"));
            return;
          }
        transfer = fpi_usb_transfer_new (device);
        fpi_usb_transfer_fill_bulk_full (transfer, VALIDITY_EP_BULK_IN_ALT, raw,
                                         VALIDITY_CALIBRATION_TRANSFER_LENGTH, g_free);
        fpi_usb_transfer_submit (transfer, VALIDITY_USB_RECV_TIMEOUT,
                                 operation->cancellable, validity_calibration_raw_cb, ssm);
        return;
      }
    case CAL_S_RELEASE: case CAL_NUM_STATES:
    default:
      g_assert_not_reached ();
    }
  if (error != NULL)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }
  validity_ssm_exchange (ssm, device, "calibration-preparation",
      state == CAL_S_RECORDS ? request : command != NULL ? command : &opcode,
      state == CAL_S_RECORDS ? sizeof (request) : length,
      callback);
  if (command != NULL)
    OPENSSL_cleanse (command, length);
}

gboolean
validity_start_calibration_preparation (FpiSsm *parent,
                                        const ValidityCaptureResources *resources,
                                        GError **error)
{
  FpDevice *device;
  FpiDeviceValidity0088 *self;
  ValidityCalibrationOperation *operation;
  FpiSsm *child;
  if (parent == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "calibration preparation parent is required");
      return FALSE;
    }
  device = fpi_ssm_get_device (parent);
  if (!FPI_IS_DEVICE_VALIDITY_0088 (device))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "calibration preparation requires a Validity device");
      return FALSE;
    }
  self = FPI_DEVICE_VALIDITY_0088 (device);
  if (!validity_action_makes_session (fpi_device_get_current_action (device)) ||
      self->phase != VALIDITY_PHASE_APP_DATA || !self->session.cipher_active)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED,
                           "calibration preparation requires a session being made, with established TLS");
      return FALSE;
    }
  if (self->calibration_ssm != NULL || self->calibration_state != NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_BUSY,
                           "calibration preparation is already active or complete");
      return FALSE;
    }
  if (fpi_device_action_is_cancelled (device))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                           "calibration preparation cancelled before start");
      return FALSE;
    }
  if (!validity_capture_resources_validate_rom33 (resources, error) ||
      !validity_calibration_geometry_validate (device, error))
    return FALSE;
  operation = g_try_new0 (ValidityCalibrationOperation, 1);
  if (operation == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NO_SPACE,
                           "unable to allocate calibration preparation");
      return FALSE;
    }
  operation->resources = *resources;
  memcpy (operation->template, resources->template.data, 1688);
  memcpy (operation->static_data, resources->static_data.data, 56);
  operation->resources.template.data = operation->template;
  operation->resources.static_data.data = operation->static_data;
  operation->cancellable = g_object_ref (fpi_device_get_cancellable (device));
  child = fpi_ssm_new_full (device, validity_calibration_prep_run_state,
                           CAL_NUM_STATES, CAL_S_RELEASE, "calibration-preparation");
  fpi_ssm_set_data (child, operation, validity_calibration_operation_free);
  self->calibration_ssm = child;
  fpi_ssm_start_subsm (parent, child);
  return TRUE;
}

/* --- Session OPEN: cached admission and explicitly prepared capture inputs. --- */
static const guint8 native_plain_opcodes[] = {0x06, 0x5b, 0x01, 0x19, 0x1a};
enum { NATIVE_ADMIT, NATIVE_PLAIN_FIRST, NATIVE_PLAIN_LAST = NATIVE_PLAIN_FIRST + 9,
       NATIVE_TLS, NATIVE_CALIBRATION, NATIVE_READY, NATIVE_RELEASE, NATIVE_NUM_STATES };

static void
validity_native_context_free (gpointer data)
{
  ValidityNativeOpen *context = data;
  g_assert (context->parent == NULL && context->tls_child == NULL);
  validity_pairing_snapshot_free (context->snapshot);
  OPENSSL_cleanse (context, sizeof (*context));
  g_free (context);
}

static ValidityNativeOpen *
validity_native_context_new (const ValidityCaptureResources *resources, GError **error)
{
  if (!validity_capture_resources_validate_rom33 (resources, error))
    return NULL;

  ValidityNativeOpen *context = g_new0 (ValidityNativeOpen, 1);
  context->prepared = TRUE;
  context->resources = *resources;
  memcpy (context->template, resources->template.data, sizeof context->template);
  memcpy (context->static_data, resources->static_data.data, sizeof context->static_data);
  context->resources.template.data = context->template;
  context->resources.static_data.data = context->static_data;
  return context;
}

gboolean
validity_prepare_native_open (FpDevice *device,
                                const ValidityCaptureResources *resources,
                                ValidityPairingSnapshot **snapshot, GError **error)
{
  if (!FPI_IS_DEVICE_VALIDITY_0088 (device) || snapshot == NULL || *snapshot == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "native OPEN requires a device and owned snapshot");
      return FALSE;
    }
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  if (self->native_open != NULL || self->native_claimed || self->native_cleanup_failed ||
      fp_device_is_open (device) || fpi_device_get_current_action (device) != FPI_DEVICE_ACTION_NONE ||
      self->acquisition_ssm != NULL || self->calibration_ssm != NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_BUSY,
                           "native OPEN is occupied or cleanup is unresolved");
      return FALSE;
    }
  ValidityNativeOpen *context = validity_native_context_new (resources, error);
  if (context == NULL)
    return FALSE;
  context->snapshot = g_steal_pointer (snapshot);
  self->native_open = context;
  return TRUE;
}

static const gchar validity_capture_template_sha256[] =
  "75041968345339aebaaf6c5e067fe9062fb55f1f3c03ce70e7ef3bca870609d1";

static ValidityNativeOpen *
validity_native_context_load_template (const gchar *path, GError **error)
{
  guint8 template[1689], static_data[56];
  gsize used = 0;
  struct stat info;

  if (!g_path_is_absolute (path))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "capture template selector requires an absolute path");
      return NULL;
    }

  /* Nonblocking open allows fstat to reject a FIFO without waiting for a writer. */
  int fd = open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0)
    {
      int err = errno;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (err),
                   "cannot open capture template: %s", g_strerror (err));
      return NULL;
    }

  gboolean readable = fstat (fd, &info) == 0 && S_ISREG (info.st_mode);
  while (readable && used < sizeof template)
    {
      ssize_t count = read (fd, template + used, sizeof template - used);
      if (count < 0 && errno == EINTR)
        continue;
      if (count < 0)
        readable = FALSE;
      if (count <= 0)
        break;
      used += count;
    }
  if (close (fd) != 0 || !readable || used != sizeof template - 1)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "capture template requires a readable 1688-byte regular file");
      return NULL;
    }

  g_autofree gchar *sha256 = g_compute_checksum_for_data (G_CHECKSUM_SHA256, template, used);
  if (g_strcmp0 (sha256, validity_capture_template_sha256) != 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "capture template identity mismatch");
      return NULL;
    }

  for (guint i = 0; i < sizeof static_data; i++)
    static_data[i] = 12 + i;
  const ValidityCaptureResources resources = {
    .template = {template, used}, .static_data = {static_data, sizeof static_data},
    .word0e = 333, .word9c = 0, .threshold0 = 400, .threshold1 = 380,
    .byte3 = 50, .byte4 = 100
  };
  return validity_native_context_new (&resources, error);
}

/* Keep the original domain/code while adding every failed cleanup operation. */
static void
validity_native_cleanup_error (GError **primary, GError *cleanup, const gchar *step)
{
  if (cleanup == NULL)
    cleanup = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "cleanup failed without detail");
  g_prefix_error (&cleanup, "native %s: ", step);
  if (*primary == NULL)
    *primary = cleanup;
  else
    {
      g_prefix_error (primary, "%s; ", cleanup->message);
      g_error_free (cleanup);
    }
}

static GError *
validity_native_release_claim (FpDevice *device, GError *primary)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  GError *cleanup = NULL;
  if (self->native_claimed)
    {
      if (g_usb_device_release_interface (fpi_device_get_usb_device (device), 0, 0, &cleanup))
        self->native_claimed = FALSE;
      else
        {
          self->native_cleanup_failed = TRUE;
          validity_native_cleanup_error (&primary, cleanup, "interface release");
        }
    }
  return primary;
}

static void
validity_native_discard (FpiDeviceValidity0088 *self)
{
  g_clear_pointer (&self->calibration_state, validity_calibration_state_free);
  validity_session_clear (&self->session);
  self->phase = VALIDITY_PHASE_PLAINTEXT_INIT;
  g_clear_pointer (&self->native_open, validity_native_context_free);
}

static void
validity_native_open_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  (void) ssm;
  if (self->native_open != NULL)
    {
      g_assert (self->native_open->parent == NULL && self->native_open->tls_child == NULL &&
                self->calibration_ssm == NULL);
    }
  if (error != NULL)
    {
      GError *cleanup = NULL;
      error = validity_native_release_claim (device, error);
      if (g_usb_device_close (fpi_device_get_usb_device (device), &cleanup))
        {
          self->native_claimed = FALSE; /* A closed handle cannot retain a claim. */
        }
      else
        {
          self->native_cleanup_failed = TRUE;
          validity_native_cleanup_error (&error, cleanup, "handle close");
        }
      validity_native_discard (self);
    }
  fpi_device_open_complete (device, error);
}

/* Microseconds the machine has spent asleep: only CLOCK_BOOTTIME counts them.
 * libfprint does not tell a driver about a sleep while no action runs. */
static gint64
validity_sleep_clock (void)
{
  struct timespec running, boot;
  clock_gettime (CLOCK_MONOTONIC, &running);
  clock_gettime (CLOCK_BOOTTIME, &boot);
  return (boot.tv_sec - running.tv_sec) * G_USEC_PER_SEC + (boot.tv_nsec - running.tv_nsec) / 1000;
}

gboolean
validity_session_slept (const ValidityNativeOpen *open)
{
  /* The margin covers a delay between the two clock reads; exceeding it
   * without a sleep only costs a new session. */
  return validity_sleep_clock () - open->sleep_clock > G_USEC_PER_SEC / 10;
}

gboolean
validity_transfer_failed (const GError *error)
{
  return error != NULL && error->domain == G_USB_DEVICE_ERROR &&
         error->code != G_USB_DEVICE_ERROR_TIMED_OUT && error->code != G_USB_DEVICE_ERROR_CANCELLED;
}

static void
validity_native_plain_cb (FpiUsbTransfer *transfer, FpDevice *device,
                          gpointer data, GError *error)
{
  FpiSsm *ssm = data;
  guint index = fpi_ssm_get_cur_state (ssm) - NATIVE_PLAIN_FIRST;
  gboolean sending = index % 2 == 0;
  if (error == NULL && fpi_device_action_is_cancelled (device))
    error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "native plaintext setup cancelled");
  if (error == NULL && (transfer->actual_length <= 0 || transfer->actual_length > transfer->length ||
                        (sending && transfer->actual_length != transfer->length)))
    error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "native plaintext transfer extent refused");
  if (error == NULL && !sending)
    {
      guint8 opcode = native_plain_opcodes[index / 2];
      if (!validity_require_success_status (opcode, transfer->buffer, transfer->actual_length, &error))
        goto failed;
      if (opcode == 0x01)
        {
          ValidityRomInfo rom_info;
          if (!validity_parse_rom_info_response (&rom_info, transfer->buffer,
                                                 transfer->actual_length, &error))
            goto failed;
          if (!validity_rom_info_is_supported_capture_family (&rom_info))
            error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED, "unsupported native OPEN ROM");
        }
    }
failed:
  if (error) fpi_ssm_mark_failed (ssm, error);
  else fpi_ssm_next_state (ssm);
}

static void
validity_native_open_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  ValidityNativeOpen *context = self->native_open;
  int state = fpi_ssm_get_cur_state (ssm);
  GError *error = NULL;
  if (state == NATIVE_RELEASE)
    {
      if (context != NULL)
        {
          context->parent = NULL;
          context->session_stale = fpi_ssm_get_error (ssm) != NULL;
        }
      fpi_ssm_next_state (ssm);
      return;
    }
  if (fpi_device_action_is_cancelled (device))
    {
      fpi_ssm_mark_failed (ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "native OPEN cancelled"));
      return;
    }
  switch (state)
    {
    case NATIVE_ADMIT:
      if (context == NULL)
        error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED, "native OPEN inputs are not prepared");
      else if (self->native_cleanup_failed || self->native_claimed)
        error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_BUSY, "session cleanup is unresolved");
      else if ((context->prepared && !validity_capture_resources_validate_rom33 (&context->resources, &error)) ||
               !validity_calibration_geometry_validate (device, &error) ||
               !g_usb_device_reset (fpi_device_get_usb_device (device), &error))
        break;
      else if (fpi_device_action_is_cancelled (device))
        error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "native OPEN cancelled after reset");
      else if (!g_usb_device_claim_interface (fpi_device_get_usb_device (device), 0, 0, &error))
        break;
      else
        {
          self->native_claimed = TRUE;
          context->sleep_clock = validity_sleep_clock ();
        }
      if (error == NULL)
        fpi_ssm_next_state (ssm);
      break;
    case NATIVE_TLS:
      if (context->bounded_init)
        {
          error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED,
              "bounded reordered plaintext initialization completed; full open intentionally stopped");
          break;
        }
      self->phase = VALIDITY_PHASE_TLS_HANDSHAKE;
      if (!validity_start_strict_tls_handshake (ssm, context->snapshot, &self->session,
                                               &context->tls_child, &error))
        break;
      return; /* Child may already have synchronously completed the parent. */
    case NATIVE_CALIBRATION:
      self->phase = VALIDITY_PHASE_APP_DATA;
      if (!context->prepared)
        {
          fpi_ssm_next_state (ssm);
          return;
        }
      if (!validity_start_calibration_preparation (ssm, &context->resources, &error))
        break;
      return;
    case NATIVE_READY:
      if ((context->prepared && self->calibration_state == NULL) || !self->session.cipher_active)
        error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "native OPEN has no complete baseline");
      else
        fpi_ssm_next_state (ssm);
      break;
    default:
      {
        g_autofree guint8 *packet = NULL;
        gsize length = 1;
        guint index = state - NATIVE_PLAIN_FIRST;
        gboolean sending = index % 2 == 0;
        if (sending)
          {
            guint8 opcode = native_plain_opcodes[index / 2];
            packet = index == 0 ? validity_wrap_wire_frame (opcode, validity_init_msg4_payload,
                VALIDITY_INIT_MSG4_PAYLOAD_LEN, &length) : g_memdup2 (&opcode, 1);
          }
        FpiUsbTransfer *transfer = fpi_usb_transfer_new (device);
        if (sending)
          fpi_usb_transfer_fill_bulk_full (transfer, VALIDITY_EP_CMD_OUT, g_steal_pointer (&packet), length, g_free);
        else
          fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_IN, VALIDITY_MAX_RECV_LEN);
        fpi_usb_transfer_submit (transfer, sending ? VALIDITY_USB_SEND_TIMEOUT : VALIDITY_USB_RECV_TIMEOUT,
                                 fpi_device_get_cancellable (device), validity_native_plain_cb, ssm);
        return;
      }
    }
  if (error != NULL)
    fpi_ssm_mark_failed (ssm, error);
}

/* The one sequence that makes a session: reset, claim, plaintext setup, TLS
 * and calibration. */
static FpiSsm *
validity_session_ssm (FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  validity_session_clear (&self->session);
  g_clear_pointer (&self->calibration_state, validity_calibration_state_free);
  self->phase = VALIDITY_PHASE_PLAINTEXT_INIT;
  FpiSsm *parent = fpi_ssm_new_full (device, validity_native_open_state,
                                   NATIVE_NUM_STATES, NATIVE_RELEASE, "native-open");
  if (self->native_open != NULL) self->native_open->parent = parent;
  return parent;
}

/* The reader starts over, so nothing it was told or did before counts. The
 * credentials, capture resources and last touch stay. On failure the session
 * stays stale; the handle and context stay for the action's client to close. */
void
validity_start_session_replacement (FpiSsm *parent)
{
  FpDevice *device = fpi_ssm_get_device (parent);
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  g_assert (self->acquisition_ssm == NULL && self->native_open->parent == NULL);
  self->native_open->session_stale = TRUE;
  self->native_open->capture_cached = FALSE;
  self->native_open->last_capture_us = self->native_open->light_until = 0;
  GError *error = validity_native_release_claim (device, NULL);
  if (error != NULL)
    fpi_ssm_mark_failed (parent, error);
  else
    fpi_ssm_start_subsm (parent, validity_session_ssm (device));
}

static void
validity_close (FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  GError *error = validity_native_release_claim (device, NULL);
  validity_native_discard (self);
  /* Public close completes handle cleanup after these driver-owned resources. */
  fpi_device_close_complete (device, error);
}

typedef struct { FpiSsm *ssm; ValidityLight light; void (*next) (FpiSsm *); } ValidityLightOperation;

static void
validity_light_reply (FpDevice *device, FpiSsm *ssm, const guint8 *plain, gsize size)
{
  (void) device; (void) plain; (void) size;
  fpi_ssm_mark_completed (ssm);
}

static void
validity_light_state (FpiSsm *ssm, FpDevice *device)
{
  ValidityLightOperation *operation = fpi_ssm_get_data (ssm);
  gsize length;
  g_autofree guint8 *command = validity_build_light_command (operation->light, &length);
  validity_ssm_exchange_full (ssm, device, "light", command, length, validity_light_reply, TRUE);
}

static void
validity_light_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  ValidityLightOperation *operation = fpi_ssm_get_data (ssm);
  ValidityNativeOpen *open = FPI_DEVICE_VALIDITY_0088 (device)->native_open;
  if (error != NULL)
    {
      fp_dbg ("light not set: %s", error->message);
      open->session_stale = TRUE;
      if (validity_transfer_failed (error))
        {
          fpi_ssm_mark_failed (operation->ssm, error);
          return;
        }
      g_error_free (error);
    }
  else if (operation->light == VALIDITY_LIGHT_REFUSED)
    open->light_until = g_get_monotonic_time () + VALIDITY_LIGHT_REFUSED_MS * G_TIME_SPAN_MILLISECOND;
  operation->next (operation->ssm);
}

void
validity_start_light (FpiSsm *ssm, ValidityLight light, void (*next) (FpiSsm *))
{
  FpDevice *device = fpi_ssm_get_device (ssm);
  if (FPI_DEVICE_VALIDITY_0088 (device)->native_open->session_stale)
    {
      next (ssm);
      return;
    }
  ValidityLightOperation *operation = g_new (ValidityLightOperation, 1);
  *operation = (ValidityLightOperation) { ssm, light, next };
  FpiSsm *child = fpi_ssm_new (device, validity_light_state, 1);
  fpi_ssm_set_data (child, operation, g_free);
  fpi_ssm_start (child, validity_light_done);
}

static void validity_start_native_session_prep (FpiSsm *parent);

/* --- One native acquisition and extraction; no print or match policy. --- */
typedef struct {
  guint8 pixels[VALIDITY_FRAME_LEN];
  ValidityFeatureExtractStatus status;
  ValidityFeatureExtractResult *result;
} ValidityExtractionWork;

typedef struct {
  FpiDeviceAction action;
  ValidityNativeOpen *open; /* Borrowed same-session identity. */
  ValidityFeatureExtractResult **destination, *result;
  ValidityExtractionWork *pixels;
  GCancellable *cancellable;
  GCancellable *wait; /* ends a wait for the finger: cancelled with the action, or for a sleep */
  gulong wait_chain;
  ValidityAcquisitionOutcome *outcome;
  gint64 wait_start, finish_until, read_until;
  gint64 loop_deadline; /* verify/identify: 2 s from first contact; 0 = none */
  gboolean finger_seen, worker_pending;
  ValidityAcquisitionOutcome ended; /* IMAGE until the capture ends without one */
  gboolean armed; /* a capture or finger-up program runs on the reader */
  guint finish_step, finger_up_step, finger_up_polls; /* finger_up_step: FINGER_UP_DONE when none is due */
  GError *failure; /* a device failure, reported after the reboot command */
} ValidityAcquisition;

/* A capture the reader ends without an image (03 xx 07: the finger left
 * before the image was taken) is still unfinished on the reader: a capture
 * program sent over it took the reader off the bus three times out of three,
 * and a 2 s silent wait did not help (2026-12-15). Windows finishes it (study
 * RECONCILED §2.7): a zero-length 0x51, then by its status a read (0, 7), a
 * repeat for up to 2 s (1, 2, 6) or a stop (4); any other status is a device
 * failure. This driver then always sends the stop pair, which the reader
 * model shows is safe whatever the 0x51 reply turns out to be
 * (tests/validity-test-reader.h). Only then is the outcome no image. */
#define VALIDITY_NO_IMAGE_FINISH_US (2000 * G_TIME_SPAN_MILLISECOND)
/* Windows' capture loop (RECONCILED §2.2, §2.8): the wait for a finger has no
 * deadline; from the first contact or progress status a verify or identify
 * capture has 2000 ms to produce an image, after which Windows sends the stop
 * pair and re-arms within the same request. Enrollment has no deadline. A
 * reason-5 status removes the deadline. */
#define VALIDITY_CAPTURE_LOOP_US (2000 * G_TIME_SPAN_MILLISECOND)
/* The one sequence that ends a program on the reader: probe (no-image
 * ending), read, the stop pair, or the reboot every unexpected capture error
 * gets (Windows: `05 02 00` and a device failure, RECONCILED §2.10). Once a
 * stop or the reboot is under way it runs to its end, cancelled or not. It
 * ends the acquisition, or after a finger-up wait goes on to the capture. */
enum { FINISH_PROBE, FINISH_READ, FINISH_STOP, FINISH_STOP_END, FINISH_REBOOT, FINISH_DONE };
/* Windows' finger-up wait (RECONCILED §2.5): before a verify or identify
 * capture within 350 ms of the last one, a control-0x13 program, then up to
 * four finger-state polls about 100 ms apart. A finger present: wait (no
 * deadline) for the program to report, read and drop it. No finger: stop.
 * This driver stops after the read too, which the reader answers harmlessly.
 * One pass, as Windows: on this reader the program ends (reason 5, then 6)
 * with the finger still down, and a further pass no longer sees the resting
 * finger (live, 2026-12-15). The read and the stop are the finish sequence. */
#define VALIDITY_FINGER_UP_WINDOW_US (350 * G_TIME_SPAN_MILLISECOND)
#define VALIDITY_FINGER_UP_POLLS 4
#define VALIDITY_FINGER_UP_POLL_MS 100
enum { FINGER_UP_PROGRAM, FINGER_UP_POLL, FINGER_UP_WAIT, FINGER_UP_DONE };
enum { ACQUIRE_FINGER_UP, ACQUIRE_PREPARE, ACQUIRE_COMMAND, ACQUIRE_WAIT, ACQUIRE_IMAGE,
       ACQUIRE_WORKER, ACQUIRE_FINISH, ACQUIRE_RELEASE, ACQUIRE_NUM_STATES };

static void
validity_extraction_work_free (gpointer data)
{
  ValidityExtractionWork *work = data;
  validity_feature_extract_result_free (work->result);
  OPENSSL_cleanse (work, sizeof (*work));
  g_free (work);
}

static void
validity_acquisition_free (gpointer data)
{
  ValidityAcquisition *operation = data;
  g_assert (!operation->worker_pending);
  if (operation->pixels != NULL) validity_extraction_work_free (operation->pixels);
  validity_feature_extract_result_free (operation->result);
  g_clear_error (&operation->failure);
  g_cancellable_disconnect (operation->cancellable, operation->wait_chain);
  g_clear_object (&operation->wait);
  g_clear_object (&operation->cancellable);
  OPENSSL_cleanse (operation, sizeof (*operation));
  g_free (operation);
}

static gboolean
validity_acquisition_current (FpDevice *device, FpiSsm *ssm)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  return self->acquisition_ssm == ssm && self->native_open == operation->open &&
         fpi_device_get_current_action (device) == operation->action &&
         !g_cancellable_is_cancelled (operation->cancellable);
}

static void
validity_extract_worker (GTask *task, gpointer source, gpointer data, GCancellable *cancellable)
{
  ValidityExtractionWork *work = data;
  (void) source;
  (void) cancellable;
  work->status = validity_feature_extract (work->pixels, sizeof work->pixels,
      validity_feature_profile_get_resources (), &work->result);
  g_task_return_boolean (task, TRUE);
}

static void
validity_extract_done (GObject *source, GAsyncResult *result, gpointer data)
{
  FpiSsm *ssm = data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  GTask *task = G_TASK (result);
  ValidityExtractionWork *work = g_task_get_task_data (task);
  GError *error = NULL;
  (void) source;
  g_task_propagate_boolean (task, &error);
  operation->worker_pending = FALSE;
  if (error == NULL && (!validity_acquisition_current (device, ssm) || *operation->destination != NULL))
    error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "native extraction publication refused");
  if (error == NULL && (work->status != VALIDITY_FEATURE_EXTRACT_OK || work->result == NULL))
    error = g_error_new (G_IO_ERROR, G_IO_ERROR_FAILED, "native extraction refused (%u)", work->status);
  if (error == NULL) operation->result = g_steal_pointer (&work->result);
  /* Destroy immutable pixels and any rejected features before parent progress.
   * The task itself has no device/SSM ownership or destructor dependency. */
  g_task_set_task_data (task, NULL, NULL);
  if (error) fpi_ssm_mark_failed (ssm, error);
  else fpi_ssm_jump_to_state (ssm, ACQUIRE_RELEASE);
}

static void validity_acquisition_interrupt (FpiSsm *ssm, FpDevice *device);

static void validity_acquisition_reboot (FpiSsm *ssm, GError *failure);

static void validity_acquisition_finish (FpiSsm *ssm, guint step);

/* An interrupt wait ended early (or completed after that): re-enter the
 * state, whose entry finishes an armed capture first. */
static gboolean
validity_acquisition_wait_ended (FpDevice *device, FpiSsm *ssm, GError *error)
{
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  if (!g_cancellable_is_cancelled (operation->wait) ||
      (error != NULL && !g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED)))
    return FALSE;
  (void) device;
  if (error) g_error_free (error);
  fpi_ssm_jump_to_state (ssm, fpi_ssm_get_cur_state (ssm));
  return TRUE;
}

/* One reply of the finger-up wait: the program's acknowledgement or a poll. */
static void
validity_finger_up_reply (FpDevice *device, FpiSsm *ssm, const guint8 *plain, gsize size)
{
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  guint status = plain[0] | (plain[1] << 8);
  (void) device;
  fp_dbg ("native finger-up: step %u status %04x reply %" G_GSIZE_FORMAT " B state %02x",
          operation->finger_up_step, status, size, size == 7 ? plain[2] : 0xff);
  if (operation->finger_up_step == FINGER_UP_PROGRAM)
    {
      if (!validity_calibration_ack_validate (plain, size, NULL) || status != 0)
        {
          validity_acquisition_reboot (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
              "reader refused the finger-up program (status %04x)", status));
          return;
        }
      operation->armed = TRUE;
      operation->finger_up_step = FINGER_UP_POLL;
      fpi_ssm_jump_to_state_delayed (ssm, ACQUIRE_FINGER_UP, VALIDITY_FINGER_UP_POLL_MS);
      return;
    }
  if (status == 0 && size == 7 && (plain[2] == 2 || plain[2] == 3))
    operation->finger_up_step = FINGER_UP_WAIT;
  else if (status == 0 && ++operation->finger_up_polls < VALIDITY_FINGER_UP_POLLS)
    {
      fpi_ssm_jump_to_state_delayed (ssm, ACQUIRE_FINGER_UP, VALIDITY_FINGER_UP_POLL_MS);
      return;
    }
  else
    {
      validity_acquisition_finish (ssm, FINISH_STOP);
      return;
    }
  fpi_ssm_jump_to_state (ssm, ACQUIRE_FINGER_UP);
}

static void
validity_finger_up_event (FpiUsbTransfer *transfer, FpDevice *device, gpointer data, GError *error)
{
  FpiSsm *ssm = data;
  gssize n = error == NULL ? transfer->actual_length : 0;
  const guint8 *e = transfer->buffer;
  fp_dbg ("native finger-up event: length %" G_GSSIZE_FORMAT " %02x %02x %02x %02x %02x %s", n,
          n > 0 ? e[0] : 0, n > 1 ? e[1] : 0, n > 2 ? e[2] : 0, n > 3 ? e[3] : 0, n > 4 ? e[4] : 0,
          error ? error->message : "ok");
  if (validity_acquisition_wait_ended (device, ssm, error))
    return;
  if (error == NULL && (n <= 0 || n > transfer->length))
    error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "native finger-up event extent refused");
  if (error != NULL) { fpi_ssm_mark_failed (ssm, error); return; }
  /* Every program first raises the idle status `00` (live); here it is not
   * the inside-the-loop failure it would be in an ordinary capture. */
  if (e[0] == 0x00)
    {
      fpi_ssm_jump_to_state (ssm, ACQUIRE_FINGER_UP);
      return;
    }
  switch (validity_capture_event_classify (e, n, TRUE))
    {
    case VALIDITY_CAPTURE_EVENT_IMAGE_READY:
      validity_acquisition_finish (ssm, FINISH_READ);
      return;
    case VALIDITY_CAPTURE_EVENT_STOP: case VALIDITY_CAPTURE_EVENT_NO_IMAGE: case VALIDITY_CAPTURE_EVENT_TOO_FAST:
      validity_acquisition_finish (ssm, FINISH_STOP);
      return;
    case VALIDITY_CAPTURE_EVENT_DEVICE_FAILURE:
      validity_acquisition_reboot (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
          "reader reported state %02x during the finger-up wait", e[0]));
      return;
    case VALIDITY_CAPTURE_EVENT_WAIT: case VALIDITY_CAPTURE_EVENT_FINGER_DETECTED:
    case VALIDITY_CAPTURE_EVENT_STALE_IMAGE_READY: case VALIDITY_CAPTURE_EVENT_NO_TIMEOUT:
      break; /* keep waiting, with no deadline */
    }
  fpi_ssm_jump_to_state (ssm, ACQUIRE_FINGER_UP);
}

/* Run the finish sequence from `step`. */
static void
validity_acquisition_finish (FpiSsm *ssm, guint step)
{
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  operation->finish_step = step;
  fpi_ssm_jump_to_state (ssm, ACQUIRE_FINISH);
}

/* End a capture without an image: finish it on the reader from `step`. */
static void
validity_acquisition_end_capture (FpiSsm *ssm, guint step)
{
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  operation->ended = VALIDITY_ACQUISITION_NO_IMAGE;
  operation->finish_until = g_get_monotonic_time () + VALIDITY_NO_IMAGE_FINISH_US;
  validity_acquisition_finish (ssm, step);
}

/* Reboot the reader, then fail the acquisition with `failure`. */
static void
validity_acquisition_reboot (FpiSsm *ssm, GError *failure)
{
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  g_clear_error (&operation->failure);
  operation->failure = failure;
  validity_acquisition_finish (ssm, FINISH_REBOOT);
}

static void
validity_acquisition_event (FpiUsbTransfer *transfer, FpDevice *device, gpointer data, GError *error)
{
  FpiSsm *ssm = data;
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  /* Status words only (no image data): the event sequence is the evidence for
   * contact, release and capture-ending behaviour. */
  {
    const guint8 *e = transfer->buffer;
    gssize n = error == NULL ? transfer->actual_length : 0;
    fp_dbg ("native finger event: %+" G_GINT64_FORMAT " ms length %" G_GSSIZE_FORMAT " %02x %02x %02x %02x %02x %s",
            (g_get_monotonic_time () - operation->wait_start) / 1000, n,
            n > 0 ? e[0] : 0, n > 1 ? e[1] : 0, n > 2 ? e[2] : 0, n > 3 ? e[3] : 0, n > 4 ? e[4] : 0,
            error ? error->message : "ok");
  }
  if (validity_acquisition_wait_ended (device, ssm, error))
    return;
  if (error == NULL && (transfer->actual_length <= 0 || transfer->actual_length > transfer->length))
    error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "native finger event extent refused");
  if (error != NULL && operation->loop_deadline != 0 &&
      g_error_matches (error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT))
    {
      /* No image within the capture loop: stop and re-arm, as Windows does. */
      g_clear_error (&error);
      validity_acquisition_end_capture (ssm, FINISH_STOP);
      return;
    }
  if (error != NULL) { fpi_ssm_mark_failed (ssm, error); return; }
  ValidityCaptureEvent event = validity_capture_event_classify (transfer->buffer, transfer->actual_length,
                                                                operation->finger_seen);
  if (!operation->finger_seen && (event == VALIDITY_CAPTURE_EVENT_FINGER_DETECTED ||
                                  event == VALIDITY_CAPTURE_EVENT_NO_TIMEOUT))
    {
      operation->finger_seen = TRUE;
      fpi_device_report_finger_status (device, FP_FINGER_STATUS_PRESENT);
      if (operation->action != FPI_DEVICE_ACTION_ENROLL && event == VALIDITY_CAPTURE_EVENT_FINGER_DETECTED)
        operation->loop_deadline = g_get_monotonic_time () + VALIDITY_CAPTURE_LOOP_US;
    }
  switch (event)
    {
    case VALIDITY_CAPTURE_EVENT_NO_TIMEOUT:
      operation->loop_deadline = 0;
      break;
    case VALIDITY_CAPTURE_EVENT_IMAGE_READY:
      operation->read_until = operation->loop_deadline != 0 ? operation->loop_deadline :
                              g_get_monotonic_time () + VALIDITY_NO_IMAGE_FINISH_US;
      fpi_ssm_next_state (ssm);
      return;
    case VALIDITY_CAPTURE_EVENT_NO_IMAGE: case VALIDITY_CAPTURE_EVENT_TOO_FAST:
      /* Windows sends nothing after too-fast; this driver finishes it like a
       * no-image ending, which the reader answers harmlessly (`04` → 0412). */
      validity_acquisition_end_capture (ssm, FINISH_PROBE);
      return;
    case VALIDITY_CAPTURE_EVENT_STOP:
      validity_acquisition_end_capture (ssm, FINISH_STOP);
      return;
    case VALIDITY_CAPTURE_EVENT_DEVICE_FAILURE:
      validity_acquisition_reboot (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
          "reader reported state %02x inside the capture", transfer->buffer[0]));
      return;
    case VALIDITY_CAPTURE_EVENT_FINGER_DETECTED: case VALIDITY_CAPTURE_EVENT_STALE_IMAGE_READY:
    case VALIDITY_CAPTURE_EVENT_WAIT:
      break;
    }
  validity_acquisition_interrupt (ssm, device);
}

static void
validity_acquisition_interrupt (FpiSsm *ssm, FpDevice *device)
{
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  guint timeout = 0; /* no deadline: wait for a finger as long as the action lasts */
  if (operation->loop_deadline != 0)
    {
      gint64 remaining = operation->loop_deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        {
          validity_acquisition_end_capture (ssm, FINISH_STOP);
          return;
        }
      timeout = (remaining + 999) / 1000;
    }
  FpiUsbTransfer *transfer = fpi_usb_transfer_new (device);
  fpi_usb_transfer_fill_interrupt (transfer, VALIDITY_EP_INT_IN, 64);
  fpi_usb_transfer_submit (transfer, timeout, operation->wait,
                           validity_acquisition_event, ssm);
}

static void
validity_acquisition_image (FpDevice *device, FpiSsm *ssm, const guint8 *plain, gsize size)
{
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  GError *error = NULL;
  guint status = plain[0] | (plain[1] << 8);
  (void) device;
  /* Windows' image-read statuses (RECONCILED §2.6). */
  if (status != 0)
    {
      fp_dbg ("native image read: status %04x reply %" G_GSIZE_FORMAT " B", status, size);
      if (status == 1 || status == 2 || status == 5 || status == 6 || status == 7)
        {
          if (g_get_monotonic_time () < operation->read_until)
            fpi_ssm_jump_to_state (ssm, ACQUIRE_IMAGE);
          else
            validity_acquisition_end_capture (ssm, FINISH_STOP);
        }
      else if (status == 4)
        validity_acquisition_end_capture (ssm, FINISH_STOP);
      else
        validity_acquisition_reboot (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
            "reader refused the image read (status %04x)", status));
      return;
    }
  /* An accepted capture is complete on the reader: no stop (Windows). */
  operation->armed = FALSE;
  operation->pixels = g_new0 (ValidityExtractionWork, 1);
  if (!validity_frame_extract (plain, size, operation->pixels->pixels, &error))
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }
  /* Windows judges the image before matching and sends nothing more for a
   * refused one (study L6 §2.7, §5; L2 §4.2): a firmware-flagged bad image is
   * captured again with the sensitivity lowered, then the row-activity test
   * (reason 7), then the firmware's too-fast flag (reason 5). */
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  guint32 header = validity_frame_header_flags (plain);
  guint active = validity_frame_active_rows (operation->pixels->pixels);
  fp_dbg ("native image quality: %u of 28 rows active, header %08x, sensitivity %u", active, header, self->sensitivity);
  ValidityFrameFirmware firmware = validity_frame_firmware (header);
  if (firmware == VALIDITY_FRAME_FIRMWARE_BAD)
    {
      operation->ended = VALIDITY_ACQUISITION_NO_IMAGE;
      if (self->sensitivity >= 10)
        {
          self->sensitivity -= 10;
          fpi_ssm_jump_to_state (ssm, ACQUIRE_RELEASE);
        }
      else
        {
          /* Below 10 Windows waits a second, then starts again from 100. */
          self->sensitivity = 100;
          fpi_ssm_jump_to_state_delayed (ssm, ACQUIRE_RELEASE, 1000);
        }
      return;
    }
  if (active < VALIDITY_FRAME_ACTIVE_ROWS_MIN)
    operation->ended = VALIDITY_ACQUISITION_REFUSED_IMAGE;
  else if (firmware == VALIDITY_FRAME_FIRMWARE_TOO_FAST)
    operation->ended = VALIDITY_ACQUISITION_TOO_FAST_IMAGE;
  if (operation->ended != VALIDITY_ACQUISITION_IMAGE)
    fpi_ssm_jump_to_state (ssm, ACQUIRE_RELEASE);
  else
    fpi_ssm_next_state (ssm);
}

static void
validity_acquisition_ack (FpDevice *device, FpiSsm *ssm, const guint8 *plain, gsize size)
{
  GError *error = NULL;
  (void) device;
  /* Opcode02 has the same optional bounded auxiliary reply in ordinary and
   * calibration modes. The height56 acquisition does not consume its vector. */
  if (!validity_calibration_ack_validate (plain, size, &error))
    fpi_ssm_mark_failed (ssm, error);
  else
    {
      ((ValidityAcquisition *) fpi_ssm_get_data (ssm))->armed = TRUE;
      fpi_ssm_next_state (ssm);
    }
}

/* One reply of the finish sequence. Only the status and the length word are
 * kept; any image bytes are dropped unread. */
static void
validity_acquisition_finish_reply (FpDevice *device, FpiSsm *ssm, const guint8 *plain, gsize size)
{
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  guint status = plain[0] | (plain[1] << 8);
  (void) device;
  fp_dbg ("native finish: step %u status %04x reply %" G_GSIZE_FORMAT " B", operation->finish_step, status, size);
  switch (operation->finish_step)
    {
    case FINISH_PROBE:
      if (status == 0 || status == 7)
        operation->finish_step = FINISH_READ;
      else if (status == 1 || status == 2 || status == 6)
        operation->finish_step = g_get_monotonic_time () < operation->finish_until ? FINISH_PROBE : FINISH_STOP;
      else if (status == 4)
        operation->finish_step = FINISH_STOP;
      else
        {
          validity_acquisition_reboot (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
              "reader refused to finish an image-less capture (status %04x)", status));
          return;
        }
      break;
    case FINISH_READ: operation->finish_step = FINISH_STOP; break;
    case FINISH_STOP: case FINISH_STOP_END:
      /* 0412: nothing was left to stop. After any other refusal the program
       * may still be armed, and arming over it takes the reader off the bus. */
      if (status != 0 && status != 0x0412)
        operation->open->session_stale = TRUE;
      if (operation->finish_step == FINISH_STOP_END)
        operation->armed = FALSE;
      operation->finish_step = operation->finish_step == FINISH_STOP ? FINISH_STOP_END : FINISH_DONE;
      break;
    case FINISH_REBOOT:
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&operation->failure));
      return;
    default: operation->finish_step = FINISH_DONE; break;
    }
  fpi_ssm_jump_to_state (ssm, ACQUIRE_FINISH);
}

static void
validity_acquisition_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  ValidityAcquisition *operation = fpi_ssm_get_data (ssm);
  int state = fpi_ssm_get_cur_state (ssm);
  GError *error = NULL;
  if (state == ACQUIRE_RELEASE)
    {
      if (fpi_ssm_get_error (ssm) == NULL)
        {
          if (!validity_acquisition_current (device, ssm) || *operation->destination != NULL)
            error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "native features publication cancelled");
          else if (operation->ended != VALIDITY_ACQUISITION_IMAGE)
            *operation->outcome = operation->ended;
          else if (operation->result == NULL)
            error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "native features are incomplete");
          else
            {
              *operation->destination = g_steal_pointer (&operation->result);
              *operation->outcome = VALIDITY_ACQUISITION_IMAGE;
              if (operation->action != FPI_DEVICE_ACTION_ENROLL)
                operation->open->last_capture_us = g_get_monotonic_time ();
            }
        }
      self->acquisition_ssm = NULL;
      fpi_ssm_set_data (ssm, NULL, NULL);
      if (error) fpi_ssm_mark_failed (ssm, error);
      else fpi_ssm_next_state (ssm);
      return;
    }
  /* Cancelled: a stop or reboot already under way runs to its end; a program
   * still armed is stopped first (Windows: `04`, `52`); otherwise the
   * acquisition ends here. So a cancellation is only ever reported with
   * nothing armed on the reader, and the OPEN stays usable. */
  if (!validity_acquisition_current (device, ssm) &&
      !(state == ACQUIRE_FINISH && operation->finish_step >= FINISH_STOP))
    {
      if (operation->armed)
        validity_acquisition_finish (ssm, FINISH_STOP);
      else
        fpi_ssm_mark_failed (ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "native acquisition cancelled"));
      return;
    }
  /* Interrupted before the image was ready: stopped the same way, but it is
   * an outcome, not a failure. */
  if (state <= ACQUIRE_WAIT && g_cancellable_is_cancelled (operation->wait))
    {
      operation->ended = VALIDITY_ACQUISITION_INTERRUPTED;
      if (operation->armed)
        validity_acquisition_finish (ssm, FINISH_STOP);
      else
        fpi_ssm_jump_to_state (ssm, ACQUIRE_RELEASE);
      return;
    }
  g_autofree guint8 *packet = NULL;
  gsize length = 0;
  switch (state)
    {
    case ACQUIRE_FINGER_UP:
      {
        static const guint8 poll[] = { VALIDITY_OP_FINGER_STATE };
        g_autofree guint8 *command = NULL;
        const guint8 *bytes = poll;
        gsize size = 1;
        if (operation->finger_up_step == FINGER_UP_DONE)
          {
            fpi_ssm_next_state (ssm);
            return;
          }
        switch (operation->finger_up_step)
          {
          case FINGER_UP_PROGRAM:
            {
              ValidityCalibrationView view;
              validity_calibration_state_view (self->calibration_state, &view);
              ValidityCaptureInputs inputs = {
                .s68 = {view.s68, 56}, .s80 = {view.s80, 8512}, .baseline = {view.baseline, 8512},
                .rows = 0, .c230 = 160, .c234 = 260, .c238 = MIN (self->sensitivity, 100u), .argument6 = 1, .finger_up = TRUE,
              };
              command = validity_capture_build_rom33 (&operation->open->resources, &inputs, &size, &error);
              if (error) { fpi_ssm_mark_failed (ssm, error); return; }
              bytes = command;
              break;
            }
          case FINGER_UP_WAIT:
            {
              FpiUsbTransfer *transfer = fpi_usb_transfer_new (device);
              fpi_usb_transfer_fill_interrupt (transfer, VALIDITY_EP_INT_IN, 64);
              fpi_usb_transfer_submit (transfer, 0, operation->wait, validity_finger_up_event, ssm);
              return;
            }
          default: break; /* the poll */
          }
        operation->open->acquisition_spent = TRUE;
        validity_ssm_exchange_full (ssm, device, "native-finger-up", bytes, size, validity_finger_up_reply, TRUE);
        if (command) OPENSSL_cleanse (command, size);
        return;
      }
    case ACQUIRE_PREPARE:
      validity_start_native_session_prep (ssm);
      return;
    case ACQUIRE_COMMAND:
      {
        ValidityCalibrationView view;
        operation->open->capture_cached = TRUE;
        validity_calibration_state_view (self->calibration_state, &view);
        ValidityCaptureInputs inputs = {
          .s68 = {view.s68, 56}, .s80 = {view.s80, 8512}, .baseline = {view.baseline, 8512},
          /* Windows' tag-26 inputs 160/260/P (study L5 §11.2-3): 260 - P. */
          .rows = 0, .c230 = 160, .c234 = 260, .c238 = MIN (self->sensitivity, 100u),
          /* Windows' enrollment capture: control 0x23 (builder header). */
          .argument6 = operation->action == FPI_DEVICE_ACTION_ENROLL,
          .enrollment_hold = operation->action == FPI_DEVICE_ACTION_ENROLL,
        };
        packet = validity_capture_build_rom33 (&operation->open->resources, &inputs, &length, &error);
      }
      break;
    case ACQUIRE_WAIT:
      operation->wait_start = g_get_monotonic_time ();
      fpi_device_report_finger_status (device, FP_FINGER_STATUS_NEEDED);
      validity_acquisition_interrupt (ssm, device);
      return;
    case ACQUIRE_IMAGE:
      packet = validity_build_enroll_read_image_command (0x2000, &length);
      break;
    case ACQUIRE_FINISH:
      {
        static const guint8 stop[] = { VALIDITY_OP_CAPTURE_STOP }, stop_end[] = { VALIDITY_OP_CAPTURE_STOP_END };
        static const guint8 reboot[] = { VALIDITY_OP_DEVICE_RESET, 0x02, 0x00 };
        g_autofree guint8 *read = NULL;
        const guint8 *command = NULL;
        gsize size = 1;
        switch (operation->finish_step)
          {
          case FINISH_PROBE: case FINISH_READ:
            read = validity_build_enroll_read_image_command (operation->finish_step == FINISH_READ ? 0x2000 : 0, &size);
            command = read;
            break;
          case FINISH_STOP: command = stop; break;
          case FINISH_STOP_END: command = stop_end; break;
          case FINISH_REBOOT: command = reboot; size = sizeof reboot; break;
          default:
            /* After a finger-up wait the acquisition goes on to its capture,
             * unless the wait was not stopped: a new session comes first. */
            if (operation->finger_up_step != FINGER_UP_DONE && operation->open->session_stale)
              {
                operation->ended = VALIDITY_ACQUISITION_NO_IMAGE;
                fpi_ssm_jump_to_state (ssm, ACQUIRE_RELEASE);
              }
            else if (operation->finger_up_step != FINGER_UP_DONE)
              {
                operation->finger_up_step = FINGER_UP_DONE;
                fpi_ssm_jump_to_state (ssm, ACQUIRE_PREPARE);
              }
            else
              fpi_ssm_jump_to_state (ssm, ACQUIRE_RELEASE);
            return;
          }
        validity_ssm_exchange_full (ssm, device, "native-finish", command, size,
                                    validity_acquisition_finish_reply, TRUE);
        return;
      }
    case ACQUIRE_WORKER:
      {
        GTask *task = g_task_new (NULL, operation->cancellable, validity_extract_done, ssm);
        /* Cancellation must never complete a child before its worker returns. */
        g_task_set_return_on_cancel (task, FALSE);
        g_task_set_check_cancellable (task, FALSE);
        g_task_set_task_data (task, g_steal_pointer (&operation->pixels), validity_extraction_work_free);
        operation->worker_pending = TRUE;
        g_task_run_in_thread (task, validity_extract_worker);
        g_object_unref (task);
        return;
      }
    default: g_assert_not_reached ();
    }
  if (error) { fpi_ssm_mark_failed (ssm, error); return; }
  validity_ssm_exchange_full (ssm, device, "native-acquisition", packet, length,
      state == ACQUIRE_IMAGE ? validity_acquisition_image : validity_acquisition_ack,
      state == ACQUIRE_IMAGE);
  if (packet) OPENSSL_cleanse (packet, length);
}

static void
validity_acquisition_end_wait (GCancellable *cancellable, gpointer wait)
{
  (void) cancellable;
  g_cancellable_cancel (wait);
}

void
validity_acquisition_interrupt_wait (FpiDeviceValidity0088 *self)
{
  if (self->acquisition_ssm != NULL)
    g_cancellable_cancel (((ValidityAcquisition *) fpi_ssm_get_data (self->acquisition_ssm))->wait);
}

gboolean
validity_start_native_acquisition (FpiSsm *parent, ValidityFeatureExtractResult **destination,
                                   ValidityAcquisitionOutcome *outcome, GError **error)
{
  if (parent == NULL || destination == NULL || *destination != NULL || outcome == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "native acquisition needs an empty result slot");
      return FALSE;
    }
  FpDevice *device = fpi_ssm_get_device (parent);
  if (!FPI_IS_DEVICE_VALIDITY_0088 (device))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "native acquisition needs a Validity parent");
      return FALSE;
    }
  FpiDeviceAction action = fpi_device_get_current_action (device);
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  ValidityCalibrationView view;
  if (self->acquisition_ssm != NULL ||
      (self->native_open != NULL && self->native_open->acquisition_spent))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_BUSY, "native acquisition active or already spent");
      return FALSE;
    }
  if ((action != FPI_DEVICE_ACTION_VERIFY && action != FPI_DEVICE_ACTION_IDENTIFY &&
       action != FPI_DEVICE_ACTION_ENROLL) ||
      !fp_device_is_open (device) || self->native_open == NULL || self->native_open->parent != NULL ||
      self->phase != VALIDITY_PHASE_APP_DATA || !self->session.cipher_active ||
      !validity_calibration_state_view (self->calibration_state, &view) || view.stage != VALIDITY_CALIBRATION_COMPLETE)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_INITIALIZED, "native acquisition needs its complete OPEN session");
      return FALSE;
    }
  if (fpi_device_action_is_cancelled (device))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_CANCELLED, "native acquisition cancelled before start");
      return FALSE;
    }
  ValidityAcquisition *operation = g_new0 (ValidityAcquisition, 1);
  operation->action = action;
  operation->open = self->native_open;
  operation->destination = destination;
  operation->outcome = outcome;
  operation->cancellable = g_object_ref (fpi_device_get_cancellable (device));
  operation->wait = g_cancellable_new ();
  operation->wait_chain = g_cancellable_connect (operation->cancellable,
      G_CALLBACK (validity_acquisition_end_wait), g_object_ref (operation->wait), g_object_unref);
  operation->finger_up_step = action != FPI_DEVICE_ACTION_ENROLL && self->native_open->last_capture_us != 0 &&
                              g_get_monotonic_time () - self->native_open->last_capture_us < VALIDITY_FINGER_UP_WINDOW_US ?
                              FINGER_UP_PROGRAM : FINGER_UP_DONE;
  FpiSsm *child = fpi_ssm_new_full (device, validity_acquisition_state,
      ACQUIRE_NUM_STATES, ACQUIRE_RELEASE, "native-acquisition");
  fpi_ssm_set_data (child, operation, validity_acquisition_free);
  self->acquisition_ssm = child;
  fpi_ssm_start_subsm (parent, child);
  return TRUE;
}

/* --- Session prep sub-SSM ----------------------------------------------- */

typedef enum {
  PREP_S_CLEANUP_1 = 0,
  PREP_S_MSG4_1,
  PREP_S_5B_1,
  PREP_S_ROM_INFO,
  PREP_S_MSG2,
  PREP_S_75,
  PREP_S_SCAN_SETUP,
  PREP_S_CLEANUP_2,
  PREP_S_MSG4_2,
  PREP_S_5B_2,
  PREP_S_HOSTPART,
  PREP_NUM_STATES,
} ValiditySessionPrepState;

/* A cached preparation is the scan setup alone. */
static void
validity_session_prep_cached_done (FpDevice *device, FpiSsm *ssm, const guint8 *plain, gsize size)
{
  (void) device; (void) plain; (void) size;
  fpi_ssm_mark_completed (ssm);
}

static void
validity_session_prep_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  ValiditySessionPrepState state = fpi_ssm_get_cur_state (ssm);
  g_autofree guint8 *command = NULL;
  guint8 opcode = 0;
  gsize length = 1;
  ValidityAsyncRecvCb callback = NULL;
  const gchar *label = NULL;

  if (!validity_acquisition_current (device, self->acquisition_ssm))
    {
      fpi_ssm_mark_failed (ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                                   "native preparation cancelled"));
      return;
    }
  gboolean cached = self->native_open->capture_cached;
  if (cached && state != PREP_S_SCAN_SETUP)
    {
      fpi_ssm_jump_to_state (ssm, PREP_S_SCAN_SETUP);
      return;
    }
  switch (state)
    {
    case PREP_S_CLEANUP_1: case PREP_S_CLEANUP_2:
      label = "encrypted-cleanup";
      opcode = VALIDITY_OP_ENROLL_SESSION;
      break;
    case PREP_S_MSG4_1: case PREP_S_MSG4_2:
      label = "encrypted-init-msg4";
      command = validity_wrap_wire_frame (VALIDITY_OP_INIT_MSG4,
          validity_init_msg4_payload, VALIDITY_INIT_MSG4_PAYLOAD_LEN, &length);
      break;
    case PREP_S_5B_1: case PREP_S_5B_2:
      label = "encrypted-5b";
      opcode = VALIDITY_OP_UNKNOWN_5B;
      break;
    case PREP_S_ROM_INFO:
      label = "encrypted-rom-info";
      opcode = VALIDITY_OP_INIT_MSG1;
      callback = validity_rom_info_response_cb;
      break;
    case PREP_S_MSG2:
      label = "encrypted-init-msg2";
      opcode = VALIDITY_OP_INIT_MSG2;
      break;
    case PREP_S_75:
      label = "encrypted-75";
      opcode = VALIDITY_OP_UNKNOWN_75;
      callback = validity_sensor_info_response_cb;
      break;
    case PREP_S_SCAN_SETUP:
      {
        gint64 remaining = self->native_open->light_until - g_get_monotonic_time ();
        if (remaining > 0)
          {
            fpi_ssm_jump_to_state_delayed (ssm, PREP_S_SCAN_SETUP, (remaining + 999) / 1000);
            return;
          }
        label = "light-scan";
        command = validity_build_light_command (VALIDITY_LIGHT_SCAN, &length);
      }
      break;
    case PREP_S_HOSTPART:
      label = "enroll-hostpart";
      command = validity_wrap_wire_frame (VALIDITY_OP_INIT_MSG4,
          validity_enroll_hostpart_blob, VALIDITY_ENROLL_HOSTPART_BLOB_LEN, &length);
      break;
    case PREP_NUM_STATES:
      g_assert_not_reached ();
    }
  if (state == PREP_S_CLEANUP_1 || (cached && state == PREP_S_SCAN_SETUP))
    self->native_open->acquisition_spent = TRUE;
  validity_ssm_exchange (ssm, device, label,
      command != NULL ? command : &opcode, length,
      cached && state == PREP_S_SCAN_SETUP ? validity_session_prep_cached_done : callback);
}

static void
validity_start_native_session_prep (FpiSsm *parent)
{
  FpiSsm *prep = fpi_ssm_new (fpi_ssm_get_device (parent), validity_session_prep_run_state,
                             PREP_NUM_STATES);
  fpi_ssm_start_subsm (parent, prep);
}

/* ===========================================================================
 * GObject lifecycle
 * ========================================================================= */

static void
validity_probe (FpDevice *device)
{
  GUsbDevice *usb_dev = fpi_device_get_usb_device (device);
  const gchar *platform_id = g_usb_device_get_platform_id (usb_dev);

  /* Probe is deliberately descriptor-only. Opening or claiming USB here
   * would make ordinary libfprint enumeration perform device I/O. The
   * physical platform path is available from enumeration and is sufficient
   * as libfprint's device ID; the reader is opened only by fp_device_open(). */
  fpi_device_set_nr_enroll_stages (device, FPI_DEVICE_VALIDITY_0088 (device)->beta_enabled ? VALIDITY_BETA_VIEWS : 1);
  fpi_device_probe_complete (device, platform_id, NULL, NULL);
}

static void
validity_open (FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  GError *error = NULL;
  if (self->native_open == NULL)
    {
      ValidityNativeOpen *context = NULL;
      const gchar *path = g_getenv ("VALIDITY0088_CAPTURE_TEMPLATE_FILE");
      gboolean bounded_init = g_strcmp0 (g_getenv ("VALIDITY0088_BOUNDED_INIT"), "1") == 0;

      if (path != NULL && *path != '\0')
        {
          if (bounded_init)
            {
              g_set_error_literal (&error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                                   "capture template conflicts with bounded initialization");
              goto fail;
            }
          context = validity_native_context_load_template (path, &error);
          if (context == NULL)
            goto fail;
        }
      else
        context = g_new0 (ValidityNativeOpen, 1);

      context->bounded_init = bounded_init;
      self->native_open = context;
      /* Ordinary admission is read-only and precedes reset, claim and commands.
       * The explicit diagnostic needs no credentials and always refuses TLS. */
      if (!bounded_init && !validity_pairing_snapshot_load (&context->snapshot, &error))
        goto fail;
    }
  if (self->beta_enabled && (!self->native_open->prepared || self->native_open->bounded_init))
    {
      g_set_error_literal (&error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "isolated beta requires a capture template");
      goto fail;
    }
  fpi_ssm_start (validity_session_ssm (device), validity_native_open_done);
  return;

fail:
  validity_native_open_done (NULL, device, error);
}

static void
fpi_device_validity_0088_init (FpiDeviceValidity0088 *self)
{
  self->beta_enabled = g_strcmp0 (g_getenv ("VALIDITY0088_ISOLATED_BETA"), "1") == 0;
  validity_session_clear (&self->session);
  self->phase = VALIDITY_PHASE_PLAINTEXT_INIT;
  self->sensitivity = 100;
  g_signal_connect (self, "notify::removed", G_CALLBACK (validity_removed), NULL);
}

static void
validity_finalize (GObject *object)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (object);
  if (self->native_open != NULL) validity_native_discard (self);
  g_clear_pointer (&self->calibration_state, validity_calibration_state_free);
  G_OBJECT_CLASS (fpi_device_validity_0088_parent_class)->finalize (object);
}

static void
fpi_device_validity_0088_class_init (FpiDeviceValidity0088Class *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);
  G_OBJECT_CLASS (klass)->finalize = validity_finalize;

  dev_class->id        = "validity-0088";
  dev_class->full_name = "Synaptics/Validity (pre-Prometheus)";
  dev_class->type      = FP_DEVICE_TYPE_USB;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->id_table  = validity_id_table;
  dev_class->nr_enroll_stages = 1;

  /* Native acquisition can wait up to five minutes for a touch while the
   * capture program is mostly idle. Keep the thermal timeout beyond that wait. */
  dev_class->temp_hot_seconds = 10 * 60;
  dev_class->temp_cold_seconds = 30 * 60;

  dev_class->probe   = validity_probe;
  dev_class->open    = validity_open;
  dev_class->close   = validity_close;
  dev_class->enroll  = validity_enroll;
  dev_class->verify  = validity_verify;
  dev_class->identify = validity_identify;
  dev_class->cancel  = validity_cancel;
  dev_class->suspend = validity_suspend;
  dev_class->resume  = validity_resume;

  fpi_device_class_auto_initialize_features (dev_class);
}

#endif /* !VALIDITY_USB_WRITE_TEST_OWNER */
