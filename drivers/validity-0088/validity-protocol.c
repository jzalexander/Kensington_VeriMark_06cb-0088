/*
 * Small, side-effect-free protocol checks for the validity-0088 driver.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include "validity-protocol.h"

#include <string.h>

void
validity_calibration_request_encode (
    guint8 request[VALIDITY_CALIBRATION_REQUEST_LENGTH])
{
  const guint8 bytes[VALIDITY_CALIBRATION_REQUEST_LENGTH] =
    { 0x6f, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

  g_return_if_fail (request != NULL);
  memcpy (request, bytes, sizeof (bytes));
}

static guint32
read_le32 (const guint8 *bytes)
{
  return (guint32) bytes[0] | ((guint32) bytes[1] << 8)
         | ((guint32) bytes[2] << 16) | ((guint32) bytes[3] << 24);
}

gboolean
validity_calibration_ack_validate (const guint8 *response, gsize length,
                                   GError **error)
{
  if (response != NULL && length == 2)
    return TRUE;
  if (response != NULL && length >= 10 && length <= 24576 &&
      read_le32 (response + 2) == 0x30000288 &&
      read_le32 (response + 6) <= 0x3fffffff &&
      read_le32 (response + 6) <= (length - 10) / 4)
    return TRUE;
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "calibration acknowledgment has invalid shape");
  return FALSE;
}

gboolean
validity_calibration_response_decode (const guint8               *response,
                                       gsize                       length,
                                       ValidityCalibrationRecords *out_records,
                                       guint16                    *out_status,
                                       GError                    **error)
{
  ValidityCalibrationRecords records = { 0 };
  guint16 status = 0;
  guint32 count;
  gsize offset = 10;

  g_return_val_if_fail (out_records != NULL, FALSE);
  memset (out_records, 0, sizeof (*out_records));
  if (out_status != NULL)
    *out_status = 0;
  g_return_val_if_fail (response != NULL || length == 0, FALSE);

  if (length > VALIDITY_CALIBRATION_RESPONSE_MAX)
    goto malformed;
  if (!validity_response_status_decode (response, length, &status, error))
    return FALSE;
  if (out_status != NULL)
    *out_status = status;
  if (status != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "calibration response device status is 0x%04x", status);
      return FALSE;
    }
  if (length < offset)
    goto malformed;

  count = read_le32 (response + 6);
  if (count > (length - offset) / 12)
    goto malformed;
  for (guint32 i = 0; i < count; i++)
    {
      gsize body_length;
      gsize body_extent;
      guint32 key;

      if (length - offset < 12)
        goto malformed;
      body_length = (guint16) response[offset + 4]
                    | ((guint16) response[offset + 5] << 8);
      body_extent = (body_length + 3) & ~(gsize) 3;
      key = read_le32 (response + offset + 8);
      offset += 12;
      if (body_extent > length - offset)
        goto malformed;

      if (key == VALIDITY_CALIBRATION_S68_KEY)
        {
          if (records.has_s68 || body_length < 4 + sizeof (records.s68))
            goto malformed;
          memcpy (records.s68, response + offset + 4, sizeof (records.s68));
          records.has_s68 = TRUE;
        }
      else if (key == VALIDITY_CALIBRATION_REFERENCE_KEY)
        {
          if (records.has_reference
              || body_length < 4 + sizeof (records.reference))
            goto malformed;
          memcpy (records.reference, response + offset + 4,
                  sizeof (records.reference));
          records.has_reference = TRUE;
        }
      offset += body_extent;
    }
  if (offset != length)
    goto malformed;

  *out_records = records;
  return TRUE;

malformed:
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                       "calibration response has invalid record framing");
  return FALSE;
}

gboolean
validity_clean_capsule_metadata_validate (gsize        length,
                                          const gchar *sha256,
                                          GError     **error)
{
  if (length != VALIDITY_CLEAN_CAPSULE_LENGTH)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "clean capsule has %zu bytes; expected %u",
                   length, VALIDITY_CLEAN_CAPSULE_LENGTH);
      return FALSE;
    }

  if (sha256 == NULL
      || g_ascii_strcasecmp (sha256, VALIDITY_CLEAN_CAPSULE_SHA256) != 0)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "clean capsule SHA-256 does not match the "
                           "signed Windows driver artifact");
      return FALSE;
    }

  return TRUE;
}

gboolean
validity_response_status_decode (const guint8 *response,
                                 gsize         length,
                                 guint16      *out_status,
                                 GError      **error)
{
  g_return_val_if_fail (response != NULL || length == 0, FALSE);

  if (length < 2)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "device response is truncated: received %zu byte(s), "
                   "need at least 2", length);
      return FALSE;
    }

  if (out_status != NULL)
    *out_status = (guint16) response[0] | ((guint16) response[1] << 8);

  return TRUE;
}

ValidityCaptureEvent
validity_capture_event_classify (const guint8 *event,
                                 gsize         length,
                                 gboolean      finger_seen)
{
  g_return_val_if_fail (event != NULL || length == 0,
                        VALIDITY_CAPTURE_EVENT_WAIT);

  if (length < 1)
    return VALIDITY_CAPTURE_EVENT_WAIT;

  if (event[0] == 0x02)
    return finger_seen ? VALIDITY_CAPTURE_EVENT_WAIT
                       : VALIDITY_CAPTURE_EVENT_FINGER_DETECTED;

  if (event[0] == 0x03)
    {
      guint reason = length < 3 ? 0xffff : event[2] | (length >= 4 ? event[3] << 8 : 0);
      switch (reason)
        {
        case 1: case 2: case 3: case 9:
          return finger_seen ? VALIDITY_CAPTURE_EVENT_WAIT
                             : VALIDITY_CAPTURE_EVENT_FINGER_DETECTED;
        case 4:
          return finger_seen ? VALIDITY_CAPTURE_EVENT_IMAGE_READY
                             : VALIDITY_CAPTURE_EVENT_STALE_IMAGE_READY;
        case 5: return VALIDITY_CAPTURE_EVENT_NO_TIMEOUT;
        case 6: return VALIDITY_CAPTURE_EVENT_STOP;
        case 7: return VALIDITY_CAPTURE_EVENT_NO_IMAGE;
        default: return VALIDITY_CAPTURE_EVENT_TOO_FAST;
        }
    }

  /* Windows waits through 00 before contact and treats 00, 01 or an unknown
   * state inside the capture loop as a device failure. */
  return finger_seen ? VALIDITY_CAPTURE_EVENT_DEVICE_FAILURE
                     : VALIDITY_CAPTURE_EVENT_WAIT;
}

static guint16
read_le16 (const guint8 *value)
{
  return (guint16) value[0] | ((guint16) value[1] << 8);
}

gboolean
validity_frame_extract (const guint8 *record,
                        gsize         record_len,
                        guint8        out_frame[VALIDITY_FRAME_LEN],
                        GError      **error)
{
  g_return_val_if_fail (record != NULL || record_len == 0, FALSE);
  g_return_val_if_fail (out_frame != NULL, FALSE);

  if (record_len != VALIDITY_IMAGE_RECORD_LEN)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "fingerprint image record has %zu bytes; expected %u",
                   record_len, VALIDITY_IMAGE_RECORD_LEN);
      return FALSE;
    }

  /* The signed Windows driver names the 56 and 144 fields as height and
   * width respectively.  Earlier Linux code reversed them and also began the
   * pixel array at byte 16 instead of byte 18. */
  if (read_le16 (record + 0) != 0 ||
      read_le16 (record + 2) != 0x1f8c ||
      read_le16 (record + 6) != VALIDITY_FRAME_HEIGHT ||
      read_le16 (record + 8) != VALIDITY_FRAME_WIDTH ||
      read_le16 (record + 12) != 8)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           "fingerprint image record header is invalid");
      return FALSE;
    }

  memcpy (out_frame, record + VALIDITY_IMAGE_HEADER_LEN, VALIDITY_FRAME_LEN);
  return TRUE;
}

guint32
validity_frame_header_flags (const guint8 record[VALIDITY_IMAGE_RECORD_LEN])
{
  return (guint32) read_le16 (record + 14) | ((guint32) read_le16 (record + 16) << 16);
}

ValidityFrameFirmware
validity_frame_firmware (guint32 header_flags)
{
  if ((header_flags & 0x200000u) && (header_flags & 0x80000000u))
    return VALIDITY_FRAME_FIRMWARE_BAD;
  return header_flags & 2u ? VALIDITY_FRAME_FIRMWARE_TOO_FAST : VALIDITY_FRAME_FIRMWARE_OK;
}

guint
validity_frame_active_rows (const guint8 frame[VALIDITY_FRAME_LEN])
{
  guint active = 0;
  for (guint r = 0; r < VALIDITY_FRAME_HEIGHT; r += 2)
    {
      /* Columns 4..139, each against the one three before it, on p >> 2. */
      const guint8 *p = frame + r * VALIDITY_FRAME_WIDTH + 4;
      guint v = 0;
      for (guint i = 3; i < VALIDITY_FRAME_WIDTH - 8; i++)
        v += (guint) ABS ((gint) (p[i] >> 2) - (gint) (p[i - 3] >> 2));
      active += v > 304;
    }
  return active;
}
