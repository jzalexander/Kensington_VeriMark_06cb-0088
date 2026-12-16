/*
 * Small, side-effect-free protocol checks for the validity-0088 driver.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#pragma once

#include <gio/gio.h>

#define VALIDITY_CLEAN_CAPSULE_LENGTH 6116
#define VALIDITY_CLEAN_CAPSULE_SHA256 \
  "08fc25cdd49873274425387a725d551ffae3f0a567fb4e00c07f42b8c33ec611"

#define VALIDITY_CALIBRATION_REQUEST_LENGTH 9
#define VALIDITY_CALIBRATION_RESPONSE_MAX 8200
#define VALIDITY_CALIBRATION_S68_LENGTH 56
#define VALIDITY_CALIBRATION_REFERENCE_LENGTH 720
#define VALIDITY_CALIBRATION_S68_KEY 0x80000003u
#define VALIDITY_CALIBRATION_REFERENCE_KEY 0x8000000cu

typedef struct
{
  gboolean has_s68;
  gboolean has_reference;
  guint8 s68[VALIDITY_CALIBRATION_S68_LENGTH];
  guint8 reference[VALIDITY_CALIBRATION_REFERENCE_LENGTH];
} ValidityCalibrationRecords;

/* Offline encoding only; does not admit a live command exchange. */
void validity_calibration_request_encode (
    guint8 request[VALIDITY_CALIBRATION_REQUEST_LENGTH]);

/* Caller owns non-overlapping response/output storage. No input is retained.
 * Success requires status 0, length 10..8200, an 8-byte post-status header and
 * count records with 12-byte headers and align4(LEWORD body length) extents.
 * Full keys select bodies >=60/>=724, copying bytes 4..59/4..723 respectively.
 * Missing keys are absent; duplicate selected keys fail. Other keys, category,
 * opaque fields, body prefixes and padding impose no value constraints.
 * Unlike native unchecked framing, generic status aliases and last-match
 * lookup, this decoder requires complete framing, status 0 and unique targets.
 * All failures clear records. out_status is zero unless a bounded response
 * supplies a complete LE status, which is diagnostic even on refusal.
 */
gboolean validity_calibration_response_decode (const guint8               *response,
                                                gsize                       length,
                                                ValidityCalibrationRecords *out_records,
                                                guint16                    *out_status,
                                                GError                    **error);

/* Capture interrupt statuses, mapped as Windows maps them (study RECONCILED
 * §2.2 step 6): byte 0 is the state; for state 3, bytes 2-3 (LE) are the
 * reason. Byte 1 is not interpreted. */
typedef enum
{
  VALIDITY_CAPTURE_EVENT_WAIT,              /* idle, or contact/progress again */
  VALIDITY_CAPTURE_EVENT_FINGER_DETECTED,   /* first contact or progress */
  VALIDITY_CAPTURE_EVENT_IMAGE_READY,       /* reason 4 after contact */
  VALIDITY_CAPTURE_EVENT_STALE_IMAGE_READY, /* reason 4 before any contact */
  VALIDITY_CAPTURE_EVENT_NO_IMAGE,          /* reason 7: ended without an image */
  VALIDITY_CAPTURE_EVENT_NO_TIMEOUT,        /* reason 5: wait without a deadline */
  VALIDITY_CAPTURE_EVENT_STOP,              /* reason 6: stop the capture */
  VALIDITY_CAPTURE_EVENT_TOO_FAST,          /* any other reason */
  VALIDITY_CAPTURE_EVENT_DEVICE_FAILURE,    /* state 0, 1 or unknown after contact */
} ValidityCaptureEvent;

/* Status-inclusive calibration acknowledgment shape. Status admission remains
 * separate. Trailing bytes after the bounded count are permitted. */
gboolean validity_calibration_ack_validate (const guint8 *response,
                                           gsize length,
                                           GError **error);

gboolean validity_clean_capsule_metadata_validate (gsize        length,
                                                   const gchar *sha256,
                                                   GError     **error);

gboolean validity_response_status_decode (const guint8 *response,
                                          gsize         length,
                                          guint16      *out_status,
                                          GError      **error);

ValidityCaptureEvent validity_capture_event_classify (const guint8 *event,
                                                       gsize         length,
                                                       gboolean      finger_seen);

#define VALIDITY_FRAME_WIDTH                 144
#define VALIDITY_FRAME_HEIGHT                 56
#define VALIDITY_FRAME_LEN \
  (VALIDITY_FRAME_WIDTH * VALIDITY_FRAME_HEIGHT)
#define VALIDITY_IMAGE_HEADER_LEN              18
#define VALIDITY_IMAGE_RECORD_LEN \
  (VALIDITY_IMAGE_HEADER_LEN + VALIDITY_FRAME_LEN)

/* Exact 18-byte-header image record; copies 144x56 pixels in wire row order.
 * No pixels are copied on refusal. The extractor owns any row reversal. */
gboolean validity_frame_extract (const guint8 *record,
                                 gsize         record_len,
                                 guint8        out_frame[VALIDITY_FRAME_LEN],
                                 GError      **error);

/* Windows' only live capture-quality test on this reader (study L6 §2.5 f,
 * `d0e40`): the number of the 28 even rows, in wire order, whose lag-3
 * activity exceeds 304. Windows refuses the capture (reject reason 7) below
 * VALIDITY_FRAME_ACTIVE_ROWS_MIN. */
#define VALIDITY_FRAME_ACTIVE_ROWS_MIN 14
guint validity_frame_active_rows (const guint8 frame[VALIDITY_FRAME_LEN]);

/* The firmware's flags in a validated image record (offset 14, LE32). Windows
 * merges them into the capture result on this reader (study L6 §2.7): bit 1
 * is reject reason 5 (too fast); 0x200000 with 0x80000000 is a bad image,
 * which Windows captures again (L2 §4.2). Bad takes precedence. */
typedef enum { VALIDITY_FRAME_FIRMWARE_OK, VALIDITY_FRAME_FIRMWARE_TOO_FAST,
               VALIDITY_FRAME_FIRMWARE_BAD } ValidityFrameFirmware;
guint32 validity_frame_header_flags (const guint8 record[VALIDITY_IMAGE_RECORD_LEN]);
ValidityFrameFirmware validity_frame_firmware (guint32 header_flags);
