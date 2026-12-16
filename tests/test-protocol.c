/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <gio/gio.h>
#include <string.h>

#include "validity-protocol.h"

static void
test_record_extract_starts_at_byte_18 (void)
{
  guint8 record[VALIDITY_IMAGE_RECORD_LEN] = { 0 };
  guint8 frame[VALIDITY_FRAME_LEN] = { 0 };
  g_autoptr(GError) error = NULL;

  record[2] = 0x8c;
  record[3] = 0x1f;
  record[6] = VALIDITY_FRAME_HEIGHT;
  record[8] = VALIDITY_FRAME_WIDTH;
  record[12] = 8;
  record[16] = 0xaa;
  record[17] = 0xbb;
  record[18] = 0x11;
  record[VALIDITY_IMAGE_RECORD_LEN - 1] = 0x22;

  g_assert_true (validity_frame_extract (record, sizeof (record), frame,
                                         &error));
  g_assert_no_error (error);
  g_assert_cmphex (frame[0], ==, 0x11);
  g_assert_cmphex (frame[VALIDITY_FRAME_LEN - 1], ==, 0x22);
}

static void
test_record_extract_rejects_reversed_dimensions (void)
{
  guint8 record[VALIDITY_IMAGE_RECORD_LEN] = { 0 };
  guint8 frame[VALIDITY_FRAME_LEN];
  g_autoptr(GError) error = NULL;

  record[2] = 0x8c;
  record[3] = 0x1f;
  record[6] = VALIDITY_FRAME_WIDTH;
  record[8] = VALIDITY_FRAME_HEIGHT;
  record[12] = 8;

  g_assert_false (validity_frame_extract (record, sizeof (record), frame,
                                          &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
}

/* One row whose lag-3 activity is 3 * (63 + down): a rise of 63 (p >> 2) at
 * column 50 and a fall of `down` at column 80. */
static void
activity_row (guint8 *row, guint down)
{
  memset (row, 0, VALIDITY_FRAME_WIDTH);
  memset (row + 50, 252, 30);
  memset (row + 80, (63 - down) << 2, VALIDITY_FRAME_WIDTH - 80);
}

/* Windows' row-activity test counts the even rows only, strictly above 304. */
static void
test_frame_active_rows (void)
{
  guint8 frame[VALIDITY_FRAME_LEN] = { 0 };
  g_assert_cmpuint (validity_frame_active_rows (frame), ==, 0);
  for (guint r = 0; r < VALIDITY_FRAME_HEIGHT; r++)
    activity_row (frame + r * VALIDITY_FRAME_WIDTH, r % 2 ? 63 : 39); /* odd rows: ignored */
  g_assert_cmpuint (validity_frame_active_rows (frame), ==, 28);      /* 306 each */
  for (guint r = 0; r < VALIDITY_FRAME_HEIGHT; r += 2)
    activity_row (frame + r * VALIDITY_FRAME_WIDTH, r < 2 * VALIDITY_FRAME_ACTIVE_ROWS_MIN ? 39 : 38);
  g_assert_cmpuint (validity_frame_active_rows (frame), ==, VALIDITY_FRAME_ACTIVE_ROWS_MIN); /* 303: not active */
  memset (frame, 0, VALIDITY_FRAME_WIDTH);
  g_assert_cmpuint (validity_frame_active_rows (frame), ==, VALIDITY_FRAME_ACTIVE_ROWS_MIN - 1);
}

/* Windows' header-flag rules: offset 14, little-endian; bad wins over too fast. */
static void
test_frame_firmware_flags (void)
{
  guint8 record[VALIDITY_IMAGE_RECORD_LEN] = { 0 };
  record[14] = 0x02;
  g_assert_cmphex (validity_frame_header_flags (record), ==, 2);
  g_assert_cmpint (validity_frame_firmware (2), ==, VALIDITY_FRAME_FIRMWARE_TOO_FAST);
  record[14] = 0; record[16] = 0x20; record[17] = 0x80;
  g_assert_cmphex (validity_frame_header_flags (record), ==, 0x80200000u);
  g_assert_cmpint (validity_frame_firmware (0x80200000u), ==, VALIDITY_FRAME_FIRMWARE_BAD);
  g_assert_cmpint (validity_frame_firmware (0x90200002u), ==, VALIDITY_FRAME_FIRMWARE_BAD);
  g_assert_cmpint (validity_frame_firmware (0x00200000u), ==, VALIDITY_FRAME_FIRMWARE_OK);
  g_assert_cmpint (validity_frame_firmware (0x80000000u), ==, VALIDITY_FRAME_FIRMWARE_OK);
  g_assert_cmpint (validity_frame_firmware (0), ==, VALIDITY_FRAME_FIRMWARE_OK);
  g_assert_cmpint (validity_frame_firmware (~2u & 0x7fdfffffu), ==, VALIDITY_FRAME_FIRMWARE_OK);
}

/* Wholly synthetic frames for the Calibration record request boundary. */
typedef struct
{
  guint8 bytes[VALIDITY_CALIBRATION_RESPONSE_MAX + 16];
  gsize length;
  guint32 count;
} CalibrationFrame;

static void
put_le32 (guint8 *bytes, guint32 value)
{
  for (guint i = 0; i < 4; i++)
    bytes[i] = value >> (8 * i);
}

static CalibrationFrame
calibration_frame (void)
{
  CalibrationFrame frame = { .bytes = { 0 }, .length = 10 };

  put_le32 (frame.bytes + 2, 0xf1234567);
  return frame;
}

static void
append_record (CalibrationFrame *frame, guint32 key, guint16 length,
               guint8 category, guint8 seed)
{
  gsize extent = (length + 3u) & ~3u;
  guint8 *record = frame->bytes + frame->length;

  g_assert_cmpuint (frame->length + 12 + extent, <=, sizeof (frame->bytes));
  put_le32 (record, 0xa1234567);
  record[4] = length;
  record[5] = length >> 8;
  record[6] = category;
  record[7] = 0xf7;
  put_le32 (record + 8, key);
  for (gsize i = 0; i < extent; i++)
    record[12 + i] = seed + i;
  frame->length += 12 + extent;
  put_le32 (frame->bytes + 6, ++frame->count);
}

static ValidityCalibrationRecords
decode_frame (const CalibrationFrame *frame)
{
  ValidityCalibrationRecords records;
  g_autoptr(GError) error = NULL;
  guint16 status = 0xffff;

  g_assert_true (validity_calibration_response_decode (
      frame->bytes, frame->length, &records, &status, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (status, ==, 0);
  return records;
}

static void
assert_refused (const CalibrationFrame *frame, gsize length,
                guint16 expected_status)
{
  ValidityCalibrationRecords records;
  const ValidityCalibrationRecords empty = { 0 };
  CalibrationFrame original = *frame;
  g_autoptr(GError) error = NULL;
  guint16 status = 0xffff;

  memset (&records, 0xa5, sizeof (records));
  g_assert_false (validity_calibration_response_decode (
      frame->bytes, length, &records, &status, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
  g_assert_cmpuint (status, ==, expected_status);
  g_assert_cmpmem (&records, sizeof (records), &empty, sizeof (empty));
  g_assert_cmpmem (frame, sizeof (*frame), &original, sizeof (original));
}

static void
test_calibration_request (void)
{
  const guint8 expected[] = { 0x6f, 0, 0x0e, 0, 0, 0, 0, 0, 0 };
  guint8 request[VALIDITY_CALIBRATION_REQUEST_LENGTH + 2];

  memset (request, 0xa5, sizeof (request));
  validity_calibration_request_encode (request + 1);
  g_assert_cmpmem (request + 1, VALIDITY_CALIBRATION_REQUEST_LENGTH,
                   expected, sizeof (expected));
  g_assert_cmphex (request[0], ==, 0xa5);
  g_assert_cmphex (request[sizeof (request) - 1], ==, 0xa5);
}

static void
test_calibration_selection_and_ownership (void)
{
  for (guint order = 0; order < 2; order++)
    {
      CalibrationFrame frame = calibration_frame ();
      CalibrationFrame original;
      ValidityCalibrationRecords records;

      /* Category, prefixes, opaque fields and alignment padding are arbitrary.
       * Low-tag lookalikes and duplicate nonselected keys are not targets. */
      append_record (&frame, 0x00000003, 1, 0x0e, 0x19);
      append_record (&frame, 0x00000003, 0, 0xff, 0x29);
      append_record (&frame, 0x9000000c, 3, 0x0e, 0x39);
      for (guint i = 0; i < 2; i++)
        if ((i + order) % 2 == 0)
          append_record (&frame, VALIDITY_CALIBRATION_S68_KEY, 61, 0x77, 0x49);
        else
          append_record (&frame, VALIDITY_CALIBRATION_REFERENCE_KEY,
                         725, 0x88, 0x59);
      original = frame;
      records = decode_frame (&frame);
      g_assert_true (records.has_s68);
      g_assert_true (records.has_reference);
      for (gsize i = 0; i < sizeof (records.s68); i++)
        g_assert_cmphex (records.s68[i], ==, (guint8) (0x49 + 4 + i));
      for (gsize i = 0; i < sizeof (records.reference); i++)
        g_assert_cmphex (records.reference[i], ==, (guint8) (0x59 + 4 + i));
      g_assert_cmpmem (&frame, sizeof (frame), &original, sizeof (original));
      memset (&frame, 0, sizeof (frame));
      g_assert_cmphex (records.s68[0], ==, 0x4d);
      g_assert_cmphex (records.reference[719], ==, (guint8) (0x59 + 723));
    }
}

static void
test_calibration_absence_and_extent (void)
{
  for (guint selected = 0; selected < 3; selected++)
    {
      CalibrationFrame frame = calibration_frame ();
      ValidityCalibrationRecords records;

      if (selected == 1)
        append_record (&frame, VALIDITY_CALIBRATION_S68_KEY, 60, 0, 0x31);
      if (selected == 2)
        append_record (&frame, VALIDITY_CALIBRATION_REFERENCE_KEY, 724, 0, 0x41);
      records = decode_frame (&frame);
      g_assert_cmpint (records.has_s68, ==, selected == 1);
      g_assert_cmpint (records.has_reference, ==, selected == 2);
      if (!records.has_s68)
        for (gsize i = 0; i < sizeof (records.s68); i++)
          g_assert_cmpuint (records.s68[i], ==, 0);
      if (!records.has_reference)
        for (gsize i = 0; i < sizeof (records.reference); i++)
          g_assert_cmpuint (records.reference[i], ==, 0);
    }
  CalibrationFrame frame = calibration_frame ();
  /* Exact framing is 2 modulo 4: 8198 is the largest extent below 8200. */
  append_record (&frame, 0x12345678, 8176, 0xf9, 0x61);
  g_assert_cmpuint (frame.length, ==, 8198);
  decode_frame (&frame);
  frame.bytes[frame.length++] = 0;
  assert_refused (&frame, frame.length, 0);
  frame.length = VALIDITY_CALIBRATION_RESPONSE_MAX;
  assert_refused (&frame, frame.length, 0);
  frame.length++;
  assert_refused (&frame, frame.length, 0);
}

static void
test_calibration_status_and_framing (void)
{
  const guint16 statuses[] = { 1, 0x0412, 0x0491, 0x05cc, 0xffff };
  CalibrationFrame frame = calibration_frame ();

  for (guint i = 0; i < G_N_ELEMENTS (statuses); i++)
    {
      frame.bytes[0] = statuses[i];
      frame.bytes[1] = statuses[i] >> 8;
      assert_refused (&frame, 2, statuses[i]);
    }
  frame = calibration_frame ();
  append_record (&frame, VALIDITY_CALIBRATION_S68_KEY, 60, 0x0e, 0x11);
  append_record (&frame, VALIDITY_CALIBRATION_REFERENCE_KEY, 724, 0x0e, 0x21);
  for (gsize length = 0; length < frame.length; length++)
    assert_refused (&frame, length, 0);
  put_le32 (frame.bytes + 6, 0xffffffff);
  assert_refused (&frame, frame.length, 0);
  put_le32 (frame.bytes + 6, 0);
  assert_refused (&frame, frame.length, 0);
  put_le32 (frame.bytes + 6, 2);
  /* Both targets exist, but an invalid later nonselected body blocks publication. */
  gsize late_header = frame.length;
  append_record (&frame, 0x11223344, 1, 0, 0x31);
  frame.bytes[late_header + 4] = 0xff;
  frame.bytes[late_header + 5] = 0xff;
  assert_refused (&frame, frame.length, 0);
}

static void
test_calibration_selected_body_and_duplicates (void)
{
  const guint32 keys[] = { VALIDITY_CALIBRATION_S68_KEY,
                          VALIDITY_CALIBRATION_REFERENCE_KEY };
  const guint16 minima[] = { 60, 724 };

  for (guint i = 0; i < G_N_ELEMENTS (keys); i++)
    {
      const guint16 lengths[] = { 0, 1, 2, 3, minima[i] - 1 };
      for (guint j = 0; j < G_N_ELEMENTS (lengths); j++)
        {
          CalibrationFrame frame = calibration_frame ();
          append_record (&frame, keys[i], lengths[j], 0x0e, 0x41);
          assert_refused (&frame, frame.length, 0);
        }
      CalibrationFrame frame = calibration_frame ();
      append_record (&frame, keys[i], minima[i], 0x0e, 0x51);
      append_record (&frame, keys[i], minima[i], 0xff, 0x61);
      assert_refused (&frame, frame.length, 0);
    }
}

static void
test_clean_capsule_valid (void)
{
  g_autoptr(GError) error = NULL;

  g_assert_true (validity_clean_capsule_metadata_validate (
      VALIDITY_CLEAN_CAPSULE_LENGTH,
      VALIDITY_CLEAN_CAPSULE_SHA256,
      &error));
  g_assert_no_error (error);
}

static void
test_clean_capsule_wrong_length (void)
{
  g_autoptr(GError) error = NULL;

  g_assert_false (validity_clean_capsule_metadata_validate (
      VALIDITY_CLEAN_CAPSULE_LENGTH - 1,
      VALIDITY_CLEAN_CAPSULE_SHA256,
      &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
}

static void
test_clean_capsule_wrong_hash (void)
{
  g_autoptr(GError) error = NULL;

  g_assert_false (validity_clean_capsule_metadata_validate (
      VALIDITY_CLEAN_CAPSULE_LENGTH,
      "18fc25cdd49873274425387a725d551ffae3f0a567fb4e00c07f42b8c33ec611",
      &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
}

static void
test_response_status_success (void)
{
  const guint8 response[] = { 0x00, 0x00 };
  g_autoptr(GError) error = NULL;
  guint16 status = 0xffff;

  g_assert_true (validity_response_status_decode (
      response, sizeof (response), &status, &error));
  g_assert_no_error (error);
  g_assert_cmphex (status, ==, 0x0000);
}

static void
test_response_status_cleanup_noop_is_little_endian (void)
{
  const guint8 response[] = { 0x91, 0x04 };
  g_autoptr(GError) error = NULL;
  guint16 status = 0;

  g_assert_true (validity_response_status_decode (
      response, sizeof (response), &status, &error));
  g_assert_no_error (error);
  g_assert_cmphex (status, ==, 0x0491);
}

static void
test_response_status_truncated (void)
{
  const guint8 response[] = { 0x00 };
  g_autoptr(GError) error = NULL;

  g_assert_false (validity_response_status_decode (
      response, sizeof (response), NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
}

static void
test_capture_event_requires_fresh_finger (void)
{
  const guint8 ready[] = { 0x03, 0x42, 0x04, 0x00, 0x40 };

  g_assert_cmpint (
      validity_capture_event_classify (ready, sizeof (ready), FALSE), ==,
      VALIDITY_CAPTURE_EVENT_STALE_IMAGE_READY);
  g_assert_cmpint (
      validity_capture_event_classify (ready, sizeof (ready), TRUE), ==,
      VALIDITY_CAPTURE_EVENT_IMAGE_READY);
}

static void
test_capture_event_retry_is_not_ready (void)
{
  const guint8 retry[] = { 0x03, 0x60, 0x07, 0x00, 0x00 };

  g_assert_cmpint (
      validity_capture_event_classify (retry, sizeof (retry), TRUE), ==,
      VALIDITY_CAPTURE_EVENT_NO_IMAGE);
}

/* Windows' reason map: bytes 2-3 are the reason, byte 1 is ignored. */
static void
test_capture_event_reason_map (void)
{
  static const struct { guint8 event[5]; gboolean seen; ValidityCaptureEvent expected; } cases[] = {
    { { 0x00, 0, 0, 0, 0 }, FALSE, VALIDITY_CAPTURE_EVENT_WAIT },
    { { 0x00, 0, 0, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_DEVICE_FAILURE },
    { { 0x01, 0, 0, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_DEVICE_FAILURE },
    { { 0x09, 0, 0, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_DEVICE_FAILURE },
    { { 0x02, 0x00, 0x40, 0x10, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_WAIT },
    { { 0x03, 0x40, 0x01, 0, 0 }, FALSE, VALIDITY_CAPTURE_EVENT_FINGER_DETECTED },
    { { 0x03, 0x40, 0x01, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_WAIT },
    { { 0x03, 0x00, 0x02, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_WAIT },
    { { 0x03, 0x41, 0x03, 0, 0x40 }, TRUE, VALIDITY_CAPTURE_EVENT_WAIT },
    { { 0x03, 0x00, 0x09, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_WAIT },
    { { 0x03, 0x43, 0x04, 0, 0x41 }, TRUE, VALIDITY_CAPTURE_EVENT_IMAGE_READY },
    { { 0x03, 0x99, 0x04, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_IMAGE_READY },
    { { 0x03, 0x00, 0x05, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_NO_TIMEOUT },
    { { 0x03, 0x00, 0x06, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_STOP },
    { { 0x03, 0x20, 0x07, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_NO_IMAGE },
    { { 0x03, 0x00, 0x08, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_TOO_FAST },
    { { 0x03, 0x00, 0x00, 0, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_TOO_FAST },
    { { 0x03, 0x20, 0x07, 0x01, 0 }, TRUE, VALIDITY_CAPTURE_EVENT_TOO_FAST },
  };
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    g_assert_cmpint (validity_capture_event_classify (cases[i].event, 5, cases[i].seen), ==,
                     cases[i].expected);
}

static void
test_capture_event_detect_and_wait (void)
{
  const guint8 detected[] = { 0x02, 0x00, 0x40, 0x10, 0x00 };
  const guint8 progress[] = { 0x03, 0x41, 0x03, 0x00, 0x40 };

  g_assert_cmpint (
      validity_capture_event_classify (detected, sizeof (detected), FALSE), ==,
      VALIDITY_CAPTURE_EVENT_FINGER_DETECTED);
  g_assert_cmpint (
      validity_capture_event_classify (progress, sizeof (progress), TRUE), ==,
      VALIDITY_CAPTURE_EVENT_WAIT);
}

static void
test_calibration_ack_shape (void)
{
  guint8 response[24577] = {0};
  g_assert_true (validity_calibration_ack_validate (response, 2, NULL));
  g_assert_false (validity_calibration_ack_validate (NULL, 2, NULL));
  for (guint length = 0; length < 10; length++)
    if (length != 2)
      g_assert_false (validity_calibration_ack_validate (response, length, NULL));
  response[2]=0x88;response[3]=2;response[4]=0;response[5]=0x30;
  g_assert_true (validity_calibration_ack_validate (response, 10, NULL));
  response[6]=134;
  g_assert_true (validity_calibration_ack_validate (response, 2154, NULL));
  g_assert_true (validity_calibration_ack_validate (response, 546, NULL));
  g_assert_false (validity_calibration_ack_validate (response, 545, NULL));
  response[6]=response[7]=response[8]=0;response[9]=0x40;
  g_assert_false (validity_calibration_ack_validate (response, 24576, NULL));
  response[9]=0;
  g_assert_true (validity_calibration_ack_validate (response, 24576, NULL));
  g_assert_false (validity_calibration_ack_validate (response, 24577, NULL));
  response[2]=0;
  GError *error = NULL;
  g_assert_false (validity_calibration_ack_validate (response, 10, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
  g_clear_error (&error);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/validity-0088/record/pixel-offset-18",
                   test_record_extract_starts_at_byte_18);
  g_test_add_func ("/validity-0088/record/active-rows", test_frame_active_rows);
  g_test_add_func ("/validity-0088/record/firmware-flags", test_frame_firmware_flags);
  g_test_add_func ("/validity-0088/record/reversed-dimensions",
                   test_record_extract_rejects_reversed_dimensions);
  g_test_add_func ("/validity-0088/calibration/request", test_calibration_request);
  g_test_add_func ("/validity-0088/calibration/ack-shape", test_calibration_ack_shape);
  g_test_add_func ("/validity-0088/calibration/selection-and-ownership",
                   test_calibration_selection_and_ownership);
  g_test_add_func ("/validity-0088/calibration/absence-and-extent",
                   test_calibration_absence_and_extent);
  g_test_add_func ("/validity-0088/calibration/status-and-framing",
                   test_calibration_status_and_framing);
  g_test_add_func ("/validity-0088/calibration/selected-body-and-duplicates",
                   test_calibration_selected_body_and_duplicates);
  g_test_add_func ("/validity-0088/clean-capsule/valid",
                   test_clean_capsule_valid);
  g_test_add_func ("/validity-0088/clean-capsule/wrong-length",
                   test_clean_capsule_wrong_length);
  g_test_add_func ("/validity-0088/clean-capsule/wrong-hash",
                   test_clean_capsule_wrong_hash);
  g_test_add_func ("/validity-0088/status/success",
                   test_response_status_success);
  g_test_add_func ("/validity-0088/status/cleanup-noop-little-endian",
                   test_response_status_cleanup_noop_is_little_endian);
  g_test_add_func ("/validity-0088/status/truncated",
                   test_response_status_truncated);
  g_test_add_func ("/validity-0088/capture-event/requires-fresh-finger",
                   test_capture_event_requires_fresh_finger);
  g_test_add_func ("/validity-0088/capture-event/retry-is-not-ready",
                   test_capture_event_retry_is_not_ready);
  g_test_add_func ("/validity-0088/capture-event/reason-map",
                   test_capture_event_reason_map);
  g_test_add_func ("/validity-0088/capture-event/detect-and-wait",
                   test_capture_event_detect_and_wait);

  return g_test_run ();
}
