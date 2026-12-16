/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "validity-calibration.h"
#include <string.h>

static gboolean fail_allocation;
gpointer __real_g_try_malloc0 (gsize size);
gpointer __wrap_g_try_malloc0 (gsize size)
{ return fail_allocation ? NULL : __real_g_try_malloc0 (size); }

static ValidityCalibrationTransfer
transfer (guint8 value)
{
  guint8 *raw = g_malloc (VALIDITY_CALIBRATION_TRANSFER_LENGTH);
  memset (raw, 251, 17024);
  memset (raw + 17024, value, 17024);
  memset (raw + 34048, 249, 17024);
  memset (raw + 51072, 239, 152);
  return (ValidityCalibrationTransfer) { raw, 51224, 51224, 51224 };
}

static void
row (ValidityCalibrationTransfer *t, guint y, const guint8 bytes[152])
{
  guint8 *raw = (guint8 *) t->body;
  memcpy (raw + 17024 + 2 * y * 152, bytes, 152);
  memcpy (raw + 17024 + (2 * y + 1) * 152, bytes, 152);
}

static ValidityCalibrationState *
initial (ValidityCalibrationRecords *records, ValidityCalibrationTransfer *t)
{
  ValidityCalibrationState *state = NULL;
  g_assert_cmpint (validity_calibration_initial (records, t, &state, NULL), ==,
                   VALIDITY_CALIBRATION_OK);
  g_assert_nonnull (state);
  return state;
}

static void
no_diagnostics (const ValidityCalibrationDiagnostics *d)
{
  g_assert_false (d->initial_quality_valid);
  g_assert_false (d->score_valid);
  g_assert_false (d->baseline_quality_valid);
  g_assert_cmpuint (d->score, ==, 0);
  g_assert_cmpuint (d->initial_quality.peak, ==, 0);
  g_assert_cmpuint (d->baseline_quality.peak, ==, 0);
}

static void
owned_stages (void)
{
  ValidityCalibrationRecords records = { .has_s68 = TRUE, .has_reference = TRUE };
  for (guint i = 0; i < 56; i++) records.s68[i] = i;
  g_autofree guint8 *s80 = g_malloc (8512);
  memset (s80, 128, 8512);
  ValidityCalibrationTransfer t = transfer (128), b = transfer (73);
  ValidityCalibrationRecords saved = records;
  g_autofree guint8 *raw_before = g_memdup2 (t.body, t.length);
  g_autofree guint8 *baseline_before = g_memdup2 (b.body, b.length);
  g_autoptr(ValidityCalibrationState) first = initial (&records, &t);
  g_assert_cmpmem (&records, sizeof records, &saved, sizeof saved);
  g_assert_cmpmem (t.body, t.length, raw_before, t.length);
  ValidityCalibrationView before, final;
  g_assert_true (validity_calibration_state_view (first, &before));
  g_assert_null (before.baseline);
  g_assert_cmpmem (before.s80, 8512, s80, 8512);
  memset (&records, 0, sizeof records);
  memset ((guint8 *) t.body, 0, 51224);
  g_assert_cmpmem (before.s68, 56, saved.s68, 56);
  g_autoptr(ValidityCalibrationState) complete = NULL;
  ValidityCalibrationDiagnostics d;
  g_assert_cmpint (validity_calibration_baseline (first, &b, &complete, &d), ==,
                   VALIDITY_CALIBRATION_OK);
  g_assert_cmpmem (b.body, b.length, baseline_before, b.length);
  g_assert_cmpmem (before.s80, 8512, s80, 8512);
  g_assert_false (d.initial_quality_valid);
  g_assert_false (d.score_valid);
  g_assert_true (d.baseline_quality_valid);
  g_assert_true (validity_calibration_state_view (complete, &final));
  g_assert_true (final.s80 != before.s80 && final.s68 != before.s68);
  g_assert_true (final.diagnostics.score_valid && final.diagnostics.initial_quality_valid &&
                 final.diagnostics.baseline_quality_valid);
  g_clear_pointer (&first, validity_calibration_state_free);
  memset ((guint8 *) b.body, 0, 51224);
  for (guint i = 0; i < 8512; i++) g_assert_cmpuint (final.baseline[i], ==, 73);
  g_assert_cmpmem (final.s80, 8512, s80, 8512);
  ValidityCalibrationState *refused = (gpointer) 1;
  memset (&d, 0xff, sizeof d);
  g_assert_cmpint (validity_calibration_baseline (complete, &b, &refused, &d), ==,
                   VALIDITY_CALIBRATION_STAGE_MISUSE);
  g_assert_null (refused); no_diagnostics (&d);
  g_free ((gpointer) t.body); g_free ((gpointer) b.body);
}

static void
initial_controls_and_score (void)
{
  ValidityCalibrationRecords records = { .has_s68 = TRUE, .has_reference = TRUE };
  ValidityCalibrationTransfer t = transfer (128);
  guint8 noise[152];
  for (guint x = 0; x < 152; x++) noise[x] = x % 2 ? 255 : 0;
  for (guint y = 0; y < 56; y++) row (&t, y, noise);
  for (guint i = 0; i < 720; i++) records.reference[i] = i % 2 ? 127 : 128;
  g_autoptr(ValidityCalibrationState) noisy = initial (&records, &t);
  ValidityCalibrationView v; validity_calibration_state_view (noisy, &v);
  g_assert_cmpmem (v.s80, 152, noise, 152);
  g_assert_cmpuint (v.diagnostics.score, ==, 0);
  g_assert_cmpuint (v.diagnostics.initial_quality.bad_rows, ==, 48);
  g_assert_cmpuint (v.diagnostics.initial_quality.mean, ==, 4123);
  g_assert_true (v.diagnostics.initial_quality.accepted);
  memset ((guint8 *) t.body + 17024, 128, 17024);
  for (guint count = 525; count <= 586; count += 61)
    {
      memset (records.reference, 33, 720); memset (records.reference, 34, count);
      ValidityCalibrationState *out = NULL; ValidityCalibrationDiagnostics d;
      g_assert_cmpint (validity_calibration_initial (&records, &t, &out, &d), ==,
                       count == 525 ? VALIDITY_CALIBRATION_OK : VALIDITY_CALIBRATION_TERMINAL_REJECTED);
      g_assert_cmpuint (d.score, ==, count == 525 ? 200 : 201);
      g_assert_true (d.score_valid && d.initial_quality_valid);
      g_assert_false (d.baseline_quality_valid);
      g_assert_true ((out != NULL) == (count == 525)); validity_calibration_state_free (out);
    }
  const guint8 values[] = {0,76,77,127,128,129,178,179,255};
  const gint scaled[] = {-128,-128,-127,-2,0,2,125,127,127};
  for (guint i = 0; i < G_N_ELEMENTS (values); i++)
    {
      memset ((guint8 *) t.body + 17024, values[i], 17024);
      memset (records.reference, (guint8) scaled[i], 720);
      g_autoptr(ValidityCalibrationState) match = initial (&records, &t);
      validity_calibration_state_view (match, &v); g_assert_cmpuint (v.diagnostics.score, ==, 0);
    }
  g_free ((gpointer) t.body);
}

static void
transform_and_quality (void)
{
  ValidityCalibrationRecords records = { .has_s68 = TRUE, .has_reference = TRUE };
  ValidityCalibrationTransfer t = transfer (128), b = transfer (128);
  g_autoptr(ValidityCalibrationState) first = initial (&records, &t);
  for (guint basis = 0; basis < 16; basis++)
    {
      guint8 data[152]; memset (data, 128, sizeof data); data[8 + basis] = 129;
      for (guint x = 0; x < 8; x++) data[x] = x;
      row (&b, 0, data);
      g_autoptr(ValidityCalibrationState) complete = NULL;
      g_assert_cmpint (validity_calibration_baseline (first, &b, &complete, NULL), ==, VALIDITY_CALIBRATION_OK);
      ValidityCalibrationView v; validity_calibration_state_view (complete, &v);
      g_assert_cmpmem (v.baseline, 8, data, 8);
      for (guint i = 0; i < 16; i++)
        g_assert_cmpuint (v.baseline[8 + i], ==,
                         ((i / 4 == basis / 4) == (i % 4 == basis % 4)) ? 128 : 127);
    }
  for (guint complement = 0; complement < 2; complement++)
    {
      guint8 data[152]; memset (data, 128, sizeof data);
      for (guint i = 0; i < 16; i++) data[8 + i] = (((i / 4 == 0) == (i % 4 == 0)) != complement) ? 255 : 0;
      row (&b, 0, data); g_autoptr(ValidityCalibrationState) complete = NULL;
      g_assert_cmpint (validity_calibration_baseline (first, &b, &complete, NULL), ==, VALIDITY_CALIBRATION_OK);
      ValidityCalibrationView v; validity_calibration_state_view (complete, &v);
      g_assert_cmpuint (v.baseline[8], ==, complement ? 0 : 255);
    }
  guint8 noise[152]; for (guint x = 0; x < 152; x++) noise[x] = x % 2 ? 255 : 0;
  for (guint bad = 14; bad <= 15; bad++)
    {
      memset ((guint8 *) b.body + 17024, 128, 17024);
      for (guint y = 4; y < 4 + bad; y++) row (&b, y, noise);
      ValidityCalibrationState *out = NULL; ValidityCalibrationDiagnostics d;
      g_assert_cmpint (validity_calibration_baseline (first, &b, &out, &d), ==,
                       bad == 14 ? VALIDITY_CALIBRATION_OK : VALIDITY_CALIBRATION_BASELINE_REJECTED);
      g_assert_cmpuint (d.baseline_quality.bad_rows, ==, bad);
      g_assert_cmpuint (d.baseline_quality.mean, ==, bad * 4123 / 48);
      g_assert_cmpuint (d.baseline_quality.peak, ==, 4123);
      g_assert_false (d.score_valid || d.initial_quality_valid);
      g_assert_true ((out != NULL) == (bad == 14)); validity_calibration_state_free (out);
      ValidityCalibrationView v; validity_calibration_state_view (first, &v);
      g_assert_null (v.baseline); g_assert_cmpuint (v.s80[0], ==, 128);
    }
  /* Selected second-plane row averaging truncates40.5; excluded bytes poisoned. */
  memset ((guint8 *) b.body + 17024, 40, 17024);
  for (guint y = 0; y < 56; y++) memset ((guint8 *) b.body + 17024 + (2*y+1)*152, 41, 152);
  g_autoptr(ValidityCalibrationState) average = NULL;
  g_assert_cmpint (validity_calibration_baseline (first, &b, &average, NULL), ==, VALIDITY_CALIBRATION_OK);
  ValidityCalibrationView v; validity_calibration_state_view (average, &v);
  for (guint i = 0; i < 8512; i++) g_assert_cmpuint (v.baseline[i], ==, 40);
  g_free ((gpointer) t.body); g_free ((gpointer) b.body);
}

static void
refusal_and_allocation (void)
{
  ValidityCalibrationRecords records = { .has_s68 = TRUE, .has_reference = TRUE };
  ValidityCalibrationTransfer t = transfer (128);
  g_autoptr(ValidityCalibrationState) first = initial (&records, &t);
  ValidityCalibrationState *out; ValidityCalibrationDiagnostics d;
  for (guint field = 0; field < 3; field++)
    {
      ValidityCalibrationTransfer bad = t;
      if (field == 0) bad.length--; else if (field == 1) bad.requested = 51072; else bad.returned++;
      memset (&d, 0xff, sizeof d); out = (gpointer) 1;
      g_assert_cmpint (validity_calibration_initial (&records, &bad, &out, &d), ==, VALIDITY_CALIBRATION_TRANSFER_UNSUPPORTED);
      g_assert_null (out); no_diagnostics (&d);
      g_assert_cmpint (validity_calibration_baseline (first, &bad, &out, &d), ==, VALIDITY_CALIBRATION_TRANSFER_UNSUPPORTED);
      g_assert_null (out); no_diagnostics (&d);
    }
  for (guint field = 0; field < 2; field++)
    {
      ValidityCalibrationRecords missing = records;
      if (field) missing.has_reference = FALSE; else missing.has_s68 = FALSE;
      g_assert_cmpint (validity_calibration_initial (&missing, &t, &out, &d), ==, VALIDITY_CALIBRATION_MISSING_RECORDS);
      g_assert_null (out); no_diagnostics (&d);
    }
  g_assert_cmpint (validity_calibration_initial (NULL, &t, &out, &d), ==, VALIDITY_CALIBRATION_INVALID_ARGUMENT);
  g_assert_null (out); no_diagnostics (&d);
  g_assert_cmpint (validity_calibration_initial (&records, NULL, &out, &d), ==, VALIDITY_CALIBRATION_INVALID_ARGUMENT);
  g_assert_cmpint (validity_calibration_initial (&records, &t, NULL, &d), ==, VALIDITY_CALIBRATION_INVALID_ARGUMENT);
  g_assert_cmpint (validity_calibration_baseline (NULL, &t, &out, &d), ==, VALIDITY_CALIBRATION_INVALID_ARGUMENT);
  fail_allocation = TRUE;
  g_assert_cmpint (validity_calibration_initial (&records, &t, &out, &d), ==, VALIDITY_CALIBRATION_ALLOCATION_FAILURE);
  g_assert_null (out); no_diagnostics (&d);
  g_assert_cmpint (validity_calibration_baseline (first, &t, &out, &d), ==, VALIDITY_CALIBRATION_ALLOCATION_FAILURE);
  g_assert_null (out); no_diagnostics (&d); fail_allocation = FALSE;
  ValidityCalibrationView v; g_assert_false (validity_calibration_state_view (NULL, &v));
  g_assert_null (v.s68); g_assert_null (v.s80); g_assert_null (v.baseline);
  g_free ((gpointer) t.body);
}

int main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/calibration/owned-stages", owned_stages);
  g_test_add_func ("/calibration/initial-controls-score", initial_controls_and_score);
  g_test_add_func ("/calibration/transform-quality", transform_and_quality);
  g_test_add_func ("/calibration/refusal-allocation", refusal_and_allocation);
  return g_test_run ();
}
