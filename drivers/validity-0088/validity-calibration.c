/* Pure accepted-state arithmetic translated from corrected private sources.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "validity-calibration.h"
#include <string.h>

#define STRIDE 152
#define ROWS 56
#define RAW_PLANE (STRIDE * 112)

struct _ValidityCalibrationState
{
  ValidityCalibrationStage stage;
  guint8 s68[VALIDITY_CALIBRATION_S68_LENGTH];
  guint8 s80[VALIDITY_CALIBRATION_PLANE_LENGTH];
  guint8 baseline[VALIDITY_CALIBRATION_PLANE_LENGTH];
  ValidityCalibrationDiagnostics diagnostics;
};

void
validity_calibration_state_free (ValidityCalibrationState *state)
{
  if (state != NULL)
    {
      volatile guint8 *bytes = (volatile guint8 *) state;
      for (gsize i = 0; i < sizeof (*state); i++)
        bytes[i] = 0;
    }
  g_free (state);
}

gboolean
validity_calibration_state_view (const ValidityCalibrationState *state,
                                 ValidityCalibrationView *out_view)
{
  if (out_view)
    *out_view = (ValidityCalibrationView) { 0 };
  if (!state || !out_view)
    return FALSE;
  *out_view = (ValidityCalibrationView) {
    state->stage, state->s68, state->s80,
    state->stage == VALIDITY_CALIBRATION_COMPLETE ? state->baseline : NULL,
    state->diagnostics
  };
  return TRUE;
}

static ValidityCalibrationStatus
transfer_status (const ValidityCalibrationTransfer *transfer)
{
  if (!transfer || !transfer->body)
    return VALIDITY_CALIBRATION_INVALID_ARGUMENT;
  if (transfer->length != VALIDITY_CALIBRATION_TRANSFER_LENGTH ||
      transfer->requested != VALIDITY_CALIBRATION_TRANSFER_LENGTH ||
      transfer->returned != VALIDITY_CALIBRATION_TRANSFER_LENGTH)
    return VALIDITY_CALIBRATION_TRANSFER_UNSUPPORTED;
  return VALIDITY_CALIBRATION_OK;
}

static void
decode (const guint8 *raw, guint8 *out)
{
  /* Only plane1 contributes. Plane0, plane2 and trailing152 bytes are ignored
   * after complete extent validation; odd pair sums truncate toward zero.
   */
  for (guint y = 0; y < ROWS; y++)
    for (guint x = 0; x < STRIDE; x++)
      out[y * STRIDE + x] =
          ((guint) raw[RAW_PLANE + 2 * y * STRIDE + x] +
           raw[RAW_PLANE + (2 * y + 1) * STRIDE + x]) / 2;
}

static void
transform_block (guint8 *block)
{
  gint rows[4] = { 0 }, columns[4] = { 0 }, total = 0;
  guint8 result[16];

  for (guint y = 0; y < 4; y++)
    for (guint x = 0; x < 4; x++)
      {
        gint value = block[4 * y + x];
        rows[y] += value;
        columns[x] += value;
        total += value;
      }
  for (guint y = 0; y < 4; y++)
    for (guint x = 0; x < 4; x++)
      {
        gint value = total - 2 * rows[y] - 2 * columns[x] + 4 * block[4 * y + x];
        /* Explicit arithmetic floor replaces source SAR2; all values fit int.
         * Division of negative C integers would otherwise truncate toward zero.
         */
        value = value >= 0 ? value / 4 : -((-value + 3) / 4);
        result[4 * y + x] = CLAMP (value, 0, 255);
      }
  memcpy (block, result, sizeof result);
}

static void
transform (guint8 *data)
{
  for (guint y = 0; y < ROWS; y++)
    for (guint x = 8; x < STRIDE; x += 16)
      transform_block (&data[y * STRIDE + x]);
}

static ValidityCalibrationQuality
quality (const guint8 *data, gboolean reject_enabled)
{
  ValidityCalibrationQuality result = { 0 };
  guint sum = 0;

  for (guint y = 4; y < 52; y++)
    {
      guint total = 0;
      for (guint x = 3; x < 136; x++)
        total += ABS ((gint) (data[y * STRIDE + 12 + x] >> 3) -
                      (gint) (data[y * STRIDE + 12 + x - 3] >> 3));
      sum += total;
      result.peak = MAX (result.peak, total);
      result.bad_rows += total > 150;
    }
  result.mean = sum / 48;
  result.accepted = !reject_enabled || result.bad_rows <= 14;
  return result;
}

static guint
terminal_score (const guint8 *data, const guint8 *reference)
{
  static const guint rows[] = { 4, 18, 28, 38, 51 };
  guint32 total = 0;

  for (guint i = 0; i < G_N_ELEMENTS (rows); i++)
    for (guint x = 0; x < 144; x++)
      {
        gint sample = ((gint) data[rows[i] * STRIDE + 8 + x] - 128) * 10 / 4;
        gint value = reference[i * 144 + x];
        gint difference;

        sample = CLAMP (sample, -128, 127);
        if (value >= 128)
          value -= 256;
        difference = value - sample;
        /* 720 * 255^2 =46818000: exact source unsignedDWORD accumulation. */
        total += difference * difference;
      }
  return total / 4096;
}

ValidityCalibrationStatus
validity_calibration_initial (const ValidityCalibrationRecords *records,
                              const ValidityCalibrationTransfer *transfer,
                              ValidityCalibrationState **out_state,
                              ValidityCalibrationDiagnostics *out_diagnostics)
{
  ValidityCalibrationDiagnostics diagnostics = { 0 };
  ValidityCalibrationStatus status = VALIDITY_CALIBRATION_INVALID_ARGUMENT;
  ValidityCalibrationState *state = NULL;

  if (out_state)
    *out_state = NULL;
  if (!out_state || !records)
    goto done;
  status = VALIDITY_CALIBRATION_MISSING_RECORDS;
  if (!records->has_s68 || !records->has_reference)
    goto done;
  status = transfer_status (transfer);
  if (status != VALIDITY_CALIBRATION_OK)
    goto done;
  status = VALIDITY_CALIBRATION_ALLOCATION_FAILURE;
  state = g_try_malloc0 (sizeof (*state));
  if (!state)
    goto done;
  decode (transfer->body, state->s80);
  diagnostics.initial_quality = quality (state->s80, FALSE);
  diagnostics.initial_quality_valid = TRUE;
  diagnostics.score = terminal_score (state->s80, records->reference);
  diagnostics.score_valid = TRUE;
  status = VALIDITY_CALIBRATION_TERMINAL_REJECTED;
  if (diagnostics.score > 200)
    goto done;
  memcpy (state->s68, records->s68, sizeof state->s68);
  state->stage = VALIDITY_CALIBRATION_INITIAL;
  state->diagnostics = diagnostics;
  *out_state = state;
  state = NULL;
  status = VALIDITY_CALIBRATION_OK;
done:
  validity_calibration_state_free (state);
  if (out_diagnostics)
    *out_diagnostics = diagnostics;
  return status;
}

ValidityCalibrationStatus
validity_calibration_baseline (const ValidityCalibrationState *initial,
                               const ValidityCalibrationTransfer *transfer,
                               ValidityCalibrationState **out_state,
                               ValidityCalibrationDiagnostics *out_diagnostics)
{
  ValidityCalibrationDiagnostics diagnostics = { 0 };
  ValidityCalibrationStatus status = VALIDITY_CALIBRATION_INVALID_ARGUMENT;
  ValidityCalibrationState *state = NULL;

  if (out_state)
    *out_state = NULL;
  if (!out_state || !initial)
    goto done;
  status = VALIDITY_CALIBRATION_STAGE_MISUSE;
  if (initial->stage != VALIDITY_CALIBRATION_INITIAL)
    goto done;
  status = transfer_status (transfer);
  if (status != VALIDITY_CALIBRATION_OK)
    goto done;
  status = VALIDITY_CALIBRATION_ALLOCATION_FAILURE;
  state = g_try_malloc0 (sizeof (*state));
  if (!state)
    goto done;
  *state = *initial;
  decode (transfer->body, state->baseline);
  transform (state->baseline);
  diagnostics.baseline_quality = quality (state->baseline, TRUE);
  diagnostics.baseline_quality_valid = TRUE;
  status = VALIDITY_CALIBRATION_BASELINE_REJECTED;
  if (!diagnostics.baseline_quality.accepted)
    goto done;
  state->stage = VALIDITY_CALIBRATION_COMPLETE;
  state->diagnostics.baseline_quality = diagnostics.baseline_quality;
  state->diagnostics.baseline_quality_valid = TRUE;
  *out_state = state;
  state = NULL;
  status = VALIDITY_CALIBRATION_OK;
done:
  validity_calibration_state_free (state);
  if (out_diagnostics)
    *out_diagnostics = diagnostics;
  return status;
}
