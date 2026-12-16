/* Selected accepted-state calibration math for the Validity 06cb:0088 sensor.
 * Translated from the corrected private staged source model.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once
#include "validity-protocol.h"

#define VALIDITY_CALIBRATION_TRANSFER_LENGTH 51224
#define VALIDITY_CALIBRATION_PLANE_LENGTH 8512

typedef struct
{
  const guint8 *body;
  gsize length, requested, returned;
} ValidityCalibrationTransfer;

typedef enum
{
  VALIDITY_CALIBRATION_OK,
  VALIDITY_CALIBRATION_INVALID_ARGUMENT,
  VALIDITY_CALIBRATION_MISSING_RECORDS,
  VALIDITY_CALIBRATION_TRANSFER_UNSUPPORTED,
  VALIDITY_CALIBRATION_TERMINAL_REJECTED,
  VALIDITY_CALIBRATION_BASELINE_REJECTED,
  VALIDITY_CALIBRATION_ALLOCATION_FAILURE,
  VALIDITY_CALIBRATION_STAGE_MISUSE,
} ValidityCalibrationStatus;

typedef enum
{
  VALIDITY_CALIBRATION_INITIAL,
  VALIDITY_CALIBRATION_COMPLETE,
} ValidityCalibrationStage;

typedef struct
{
  gboolean accepted;
  guint bad_rows, mean, peak;
} ValidityCalibrationQuality;

typedef struct
{
  gboolean initial_quality_valid, score_valid, baseline_quality_valid;
  ValidityCalibrationQuality initial_quality, baseline_quality;
  guint score;
} ValidityCalibrationDiagnostics;

typedef struct _ValidityCalibrationState ValidityCalibrationState;

/* Borrowed const spans remain valid only while the state lives. Initial states
 * have no baseline. Complete states independently own all three spans and retain
 * both stage metrics. These values are not a command-builder admission.
 */
typedef struct
{
  ValidityCalibrationStage stage;
  const guint8 *s68, *s80, *baseline;
  ValidityCalibrationDiagnostics diagnostics;
} ValidityCalibrationView;

/* Explicit immutable inputs; both decoded records must be present. All three
 * transfer extents must equal51224. Caller separately establishes transport
 * success and absence of a short transfer. Constant S68 is valid here.
 * Required out_state is cleared on every call; free any old state first.
 * Only OK publishes an owned state. Optional per-call diagnostics are cleared
 * on every return, marking only math performed by this invocation as valid.
 */
ValidityCalibrationStatus validity_calibration_initial (
    const ValidityCalibrationRecords *records,
    const ValidityCalibrationTransfer *transfer,
    ValidityCalibrationState **out_state,
    ValidityCalibrationDiagnostics *out_diagnostics);

/* Accepts only an INITIAL state. Never changes or consumes it, including on
 * refusal. A successful COMPLETE state owns independent copies of its values.
 */
ValidityCalibrationStatus validity_calibration_baseline (
    const ValidityCalibrationState *initial,
    const ValidityCalibrationTransfer *transfer,
    ValidityCalibrationState **out_state,
    ValidityCalibrationDiagnostics *out_diagnostics);

gboolean validity_calibration_state_view (const ValidityCalibrationState *state,
                                          ValidityCalibrationView *out_view);
void validity_calibration_state_free (ValidityCalibrationState *state);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (ValidityCalibrationState,
                             validity_calibration_state_free)
