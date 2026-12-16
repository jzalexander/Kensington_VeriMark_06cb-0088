/* Driver-private lifecycle and action state. Not a public driver interface.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once
#include "validity.h"
#include "validity-calibration.h"
#include "validity-feature-extract.h"
#include "validity-feature-match.h"

/* FRESH: a new OPEN. SPENT: an action is running, or one failed or was
 * cancelled, so only a new OPEN admits another. READY: the last action
 * completed cleanly and drained, so any action may rearm the acquisition. */
typedef enum {
  VALIDITY_BETA_FRESH,
  VALIDITY_BETA_SPENT,
  VALIDITY_BETA_READY,
} ValidityBetaSessionState;

/* Enrolled distinct-placement views (target and capacity), and the number of
 * libfprint enroll stages. Windows 10/11 enrolls a target of 12 samples (study
 * L7 §3.3). Offline, the genuine margin keeps growing up to 12 views while
 * wrong-finger support stays flat (docs/protocol-findings.md, "Verification
 * margin and view count"). */
#define VALIDITY_BETA_VIEWS 12

/* One captured touch as the isolated beta keeps it. */
typedef struct {
  guint count;
  ValidityFeatureRecord records[VALIDITY_FEATURE_MATCH_MAX_RECORDS];
} ValidityBetaSample;

typedef struct {
  ValidityCaptureResources resources;
  guint8 template[1688], static_data[56];
  ValidityPairingSnapshot *snapshot;
  FpiSsm *parent, *tls_child; /* Weak; parent waits for child cleanup. */
  gboolean prepared, bounded_init; /* Frozen admission policy for this OPEN. */
  gboolean acquisition_spent; /* Each child is consumed by its action owner. */
  /* The full preparation ran for this OPEN: later captures send only the scan
   * setup (0x39) before the capture program, as Windows does once its
   * preparation cache is filled (study RECONCILED §2.2 step 4.4). */
  gboolean capture_cached;
  gint64 last_capture_us; /* last verify/identify image, for the finger-up wait */
  /* The last scored verify/identify touch (count 0: none). A no-match touch
   * that is the same contact is a finger left resting, reported as
   * remove-finger instead. Cleansed with the OPEN. */
  ValidityBetaSample last_touch;
  ValidityBetaSessionState beta_state;
} ValidityNativeOpen;

struct _FpiDeviceValidity0088
{
  FpDevice           parent;
  ValiditySession    session;
  FpiSsm            *acquisition_ssm; /* Weak; includes pending worker lifetime. */
  FpiSsm            *calibration_ssm; /* Weak; cleared before parent completion. */
  ValidityCalibrationState *calibration_state; /* COMPLETE only, per open. */
  ValidityPhase      phase;
  ValidityNativeOpen *native_open;
  gboolean native_claimed, native_cleanup_failed;
  gboolean beta_enabled; /* Frozen at construction, including enrollment stages. */
  /* Windows' capture sensitivity P (dev+0x64, study L2 §4.2): 100, lowered by
   * 10 for each firmware-flagged bad image; tag 26 encodes 260 - P. */
  guint sensitivity;
};

/* The lifecycle owner retains transport and the one-use acquisition child. */
/* Outcome of one acquisition that completed without error. IMAGE: features
 * published to destination. Otherwise nothing is published and the capture is
 * complete on the reader:
 * - NO_IMAGE: no usable image. The reader ended the capture without one (a
 *   finger lifting mid-capture; the capture is finished on the reader first),
 *   or the firmware flagged the image bad (Windows captures again).
 * - REFUSED_IMAGE: Windows' row-activity test failed (reject reason 7).
 * - TOO_FAST_IMAGE: the firmware flagged the touch too fast (reason 5). */
typedef enum { VALIDITY_ACQUISITION_IMAGE, VALIDITY_ACQUISITION_NO_IMAGE,
               VALIDITY_ACQUISITION_REFUSED_IMAGE, VALIDITY_ACQUISITION_TOO_FAST_IMAGE } ValidityAcquisitionOutcome;

gboolean validity_start_native_acquisition (FpiSsm *parent,
                                             ValidityFeatureExtractResult **destination,
                                             ValidityAcquisitionOutcome *outcome,
                                             GError **error);
void validity_enroll (FpDevice *device);
void validity_verify (FpDevice *device);
void validity_identify (FpDevice *device);
