/* Pure selected image-to-preprojection feature arithmetic.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once
#include <glib.h>

#define VALIDITY_FEATURE_EXTRACT_IMAGE_LENGTH 8064
#define VALIDITY_FEATURE_EXTRACT_MAX_RECORDS 250

typedef struct
{
  const gint32 *orientation_weights;
  gsize orientation_weight_count;
  const gint32 *cosine, *sine;
  gsize cosine_count, sine_count;
  const gint32 (*regions)[3];
  gsize region_count;
  const gint32 (*pairs)[2];
  gsize pair_count;
  guint64 angle_divisor_bits, final_angle_multiplier_bits;
} ValidityFeatureExtractResources;

typedef struct
{
  gint32 x, y, strength, angle;
  guint8 class, region, quality;
  guint8 descriptor[16];
} ValidityExtractedFeature;

typedef struct
{
  guint count, class_boundary;
  ValidityExtractedFeature records[VALIDITY_FEATURE_EXTRACT_MAX_RECORDS];
} ValidityFeatureExtractResult;

typedef enum
{
  VALIDITY_FEATURE_EXTRACT_OK,
  VALIDITY_FEATURE_EXTRACT_INVALID_INPUT,
  VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED,
  VALIDITY_FEATURE_EXTRACT_ENVIRONMENT_UNSUPPORTED,
  VALIDITY_FEATURE_EXTRACT_ALLOCATION_FAILURE,
} ValidityFeatureExtractStatus;

/* Exact144x56 raw strip in stored order; performs one row reversal. All inputs
 * are borrowed immutable values. Resources have fixed structural capacities,
 * supported region spans/pair indices, and positive finite scalar bit patterns.
 * Structural admission does not claim parity for arbitrary resource values.
 * Selected profile equivalence and working resource admission are caller-owned.
 * Required out_result is cleared on entry; free any previous result first.
 * Only OK publishes a complete independently owned result. Empty is successful
 * extraction, not an image-quality or authentication decision. No IO or retry.
 * Initially requires x86_64 IEEE32/64, FLT_EVAL_METHOD0, nearest rounding, no
 * FTZ/DAZ and all x87/MXCSR exceptions masked. Never changes caller controls.
 */
ValidityFeatureExtractStatus validity_feature_extract (
    const guint8 *raw, gsize length,
    const ValidityFeatureExtractResources *resources,
    ValidityFeatureExtractResult **out_result);
void validity_feature_extract_result_free (ValidityFeatureExtractResult *result);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (ValidityFeatureExtractResult,
                             validity_feature_extract_result_free)
