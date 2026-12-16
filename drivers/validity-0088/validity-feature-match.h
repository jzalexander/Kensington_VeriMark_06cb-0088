/*
 * Bounded feature-pair mathematics for the Validity 06cb:0088 sensor.
 * Translated from the frozen private preprojection pair reference; the aligned
 * descriptor agreement (aligned_pairs, aligned_median) is a local addition.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#pragma once

#include <glib.h>

#define VALIDITY_FEATURE_MATCH_MAX_RECORDS 250
#define VALIDITY_FEATURE_MATCH_DESCRIPTOR_BYTES 16

typedef struct
{
  gint32 x, y;
  guint8 descriptor[VALIDITY_FEATURE_MATCH_DESCRIPTOR_BYTES];
} ValidityFeatureRecord;

typedef enum
{
  VALIDITY_FEATURE_MATCH_OK,
  VALIDITY_FEATURE_MATCH_INVALID_INPUT,
  VALIDITY_FEATURE_MATCH_DOMAIN_UNSUPPORTED,
  VALIDITY_FEATURE_MATCH_WORK_LIMIT,
  VALIDITY_FEATURE_MATCH_ALLOCATION_FAILURE,
} ValidityFeatureMatchStatus;

typedef enum
{
  VALIDITY_FEATURE_MATCH_DISTANCES,
  VALIDITY_FEATURE_MATCH_HYPOTHESES,
  VALIDITY_FEATURE_MATCH_RESIDUALS,
  VALIDITY_FEATURE_MATCH_SPACING,
  VALIDITY_FEATURE_MATCH_N_OPERATIONS,
} ValidityFeatureMatchOperation;

typedef struct
{
  guint64 counts[VALIDITY_FEATURE_MATCH_N_OPERATIONS];
} ValidityFeatureMatchOperations;

typedef ValidityFeatureMatchOperations ValidityFeatureMatchLimits;

typedef struct
{
  gint32 x, y;
} ValidityFeaturePoint;

typedef struct
{
  guint id;
  ValidityFeaturePoint p, q;
  guint distance;
  guint ordinals[2];
} ValidityFeatureCandidate;

typedef struct
{
  gboolean present;
  guint anchors[2];
  guint D, L, U, distance_sum;
  gboolean query_spread, gallery_spread;
  guint inlier_count, retained_count;
  guint inlier_ids[VALIDITY_FEATURE_MATCH_MAX_RECORDS];
  guint retained_ids[VALIDITY_FEATURE_MATCH_MAX_RECORDS];
} ValidityFeatureWitness;

/* All active array prefixes are owned by this independently allocated result.
 * Multiplicities follow location order (y,x); candidates follow query order.
 * Optional distance extrema are both absent when location_pairs is zero.
 */
typedef struct
{
  guint L, U;
  ValidityFeatureWitness representative, upper_witness;
  guint hypotheses_constructed, hypotheses_admitted;
  guint query_locations, gallery_locations;
  guint query_minimum_multiplicities[VALIDITY_FEATURE_MATCH_MAX_RECORDS];
  guint gallery_minimum_multiplicities[VALIDITY_FEATURE_MATCH_MAX_RECORDS];
  guint ambiguous_query, ambiguous_gallery;
  guint rejected_query_locations, rejected_gallery_locations;
  guint rejected_nearest_edges, rejected_unique_query_edges;
  gboolean has_distance;
  guint distance_min, distance_max, distance_sum, location_pairs;
  guint candidate_count;
  ValidityFeatureCandidate candidates[VALIDITY_FEATURE_MATCH_MAX_RECORDS];
  ValidityFeatureMatchOperations operations;
  /* Descriptor agreement across the whole aligned overlap: a rigid
   * least-squares fit to the representative witness's inliers carries every
   * query record into the gallery frame; each one that lands within 2.5 px
   * (per axis) of a gallery record pairs with the nearest. aligned_pairs counts
   * those pairs and aligned_median is the lower median of their 128-bit Hamming
   * distances. Chance alignments of a different finger sit near 64, as random
   * descriptors do; aligned_median is VALIDITY_FEATURE_MATCH_NO_MEDIAN when
   * fewer than two inliers or no pairs exist. */
  guint aligned_pairs, aligned_median;
} ValidityFeatureMatchResult;

#define VALIDITY_FEATURE_MATCH_NO_MEDIAN 129

typedef struct
{
  ValidityFeatureMatchStatus status;
  /* N_OPERATIONS means there was no exhausted operation lane. */
  ValidityFeatureMatchOperation exhausted;
  ValidityFeatureMatchOperations operations;
} ValidityFeatureMatchFailure;

const ValidityFeatureMatchLimits *validity_feature_match_default_limits (void);

/* Borrowed immutable inputs; original ordinals are their array positions.
 * Empty inputs are valid. NULL limits selects the frozen default ceilings;
 * supplied limits may only reduce them, including to zero. Counters reset per
 * call and include the first over-cap operation. No time or IO contract.
 * out_result is required and set to NULL on entry: release any previous result
 * before calling. Only OK publishes a complete result. Optional out_failure
 * receives the status and counters on every return, with no partial witnesses.
 */
ValidityFeatureMatchStatus validity_feature_match_pair (
    const ValidityFeatureRecord *query,
    gsize query_count,
    const ValidityFeatureRecord *gallery,
    gsize gallery_count,
    const ValidityFeatureMatchLimits *limits,
    ValidityFeatureMatchResult **out_result,
    ValidityFeatureMatchFailure *out_failure);

void validity_feature_match_result_free (ValidityFeatureMatchResult *result);

G_DEFINE_AUTOPTR_CLEANUP_FUNC (ValidityFeatureMatchResult,
                             validity_feature_match_result_free)
