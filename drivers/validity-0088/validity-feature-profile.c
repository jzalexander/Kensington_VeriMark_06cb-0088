/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "validity-feature-profile.h"
#include "validity-feature-profile-data.h"

static const ValidityFeatureExtractResources resources = {
  .orientation_weights = profile_orientation_weights,
  .orientation_weight_count = G_N_ELEMENTS (profile_orientation_weights),
  .cosine = profile_cosine,
  .sine = profile_sine,
  .cosine_count = G_N_ELEMENTS (profile_cosine),
  .sine_count = G_N_ELEMENTS (profile_sine),
  .regions = profile_regions,
  .region_count = G_N_ELEMENTS (profile_regions),
  .pairs = profile_pairs,
  .pair_count = G_N_ELEMENTS (profile_pairs),
  .angle_divisor_bits = PROFILE_ANGLE_DIVISOR_BITS,
  .final_angle_multiplier_bits = PROFILE_FINAL_ANGLE_MULTIPLIER_BITS,
};

const ValidityFeatureExtractResources *
validity_feature_profile_get_resources (void)
{
  return &resources;
}

const char *
validity_feature_profile_get_id (void)
{
  return VALIDITY_FEATURE_PROFILE_ID;
}
