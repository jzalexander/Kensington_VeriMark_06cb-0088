/* Fixed mathematical profile for offline feature extraction.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once
#include "validity-feature-extract.h"

/* Borrowed immutable storage, valid for the process lifetime. No IO or setup.
 * This identity qualifies only extraction resources, not capture or policy.
 */
const ValidityFeatureExtractResources *validity_feature_profile_get_resources (void);
const char *validity_feature_profile_get_id (void);
