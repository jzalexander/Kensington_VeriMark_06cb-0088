/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "validity-feature-match.h"
#include <string.h>

/* Linker-only fault injection exercises the real core allocation boundary. */
static guint allocation_call, fail_allocation;
gpointer __real_g_try_malloc0 (gsize size);
gpointer
__wrap_g_try_malloc0 (gsize size)
{
  if (++allocation_call == fail_allocation)
    return NULL;
  return __real_g_try_malloc0 (size);
}

static ValidityFeatureRecord
record (gint32 x, gint32 y, guint byte)
{
  ValidityFeatureRecord r = { .x = x, .y = y };
  r.descriptor[0] = byte;
  return r;
}

static ValidityFeatureMatchResult *
pair (const ValidityFeatureRecord *q, guint nq,
      const ValidityFeatureRecord *g, guint ng)
{
  ValidityFeatureMatchResult *out = NULL;
  ValidityFeatureMatchFailure failure;
  g_assert_cmpint (validity_feature_match_pair (q, nq, g, ng, NULL, &out,
                                               &failure), ==, VALIDITY_FEATURE_MATCH_OK);
  g_assert_nonnull (out);
  g_assert_cmpint (failure.status, ==, VALIDITY_FEATURE_MATCH_OK);
  g_assert_cmpmem (&failure.operations, sizeof failure.operations,
                  &out->operations, sizeof out->operations);
  return out;
}

static void
empty_and_owned (void)
{
  g_autoptr(ValidityFeatureMatchResult) empty = pair (NULL, 0, NULL, 0);
  ValidityFeatureRecord q[] = { record (0, 0, 1), record (6, 6, 2) };
  ValidityFeatureRecord original[2];
  memcpy (original, q, sizeof q);
  g_autoptr(ValidityFeatureMatchResult) out = pair (q, 2, q, 2);
  g_assert_cmpmem (q, sizeof q, original, sizeof original);
  memset (q, 0xff, sizeof q);
  g_assert_cmpuint (out->candidates[1].p.x, ==, 6);
  g_assert_cmpuint (out->L, ==, 2);
  g_assert_false (empty->has_distance);
  g_assert_false (empty->representative.present);
  g_assert_cmpuint (empty->candidate_count, ==, 0);
  for (guint i = 0; i < VALIDITY_FEATURE_MATCH_N_OPERATIONS; i++)
    g_assert_cmpuint (empty->operations.counts[i], ==, 0);
}

static void
invalid_and_domain (void)
{
  ValidityFeatureRecord q = record (0, 0, 0);
  ValidityFeatureMatchResult *out = (gpointer) 1;
  ValidityFeatureMatchFailure failure;
  ValidityFeatureMatchLimits limits = *validity_feature_match_default_limits ();
  g_assert_cmpint (validity_feature_match_pair (NULL, 1, NULL, 0, NULL, &out,
                                               &failure), ==, VALIDITY_FEATURE_MATCH_INVALID_INPUT);
  g_assert_null (out);
  g_assert_cmpint (validity_feature_match_pair (&q, 251, NULL, 0, NULL, &out,
                                               NULL), ==, VALIDITY_FEATURE_MATCH_INVALID_INPUT);
  g_assert_cmpint (validity_feature_match_pair (&q, 1, NULL, 0, NULL, NULL,
                                               NULL), ==, VALIDITY_FEATURE_MATCH_INVALID_INPUT);
  limits.counts[0]++;
  g_assert_cmpint (validity_feature_match_pair (&q, 1, &q, 1, &limits, &out,
                                               NULL), ==, VALIDITY_FEATURE_MATCH_INVALID_INPUT);
  const gint32 coordinates[][2] = {
    { -1, 0 }, { 144, 0 }, { 0, -1 }, { 0, 56 },
    { G_MININT32, 0 }, { G_MAXINT32, 0 }, { 0, G_MININT32 }, { 0, G_MAXINT32 }
  };
  for (guint i = 0; i < G_N_ELEMENTS (coordinates); i++)
    {
      q.x = coordinates[i][0]; q.y = coordinates[i][1];
      g_assert_cmpint (validity_feature_match_pair (&q, 1, NULL, 0, NULL, &out,
                                                   &failure), ==, VALIDITY_FEATURE_MATCH_DOMAIN_UNSUPPORTED);
      g_assert_null (out);
      g_assert_cmpuint (failure.operations.counts[0], ==, 0);
    }
}

static void
ordinals_and_ties (void)
{
  ValidityFeatureRecord q[] = { record (0, 0, 0), record (0, 0, 3), record (10, 10, 15) };
  ValidityFeatureRecord g[] = { record (5, 5, 3), record (15, 15, 15) };
  g_autoptr(ValidityFeatureMatchResult) out = pair (q, 3, g, 2);
  g_assert_cmpuint (out->candidates[0].ordinals[0], ==, 1);
  g_assert_cmpuint (out->candidates[0].ordinals[1], ==, 0);
  ValidityFeatureRecord tied[] = { record (6, 6, 0), record (0, 0, 0) };
  g_autoptr(ValidityFeatureMatchResult) ambiguous = pair (tied, 2, tied, 2);
  g_assert_cmpuint (ambiguous->candidate_count, ==, 0);
  g_assert_cmpuint (ambiguous->ambiguous_query, ==, 2);
  g_assert_cmpuint (ambiguous->rejected_nearest_edges, ==, 4);
  g_assert_cmpuint (ambiguous->query_minimum_multiplicities[0], ==, 2);
  ValidityFeatureRecord duplicates[250];
  for (guint i = 0; i < 250; i++) duplicates[i] = record (0, 0, 3);
  g_autoptr(ValidityFeatureMatchResult) maximum = pair (duplicates, 250, duplicates, 250);
  g_assert_cmpuint (maximum->operations.counts[0], ==, 62500);
  g_assert_cmpuint (maximum->location_pairs, ==, 1);
  g_assert_cmpuint (maximum->candidates[0].ordinals[0], ==, 0);
  g_assert_cmpuint (maximum->candidates[0].ordinals[1], ==, 0);
}

static void
geometry_witnesses (void)
{
  const gint32 points[][2] = { {0,0}, {6,0}, {0,6}, {6,6} };
  ValidityFeatureRecord q[4], g[4];
  for (guint i = 0; i < 4; i++)
    {
      q[i] = record (points[i][0], points[i][1], 1 << i);
      g[i] = record (20 - points[i][1], 30 + points[i][0], 1 << i);
    }
  g_autoptr(ValidityFeatureMatchResult) square = pair (q, 4, g, 4);
  g_assert_cmpuint (square->L, ==, 4);
  g_assert_cmpuint (square->U, ==, 4);
  g_assert_cmpuint (square->hypotheses_constructed, ==, 12);
  g_assert_cmpuint (square->representative.anchors[0], ==, 0);
  g_assert_cmpuint (square->representative.anchors[1], ==, 1);
  ValidityFeatureRecord dense[] = { record (0,0,1), record (1,0,2), record (6,0,4), record (0,6,8) };
  g_autoptr(ValidityFeatureMatchResult) spaced = pair (dense, 4, dense, 4);
  g_assert_cmpuint (spaced->L, ==, 3);
  g_assert_cmpuint (spaced->U, ==, 4);
  ValidityFeatureRecord axis[] = { record (0,0,1), record (6,0,2), record (12,0,4) };
  g_autoptr(ValidityFeatureMatchResult) spread = pair (axis, 3, axis, 3);
  g_assert_cmpuint (spread->L, ==, 0);
  g_assert_cmpuint (spread->U, ==, 3);
  for (guint offset = 2; offset <= 3; offset++)
    {
      ValidityFeatureRecord a[] = { record (0,0,0), record (6,0,1) };
      ValidityFeatureRecord b[] = { record (0,0,0), record (6 + offset,0,1) };
      g_autoptr(ValidityFeatureMatchResult) residual = pair (a, 2, b, 2);
      g_assert_cmpuint (residual->hypotheses_admitted, ==, offset == 2 ? 2 : 0);
    }
  const gint32 p[][4] = { {0,0,0,0}, {6,0,6,0}, {12,0,12,0}, {18,0,18,0},
                         {50,20,80,40}, {56,20,86,40}, {50,26,80,46} };
  ValidityFeatureRecord a[7], b[7];
  for (guint i = 0; i < 7; i++)
    { a[i] = record (p[i][0], p[i][1], 1 << i); b[i] = record (p[i][2], p[i][3], 1 << i); }
  g_autoptr(ValidityFeatureMatchResult) independent = pair (a, 7, b, 7);
  g_assert_cmpuint (independent->L, ==, 3);
  g_assert_cmpuint (independent->U, ==, 4);
  g_assert_cmpuint (independent->representative.anchors[0], !=, independent->upper_witness.anchors[0]);
}

/* Agreement across the aligned overlap: the square fixes a 90-degree rigid
 * alignment; extra records land on gallery records under it with every
 * descriptor bit different. Lower median, the 2.5 px pairing reach, pairing
 * with the nearest gallery record, and no median without a fit. */
static void
aligned_agreement (void)
{
  const gint32 square[][2] = { {0,0}, {6,0}, {0,6}, {6,6} };
  const gint32 extra[][2] = { {12,0}, {18,0}, {12,12}, {18,12}, {24,6} };
  for (guint n_extra = 4; n_extra <= 5; n_extra++)
    for (gint shift = 0; shift <= 3; shift += 3)
      {
        ValidityFeatureRecord q[10], g[11];
        guint n = 0;
        for (guint i = 0; i < 4; i++, n++)
          {
            q[n] = record (square[i][0], square[i][1], 1 << i);
            g[n] = record (20 - square[i][1], 30 + square[i][0], 1 << i);
          }
        for (guint i = 0; i < n_extra; i++, n++)
          {
            q[n] = record (extra[i][0], extra[i][1], 0);
            g[n] = record (20 - extra[i][1] + (i == 0 ? shift : 0), 30 + extra[i][0], 0);
            memset (g[n].descriptor, 0xff, sizeof g[n].descriptor);
          }
        /* Carried to x = -1, outside the strip, though a gallery record sits
         * 1 px away: not paired. */
        q[n] = record (0, 21, 0);
        g[n] = record (0, 30, 0);
        memset (g[n].descriptor, 0xff, sizeof g[n].descriptor);
        n++;
        /* A farther gallery record, 2 px from where the first square point
         * lands, with every bit different: the nearest one is paired. */
        g[n] = record (20, 32, 0);
        memset (g[n].descriptor, 0xff, sizeof g[n].descriptor);
        g_autoptr(ValidityFeatureMatchResult) out = pair (q, n, g, n + 1);
        g_assert_cmpuint (out->L, ==, 4);
        /* A 3 px shift takes one extra out of reach; 2.5 px is the limit. */
        guint far = n_extra - (shift == 3);
        g_assert_cmpuint (out->aligned_pairs, ==, 4 + far);
        g_assert_cmpuint (out->aligned_median, ==, far > 4 ? 128 : 0);
      }
  g_autoptr(ValidityFeatureMatchResult) empty = pair (NULL, 0, NULL, 0);
  g_assert_cmpuint (empty->aligned_pairs, ==, 0);
  g_assert_cmpuint (empty->aligned_median, ==, VALIDITY_FEATURE_MATCH_NO_MEDIAN);
}

static void
limits_and_allocation (void)
{
  ValidityFeatureRecord q[] = { record (0,0,1), record (6,0,2), record (0,6,4) };
  ValidityFeatureMatchResult *out;
  ValidityFeatureMatchFailure failure;
  for (guint lane = 0; lane < VALIDITY_FEATURE_MATCH_N_OPERATIONS; lane++)
    {
      ValidityFeatureMatchLimits caps = *validity_feature_match_default_limits ();
      caps.counts[lane] = 0;
      for (guint attempt = 0; attempt < 2; attempt++)
        {
          out = (gpointer) 1;
          g_assert_cmpint (validity_feature_match_pair (q, 3, q, 3, &caps, &out,
                                                       &failure), ==, VALIDITY_FEATURE_MATCH_WORK_LIMIT);
          g_assert_null (out);
          g_assert_cmpint (failure.exhausted, ==, lane);
          g_assert_cmpuint (failure.operations.counts[lane], ==, 1);
        }
    }
  for (guint nth = 1; nth <= 2; nth++)
    {
      allocation_call = 0; fail_allocation = nth; out = (gpointer) 1;
      g_assert_cmpint (validity_feature_match_pair (q, 3, q, 3, NULL, &out,
                                                   &failure), ==, VALIDITY_FEATURE_MATCH_ALLOCATION_FAILURE);
      g_assert_null (out);
      for (guint lane = 0; lane < VALIDITY_FEATURE_MATCH_N_OPERATIONS; lane++)
        g_assert_cmpuint (failure.operations.counts[lane], ==, 0);
      fail_allocation = 0;
    }
  g_autoptr(ValidityFeatureMatchResult) after_failure = pair (q, 3, q, 3);
  g_assert_cmpuint (after_failure->L, ==, 3);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/feature-match/empty-owned", empty_and_owned);
  g_test_add_func ("/feature-match/invalid-domain", invalid_and_domain);
  g_test_add_func ("/feature-match/ordinals-ties", ordinals_and_ties);
  g_test_add_func ("/feature-match/geometry-witnesses", geometry_witnesses);
  g_test_add_func ("/feature-match/aligned-agreement", aligned_agreement);
  g_test_add_func ("/feature-match/limits-allocation", limits_and_allocation);
  return g_test_run ();
}
