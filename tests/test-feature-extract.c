/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "validity-feature-extract.h"
#include "validity-feature-profile.h"
#include <fenv.h>
#include <math.h>
#include <string.h>
#include <xmmintrin.h>

static guint allocation_call, fail_call;
gpointer __real_g_try_malloc0 (gsize size);
gpointer __wrap_g_try_malloc0 (gsize size)
{
  allocation_call++;
  return fail_call && allocation_call == fail_call ? NULL : __real_g_try_malloc0 (size);
}

typedef struct
{
  gint32 weights[49], cosine[360], sine[360], regions[29][3], pairs[128][2];
  ValidityFeatureExtractResources resources;
} Fabricated;

static Fabricated
fabricated (void)
{
  Fabricated f = { 0 };
  for (guint i = 0; i < 49; i++) f.weights[i] = 1;
  for (guint i = 0; i < 360; i++) f.cosine[i] = 65536;
  for (guint i = 0; i < 29; i++)
    { f.regions[i][0] = i % 3; f.regions[i][1] = -7; f.regions[i][2] = -7; }
  /* Self-comparisons must produce exactly128 zero decisions. */
  for (guint i = 0; i < 128; i++) f.pairs[i][0] = f.pairs[i][1] = i % 58;
  f.resources = (ValidityFeatureExtractResources) {
    .orientation_weight_count = 49, .cosine_count = 360, .sine_count = 360,
    .region_count = 29, .pair_count = 128,
    .angle_divisor_bits = G_GUINT64_CONSTANT (0x41cdcd6500000000), /* 1e9 */
    .final_angle_multiplier_bits = G_GUINT64_CONSTANT (0x3ff0000000000000),
  };
  return f;
}

static void
bind (Fabricated *f)
{
  f->resources.orientation_weights = f->weights;
  f->resources.cosine = f->cosine; f->resources.sine = f->sine;
  f->resources.regions = f->regions; f->resources.pairs = f->pairs;
}

static void
noise (guint8 raw[8064])
{
  guint32 state = 0x12345678;
  for (guint i = 0; i < 8064; i++)
    { state ^= state << 13; state ^= state >> 17; state ^= state << 5; raw[i] = state >> 24; }
}

static ValidityFeatureExtractResult *
extract (const guint8 *raw, Fabricated *f)
{
  ValidityFeatureExtractResult *result = NULL;
  g_assert_cmpint (validity_feature_extract (raw, 8064, &f->resources, &result), ==,
                   VALIDITY_FEATURE_EXTRACT_OK);
  g_assert_nonnull (result);
  return result;
}

static void
analytic_and_ownership (void)
{
  Fabricated f = fabricated (); bind (&f);
  guint8 raw[8064]; memset (raw, 128, sizeof raw);
  g_autoptr(ValidityFeatureExtractResult) flat = extract (raw, &f);
  g_assert_cmpuint (flat->count, ==, 0);
  g_assert_cmpuint (flat->class_boundary, ==, 0);
  noise (raw);
  Fabricated before = f;
  guint8 raw_before[8064]; memcpy (raw_before, raw, sizeof raw);
  g_autoptr(ValidityFeatureExtractResult) first = extract (raw, &f);
  g_autoptr(ValidityFeatureExtractResult) second = extract (raw, &f);
  g_assert_true (first != second);
  g_assert_cmpmem (first, sizeof *first, second, sizeof *second);
  g_assert_cmpmem (raw, sizeof raw, raw_before, sizeof raw_before);
  g_assert_cmpmem (&f, sizeof f, &before, sizeof before);
  g_assert_cmpuint (first->count, >, 0);
  g_assert_cmpuint (first->count, <=, 250);
  g_assert_cmpuint (first->class_boundary, <=, first->count);
  for (guint i = 0; i < first->count; i++)
    {
      ValidityExtractedFeature *r = &first->records[i];
      g_assert_cmpint (r->x, >=, 3); g_assert_cmpint (r->x, <=, 140);
      g_assert_cmpint (r->y, >=, 3); g_assert_cmpint (r->y, <=, 52);
      g_assert_cmpuint (r->region, <, 9);
      g_assert_cmpuint (r->class, ==, i < first->class_boundary ? 1 : 0);
      for (guint j = 0; j < 16; j++) g_assert_cmpuint (r->descriptor[j], ==, 0);
      if (i && i != first->class_boundary)
        g_assert_cmpint (first->records[i - 1].angle, <=, r->angle);
    }
  memset (raw, 0, sizeof raw); memset (f.weights, 0, sizeof f.weights);
  g_clear_pointer (&first, validity_feature_extract_result_free);
  g_assert_cmpuint (second->count, >, 0); /* Lifetime independent of inputs/first. */
}

/* Accepted P3.T2eg synthetic output expectations, inherited from the 273-case
 * qualification (docs/implementation-plan.md). These recipes contain no saved
 * image data. Hash the same complete little-endian wire as that qualification:
 * count,boundary; then x,y,class,strength,region,quality,angle,descriptor16.
 */
#include "validity-test-features.h"

static void
mathematical_profile (void)
{
  const ValidityFeatureExtractResources *resources = validity_feature_profile_get_resources ();
  g_assert_true (resources == validity_feature_profile_get_resources ());
  g_assert_cmpstr (validity_feature_profile_get_id (), ==,
                   "independent-gaussian-sigma5over2-lcg1024-v1");
  g_assert_cmpint (resources->orientation_weights[48], ==, 5);
  for (guint kind = 0; kind < 3; kind++)
    {
      guint8 raw[8064];
      test_feature_image (kind, raw);
      g_autoptr(ValidityFeatureExtractResult) result = NULL;
      g_assert_cmpint (validity_feature_extract (raw, sizeof raw, resources, &result), ==,
                       VALIDITY_FEATURE_EXTRACT_OK);
      test_feature_expected (kind, result);
    }
}

static void
refused (const guint8 *raw, gsize length, const ValidityFeatureExtractResources *r,
         ValidityFeatureExtractStatus status)
{
  ValidityFeatureExtractResult *out = (gpointer) 1;
  g_assert_cmpint (validity_feature_extract (raw, length, r, &out), ==, status);
  g_assert_null (out);
}

static void
invalid_inputs (void)
{
  Fabricated f = fabricated (); bind (&f);
  guint8 raw[8064] = { 0 };
  refused (NULL, 8064, &f.resources, VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
  refused (raw, 8063, &f.resources, VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
  refused (raw, 8065, &f.resources, VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
  refused (raw, 8064, NULL, VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
  g_assert_cmpint (validity_feature_extract (raw, 8064, &f.resources, NULL), ==,
                   VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
  ValidityFeatureExtractResources r = f.resources;
  r.orientation_weight_count = 48;
  refused (raw, 8064, &r, VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
  r = f.resources; r.cosine = NULL;
  refused (raw, 8064, &r, VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
  r = f.resources; r.sine_count = 361;
  refused (raw, 8064, &r, VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
  r = f.resources; r.region_count = 28;
  refused (raw, 8064, &r, VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
  r = f.resources; r.pair_count = 129;
  refused (raw, 8064, &r, VALIDITY_FEATURE_EXTRACT_INVALID_INPUT);
}

static void
domain_guards (void)
{
  Fabricated f = fabricated (); bind (&f);
  guint8 raw[8064]; noise (raw);
  const guint64 bad[] = { 0, G_GUINT64_CONSTANT (0x8000000000000000),
      G_GUINT64_CONSTANT (0xbff0000000000000), G_GUINT64_CONSTANT (0x7ff0000000000000),
      G_GUINT64_CONSTANT (0x7ff8000000000001) };
  for (guint i = 0; i < G_N_ELEMENTS (bad); i++)
    {
      ValidityFeatureExtractResources r = f.resources;
      r.angle_divisor_bits = bad[i];
      refused (raw, 8064, &r, VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED);
      r = f.resources; r.final_angle_multiplier_bits = bad[i];
      refused (raw, 8064, &r, VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED);
    }
  f.pairs[127][1] = 58;
  refused (raw, 8064, &f.resources, VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED);
  f.pairs[127][1] = -1;
  refused (raw, 8064, &f.resources, VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED);
  f.pairs[127][1] = 0; f.regions[28][0] = 3;
  refused (raw, 8064, &f.resources, VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED);
  f.regions[28][0] = 0; f.regions[28][1] = -8;
  refused (raw, 8064, &f.resources, VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED);
  f.regions[28][1] = 3;
  refused (raw, 8064, &f.resources, VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED);
  f.regions[28][1] = -7;
  /* Valid finite resources whose dynamic float/index domain is unsupported. */
  f.resources.angle_divisor_bits = 1;
  refused (raw, 8064, &f.resources, VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED);
  f.resources.angle_divisor_bits = G_GUINT64_CONSTANT (0x41cdcd6500000000);
  f.resources.final_angle_multiplier_bits = G_GUINT64_CONSTANT (0x7fefffffffffffff);
  refused (raw, 8064, &f.resources, VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED);
}

static void
environment_guards (void)
{
  Fabricated f = fabricated (); bind (&f);
  guint8 raw[8064]; noise (raw);
  fenv_t saved;
  g_assert_cmpint (fegetenv (&saved), ==, 0);
  guint csr = _mm_getcsr (); guint16 cw;
  __asm__ volatile ("fnstcw %0" : "=m" (cw));
  const guint masks[] = { 0x2000, 0x8000, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000 };
  for (guint i = 0; i < G_N_ELEMENTS (masks); i++)
    {
      feclearexcept (FE_ALL_EXCEPT);
      guint changed = i < 3 ? (csr | masks[i]) : ((csr & ~masks[i]) & ~0x3f);
      _mm_setcsr (changed);
      ValidityFeatureExtractResult *out = (gpointer) 1;
      ValidityFeatureExtractStatus status = validity_feature_extract (raw, 8064, &f.resources, &out);
      guint after = _mm_getcsr ();
      fesetenv (&saved);
      g_assert_cmpint (status, ==, VALIDITY_FEATURE_EXTRACT_ENVIRONMENT_UNSUPPORTED);
      g_assert_null (out); g_assert_cmphex (after, ==, changed);
    }
  for (guint i = 0; i < 7; i++)
    {
      feclearexcept (FE_ALL_EXCEPT);
      guint16 changed = i == 6 ? (cw | 0x400) : (cw & ~(1u << i));
      __asm__ volatile ("fldcw %0" : : "m" (changed));
      ValidityFeatureExtractResult *out = (gpointer) 1;
      ValidityFeatureExtractStatus status = validity_feature_extract (raw, 8064, &f.resources, &out);
      guint16 after;
      __asm__ volatile ("fnstcw %0" : "=m" (after));
      fesetenv (&saved);
      g_assert_cmpint (status, ==, VALIDITY_FEATURE_EXTRACT_ENVIRONMENT_UNSUPPORTED);
      g_assert_null (out); g_assert_cmphex (after, ==, changed);
    }
  g_autoptr(ValidityFeatureExtractResult) result = extract (raw, &f);
  guint16 after;
  __asm__ volatile ("fnstcw %0" : "=m" (after));
  g_assert_cmphex (after, ==, cw);
  g_assert_cmphex (_mm_getcsr () & ~0x3f, ==, csr & ~0x3f);
  fesetenv (&saved);
}

static void
allocation_guards (void)
{
  Fabricated f = fabricated (); bind (&f);
  guint8 raw[8064]; noise (raw);
  for (guint i = 1; i <= 2; i++)
    {
      allocation_call = 0; fail_call = i;
      refused (raw, 8064, &f.resources, VALIDITY_FEATURE_EXTRACT_ALLOCATION_FAILURE);
      g_assert_cmpuint (allocation_call, ==, 2);
    }
  fail_call = 0;
  g_autoptr(ValidityFeatureExtractResult) result = extract (raw, &f);
  validity_feature_extract_result_free (NULL);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/feature-extract/analytic-owned", analytic_and_ownership);
  g_test_add_func ("/feature-extract/mathematical-profile", mathematical_profile);
  g_test_add_func ("/feature-extract/invalid", invalid_inputs);
  g_test_add_func ("/feature-extract/domain", domain_guards);
  g_test_add_func ("/feature-extract/environment", environment_guards);
  g_test_add_func ("/feature-extract/allocation", allocation_guards);
  return g_test_run ();
}
