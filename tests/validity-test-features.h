/* Qualified mathematical-profile fixtures shared by pure and native-worker
 * proofs. Expected outputs are frozen from the existing component proof.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once
static void
test_feature_image (guint kind, guint8 raw[8064])
{
  guint32 state = 1;
  for (guint i = 0; i < 8064; i++)
    {
      if (kind == 0) raw[i] = 128;
      else if (kind == 1) raw[i] = (7 * (i % 144) + 11 * (i / 144)) % 256;
      else
        { state ^= state << 13; state ^= state >> 17; state ^= state << 5; raw[i] = state & 255; }
    }
}
static void
checksum32 (GChecksum *checksum, guint32 value)
{
  value = GUINT32_TO_LE (value);
  g_checksum_update (checksum, (const guchar *) &value, sizeof value);
}
static void
test_feature_expected (guint kind, const ValidityFeatureExtractResult *result)
{
  static const struct { guint count, boundary; const char *sha; } expected[] = {
    { 0, 0, "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc" },
    { 160, 78, "6c90e27ddba78838fa5bc9d02655092bfe092c69fb3c5800353d888914480477" },
    { 250, 125, "b384324fee80610815be5fa356206e11bc58e2ba6f3f8f2c58270896f9ecd9ea" },
  };
  g_assert_cmpuint (kind, <, G_N_ELEMENTS (expected));
  g_assert_nonnull (result);
  g_assert_cmpuint (result->count, ==, expected[kind].count);
  g_assert_cmpuint (result->class_boundary, ==, expected[kind].boundary);
  g_autoptr(GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  checksum32 (checksum, result->count); checksum32 (checksum, result->class_boundary);
  for (guint i = 0; i < result->count; i++)
    {
      const ValidityExtractedFeature *r = &result->records[i];
      checksum32 (checksum, r->x); checksum32 (checksum, r->y);
      checksum32 (checksum, r->class); checksum32 (checksum, r->strength);
      checksum32 (checksum, r->region); checksum32 (checksum, r->quality);
      checksum32 (checksum, r->angle);
      g_checksum_update (checksum, r->descriptor, sizeof r->descriptor);
    }
  g_assert_cmpstr (g_checksum_get_string (checksum), ==, expected[kind].sha);
}
