/* Generated structurally admitted calibration resources and plaintext replies.
 * Shared by calibration-child and native-parent proofs, no vendor payloads.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once
static void put16 (guint8 *p, guint v) { p[0] = v; p[1] = v>>8; }
static void put32 (guint8 *p, guint32 v) { for (guint i = 0; i<4; i++) p[i] = v>>(8*i); }

static void
test_calibration_resources (guint8 template[1688], guint8 static_data[56], ValidityCaptureResources *resources)
{
  memset (template,0,1688);
  memset (static_data,0,56);
  /* Independent zero register tables with explicit command markers; no vendor
   * resource is copied. This recipe satisfies the existing structural owner. */
  const guint16 layout[][2] = {
    {0x23, 0}, {0x20, 8}, {0x32, 92}, {0x33, 40}, {0x32, 64},
    {0x33, 868}, {0x32, 12}, {0x34, 536}, {0x42, 8}, {0x2f, 4},
    {0x29, 4}, {0x35, 4}
  };
  guint at = 0;
  for (guint i = 0; i<G_N_ELEMENTS (layout); i++)
    {
      guint8 *body = template+at+4;
      put16 (template+at, layout[i][0]);
      put16 (template+at+2, layout[i][1]);
      if (layout[i][0] == 0x2f) put32 (body, 56);
      if (layout[i][0] == 0x34)
        {
          const guint markers[] = {160, 172, 303, 412};
          for (guint j = 0; j<G_N_ELEMENTS (markers); j++) body[markers[j]] = 6;
          body[180] = 0x4f;
          body[183] = 0x50;
        }
      at += 4+layout[i][1];
    }
  *resources = (ValidityCaptureResources) {
    .template = {template, 1688}, .static_data = {static_data, 56},
    .word0e = 11, .word9c = 7, .threshold0 = 11, .threshold1 = 22,
    .byte3 = 33, .byte4 = 44
  };
}

static gsize
test_calibration_response (guint opcode, guint8 *p)
{
  memset (p, 0, 24576);
  if (opcode == 1)
    {
      put32 (p + 6, 154);
      p[10] = 6;
      p[11] = 20;
      p[13] = 0x33;
      p[17] = 1;
      return 18;
    }
  if (opcode == 0x75)
    return 10;
  if (opcode == 0x6f)
    {
      put32 (p + 6, 2);
      put16 (p + 14, 60);
      put32 (p + 18, VALIDITY_CALIBRATION_S68_KEY);
      for (guint i = 0; i < 56; i++)
        p[26 + i] = i;
      put16 (p + 86, 724);
      put32 (p + 90, VALIDITY_CALIBRATION_REFERENCE_KEY);
      return 818;
    }
  if (opcode == 2)
    {
      put32 (p + 2, 0x30000288);
      put32 (p + 6, 134);
      return 2154;
    }
  if (opcode == 0x1a)
    {
      p[0] = 0x91;
      p[1] = 4;
    }
  return 2;
}
