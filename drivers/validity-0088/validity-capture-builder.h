/* Pure capture-program construction for validity-0088.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once

#include <glib.h>

#define VALIDITY_ROM_INFO_RAW_MAX 64

typedef struct {
  gboolean valid;
  guint32  timestamp;
  guint32  build;
  guint8   major;
  guint8   minor;
  guint8   product;
  guint8   u1;
  guint8   raw[VALIDITY_ROM_INFO_RAW_MAX];
  gsize    raw_len;
} ValidityRomInfo;

typedef struct {
  const guint8 *data;
  gsize         length;
} ValidityCaptureSpan;

typedef struct {
  ValidityCaptureSpan template;
  ValidityCaptureSpan static_data;
  guint16 word0e;
  guint16 word9c;
  guint16 threshold0;
  guint16 threshold1;
  guint8  byte3;
  guint8  byte4;
} ValidityCaptureResources;

/* Structural resource admission only, on an immutable local template copy.
 * Does not establish resource provenance or construct a command. */
gboolean validity_capture_resources_validate_rom33 (const ValidityCaptureResources *resources,
                                                    GError **error);
gboolean validity_rom_info_is_supported_capture_family (const ValidityRomInfo *rom_info);

typedef struct {
  ValidityCaptureSpan s68;
  ValidityCaptureSpan s80;
  ValidityCaptureSpan baseline;
  guint16 rows;                 /* Independent header rows: 0 or 56. */
  guint32 argument6;            /* 1 for enrollment: control bit 0x01. */
  /* Control bit 0x20, which Windows sets for every enrollment capture
   * (control 0x23): the reader holds `03 41 03` until the finger has settled
   * and then reports the image (study GAPS-CLOSED "dev+0x143"; live
   * 2026-12-15, 15 enrollment captures with no image-less ending). */
  gboolean enrollment_hold;
  /* Control bit 0x10 (Windows flag 0x100000): the finger-up detection program
   * Windows sends, with argument6 = 1, as control 0x13 before a verify or
   * identify capture that closely follows the last one (RECONCILED §2.5). */
  gboolean finger_up;
  guint32 c230;
  guint32 c234;
  guint32 c238;
} ValidityCaptureInputs;

/* Selected ordinary selector2449/ROM33/family6/revision20, mode4, flags0xc30,
 * C294=2/C4c=0/C23c=1, stride152, nonnull state and NULL properties. Fixed
 * resource relations are gain10/divisor4/word12=56/word32=144/byte14=2.
 * Exactly the selected 1688-byte template layout and static56 are admitted.
 * S68 is nonconstant56; S80 and the independent mandatory baseline are8512.
 * Span lengths supply the selected S70/S88 and baseline152x56 geometry.
 * All inputs are borrowed immutable spans for the synchronous call; nothing
 * is retained or mutated. Return independent g_free-owned bytes. Every
 * failure returns NULL and, when out_len is supplied, sets it to zero.
 * This function acquires no resources and performs no device/session IO.
 */
guint8 *validity_capture_build_rom33 (const ValidityCaptureResources *resources,
                                     const ValidityCaptureInputs    *inputs,
                                     gsize                          *out_len,
                                     GError                        **error);

/* Selected calibration mode0/flags0x430/operation02, argument6=0,
 * C294=2/C4c=1, stride152/header rows337, nonnull state, NULL properties.
 * Same admitted template1688/static56 and nonconstant S68 of56 bytes as the
 * ordinary builder; S80 is either exactly {NULL,0} or a span of8512 bytes.
 * Supplied S80 adds36 column records and the template post-edit, without a
 * baseline or ordinary configuration/mode2 nodes. Caller establishes that
 * later S80 is accepted calibration state; this function only builds bytes.
 * Borrowed immutable spans are not retained. Return independent g_free-owned
 * bytes; every failure returns NULL and clears supplied out_len. No IO.
 */
guint8 *validity_capture_build_calibration_rom33 (ValidityCaptureSpan template,
                                                 ValidityCaptureSpan static_data,
                                                 ValidityCaptureSpan s68,
                                                 ValidityCaptureSpan s80,
                                                 gsize              *out_len,
                                                 GError            **error);

gboolean validity_parse_rom_info_response (ValidityRomInfo *rom_info,
                                           const guint8    *plain,
                                           gsize            plain_len,
                                           GError         **error);
