/*
 * validity-commands.c — wire-byte framers + handshake/identify builders.
 *
 * Mirrors handoff/python/verimark_proto.py.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#define FP_COMPONENT "validity"

#include "drivers_api.h"
#include "validity.h"

#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <time.h>

/* ===========================================================================
 * Wire-byte framer
 *
 * The 0088 driver's outer envelope is exactly one byte (the opcode).
 * FUN_180083670(opcode, len) allocates a buffer with buf[0] = opcode;
 * the wrapper then memcpys the payload to buf[1..].
 * ========================================================================= */

guint8 *
validity_wrap_wire_frame (guint8        opcode,
                          const guint8 *payload,
                          gsize         payload_len,
                          gsize        *out_len)
{
  guint8 *buf = g_malloc (1 + payload_len);
  buf[0] = opcode;
  if (payload_len > 0)
    memcpy (buf + 1, payload, payload_len);
  *out_len = 1 + payload_len;
  return buf;
}

/* ===========================================================================
 * Client random
 *
 * Per FUN_180076050 (ClientHello builder):
 *   bytes 0..3:  gmt_unix_time (big-endian seconds since epoch)
 *   bytes 4..31: 28 random bytes from a CSPRNG
 * ========================================================================= */

static gboolean
make_client_random (guint8 out[32])
{
  guint32 now = (guint32) time (NULL);
  out[0] = (now >> 24) & 0xff;
  out[1] = (now >> 16) & 0xff;
  out[2] = (now >>  8) & 0xff;
  out[3] =  now        & 0xff;
  if (RAND_bytes (out + 4, 28) != 1)
    {
      OPENSSL_cleanse (out, 32);
      return FALSE;
    }
  return TRUE;
}

/* ===========================================================================
 * ClientHello builder
 *
 * Wire format:
 *   44 00 00 00                   client direction prefix (handshake only)
 *   16 03 03 LL LL                 TLS record header (handshake / TLS 1.2 / length)
 *     01 00 00 LL                  handshake msg: ClientHello + 3-byte length
 *       03 03                      client_version
 *       <32 B client_random>
 *       <1 B session_id_len> <session_id>
 *       <2 B suites_len> <suites...>
 *       <1 B compression_len> <compression methods...>
 *       <2 B extensions_len> <extensions...>
 *
 * Cipher suites offered:
 *   0xc005 (TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA — selected by device)
 *   0x003d (TLS_RSA_WITH_AES_256_CBC_SHA256)
 *   0x008d (TLS_PSK_WITH_AES_256_CBC_SHA)
 * ========================================================================= */

guint8 *
validity_build_client_hello (ValiditySession *session, gsize *out_len)
{
  guint8 client_random[32];
  *out_len = 0;
  if (!make_client_random (client_random))
    return NULL;
  memcpy (session->client_random, client_random, sizeof (client_random));
  OPENSSL_cleanse (client_random, sizeof (client_random));

  /* 2. ClientHello body. Four Synaptics deviations from RFC 5246 §7.4.1.2
   *    (a generic ClientHello triggers a fatal `illegal_parameter` alert
   *    from the device):
   *      (a) session_id = 7 zero bytes, NOT empty.
   *      (b) compression_methods_length = 0 with no method bytes
   *          (RFC requires ≥ 1).
   *      (c) declared extensions_length = sizeof(extensions) - 2.
   *      (d) the only "interesting" extension is type 0x0004 (truncated_hmac)
   *          carrying value 0x0017 — Synaptics overloads it to advertise
   *          P-256; standard supported_groups (0x000a) is NOT used. */
  static const guint8 extensions[] = {
    /* ext type 0x0004 (truncated_hmac), length 2, value 0x0017 — Synaptics */
    0x00, 0x04, 0x00, 0x02, 0x00, 0x17,
    /* ext type 0x000b (ec_point_formats), length 2, value 01 00 (uncompressed) */
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
  };
  static const guint8 session_id[] = { 0, 0, 0, 0, 0, 0, 0 };
  static const guint16 suites[] = { 0xc005, 0x003d, 0x008d };
  guint16 suites_len = sizeof (suites);  /* = 6 */
  guint16 declared_ext_len = sizeof (extensions) - 2;  /* Synaptics: -2 */

  gsize body_len =
      2                                    /* client_version */
    + 32                                   /* client_random */
    + 1 + sizeof (session_id)              /* session_id_length + session_id */
    + 2 + suites_len                       /* suites */
    + 1                                    /* comp_methods_length=0, no methods */
    + 2 + sizeof (extensions);             /* declared ext_len + (-2-undercount) data */

  /* Handshake header: type + 3-byte length */
  gsize handshake_len = 4 + body_len;

  /* Record header: type + version + 2-byte length */
  gsize record_len = 5 + handshake_len;
  gsize wire_len   = 4 + record_len;       /* with client prefix */

  guint8 *wire = g_malloc (wire_len);
  guint8 *p    = wire;

  memcpy (p, validity_client_handshake_prefix, 4);  p += 4;

  /* Record header */
  *p++ = VALIDITY_CT_HANDSHAKE;
  *p++ = (VALIDITY_TLS_VERSION >> 8) & 0xff;
  *p++ = VALIDITY_TLS_VERSION & 0xff;
  *p++ = (handshake_len >> 8) & 0xff;
  *p++ = handshake_len & 0xff;

  /* Handshake header */
  *p++ = VALIDITY_HS_CLIENT_HELLO;
  *p++ = (body_len >> 16) & 0xff;
  *p++ = (body_len >>  8) & 0xff;
  *p++ = body_len & 0xff;

  /* Body */
  *p++ = (VALIDITY_TLS_VERSION >> 8) & 0xff;
  *p++ = VALIDITY_TLS_VERSION & 0xff;
  memcpy (p, session->client_random, 32);  p += 32;
  *p++ = sizeof (session_id);
  memcpy (p, session_id, sizeof (session_id));  p += sizeof (session_id);
  *p++ = (suites_len >> 8) & 0xff;
  *p++ = suites_len & 0xff;
  for (gsize i = 0; i < G_N_ELEMENTS (suites); ++i) {
    *p++ = (suites[i] >> 8) & 0xff;
    *p++ = suites[i] & 0xff;
  }
  *p++ = 0;  /* compression_methods length = 0 (deviation b) */
  *p++ = (declared_ext_len >> 8) & 0xff;   /* deviation c: -2 */
  *p++ =  declared_ext_len & 0xff;
  memcpy (p, extensions, sizeof (extensions));  p += sizeof (extensions);

  g_assert (p == wire + wire_len);

  *out_len = wire_len;
  return wire;
}

/* Build the enroll-session-start command (wire byte 0x1A). Per
 * and the live capture-03 trace, sent BEFORE 0x50 when
 * starting an enrollment flow. 1-byte wire, like 0x50. */
guint8 *
validity_build_enroll_session_command (gsize *out_len)
{
  return validity_wrap_wire_frame (VALIDITY_OP_ENROLL_SESSION, NULL, 0, out_len);
}

guint8 *
validity_build_enroll_read_image_command (guint32 mode,
                                          gsize  *out_len)
{
  guint8 payload[4];

  payload[0] = mode & 0xff;
  payload[1] = (mode >> 8) & 0xff;
  payload[2] = (mode >> 16) & 0xff;
  payload[3] = (mode >> 24) & 0xff;

  return validity_wrap_wire_frame (VALIDITY_OP_ENROLL_READ_IMAGE,
                                   payload, sizeof (payload), out_len);
}

#ifdef VALIDITY0088_RESEARCH
/* ===========================================================================
 * SPI flash commands (Phase 7 / FINISH_PAIRING.md)
 *
 * Decompiled references:
 *   FUN_18004e650 + FUN_18007f890: 0x3f partition erase
 *   FUN_18004ead0 + FUN_18007faf0: 0x41 partition write
 *   FUN_18004edd0 + FUN_18007fc70: 0x42 partition signature attach
 *
 * python-validity sanity check:
 *   erase_flash(partition)  -> pack('<BB', 0x3f, partition)
 *   write_flash(part, off)  -> pack('<BBBHLL', 0x41, part, 1, 0, off, len) + data
 *   write_fw_signature(...) -> pack('<BBxH', 0x42, part, len(sig)) + sig
 * ========================================================================= */

guint8 *
validity_build_flash_erase_command (guint8  partition_id,
                                    gsize  *out_len)
{
  guint8 payload[1] = { partition_id };

  return validity_wrap_wire_frame (VALIDITY_OP_FLASH_ERASE,
                                   payload, sizeof (payload), out_len);
}

guint8 *
validity_build_flash_write_command (guint8        partition_id,
                                    guint32       offset,
                                    const guint8 *data,
                                    gsize         len,
                                    gsize        *out_len)
{
  guint8 *buf;

  g_return_val_if_fail (data != NULL || len == 0, NULL);
  g_return_val_if_fail (len <= G_MAXUINT32, NULL);

  buf = g_malloc0 (13 + len);
  buf[0] = VALIDITY_OP_FLASH_WRITE;
  buf[1] = partition_id;
  buf[2] = 0x01;  /* python-validity uses mode/access byte 1 */
  /* buf[3..4] intentionally zero: u16 padding field */
  buf[5] = (guint8) (offset & 0xff);
  buf[6] = (guint8) ((offset >> 8) & 0xff);
  buf[7] = (guint8) ((offset >> 16) & 0xff);
  buf[8] = (guint8) ((offset >> 24) & 0xff);
  buf[9] = (guint8) (len & 0xff);
  buf[10] = (guint8) ((len >> 8) & 0xff);
  buf[11] = (guint8) ((len >> 16) & 0xff);
  buf[12] = (guint8) ((len >> 24) & 0xff);

  if (len > 0)
    memcpy (buf + 13, data, len);

  *out_len = 13 + len;
  return buf;
}

guint8 *
validity_build_flash_sign_command (guint8        partition_id,
                                   const guint8 *signature,
                                   gsize         signature_len,
                                   gsize        *out_len)
{
  guint8 *buf;

  g_return_val_if_fail (signature != NULL || signature_len == 0, NULL);
  g_return_val_if_fail (signature_len <= G_MAXUINT16, NULL);

  buf = g_malloc0 (5 + signature_len);
  buf[0] = VALIDITY_OP_FLASH_SIGN;
  buf[1] = partition_id;
  /* buf[2] intentionally zero: python-validity's '<BBxH' pad byte */
  buf[3] = (guint8) (signature_len & 0xff);
  buf[4] = (guint8) ((signature_len >> 8) & 0xff);

  if (signature_len > 0)
    memcpy (buf + 5, signature, signature_len);

  *out_len = 5 + signature_len;
  return buf;
}

#endif /* VALIDITY0088_RESEARCH */

/* Fixed blue-ready command from OUT_024_app.bin / python-validity
 * glow_start_scan; preserve all 125 bytes. */
#define LED_PAYLOAD_LEN 125U
static const guint8 led_blue_scan_setup_template[LED_PAYLOAD_LEN] = {
  0x39, 0x20, 0xbf, 0x02, 0x00, 0xff, 0xff, 0x00,
  0x00, 0x01, 0xbf, 0x00, 0x20, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0xbf, 0xbf, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00,
  0x00, 0x00, 0xbf, 0x00, 0x20, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00
};

guint8 *
validity_build_enroll_scan_setup_command (gsize   *out_len,
                                          GError **error)
{
  (void) error;
  *out_len = sizeof (led_blue_scan_setup_template);
  return g_memdup2 (led_blue_scan_setup_template,
                    sizeof (led_blue_scan_setup_template));
}
