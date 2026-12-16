/*
 * validity-capture-builder.c - constructed 0088 capture-program payload.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#define FP_COMPONENT "validity"

#include <gio/gio.h>
#include <string.h>

#include "validity-capture-builder.h"

static guint16
read_be16 (const guint8 *data)
{
  return ((guint16) data[0] << 8) | data[1];
}

static guint32
read_le32 (const guint8 *data)
{
  return ((guint32) data[0]) |
         ((guint32) data[1] << 8) |
         ((guint32) data[2] << 16) |
         ((guint32) data[3] << 24);
}

gboolean
validity_rom_info_is_supported_capture_family (const ValidityRomInfo *rom_info)
{
  return rom_info != NULL &&
         rom_info->valid &&
         rom_info->build == 154 &&
         rom_info->major == 6 &&
         rom_info->minor == 20 &&
         rom_info->product == 0x33 &&
         rom_info->u1 == 1;
}

gboolean
validity_parse_rom_info_response (ValidityRomInfo *rom_info,
                                  const guint8    *plain,
                                  gsize            plain_len,
                                  GError         **error)
{
  const guint8 *body;

  g_return_val_if_fail (rom_info != NULL, FALSE);
  g_return_val_if_fail (plain != NULL, FALSE);

  if (plain_len < 18)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "RomInfo response too short: %zu B", plain_len);
      return FALSE;
    }

  if (read_be16 (plain) != 0 /* Protocol success status. */)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "RomInfo response status 0x%04x", read_be16 (plain));
      return FALSE;
    }

  memset (rom_info, 0, sizeof (*rom_info));
  body = plain + 2;

  rom_info->timestamp = read_le32 (body + 0x00);
  rom_info->build     = read_le32 (body + 0x04);
  rom_info->major     = body[0x08];
  rom_info->minor     = body[0x09];
  rom_info->product   = body[0x0b];
  rom_info->u1        = body[0x0f];
  rom_info->raw_len   = MIN (plain_len - 2, (gsize) VALIDITY_ROM_INFO_RAW_MAX);
  memcpy (rom_info->raw, body, rom_info->raw_len);
  rom_info->valid = TRUE;

  return TRUE;
}

static guint16
read_le16 (const guint8 *data)
{
  return data[0] | ((guint16) data[1] << 8);
}

static void
write_le16 (guint8 *data, guint16 value)
{
  data[0] = value;
  data[1] = value >> 8;
}

static void
write_le32 (guint8 *data, guint32 value)
{
  for (guint i = 0; i < 4; i++)
    data[i] = value >> (8 * i);
}

static gboolean
capture_invalid (GError **error, const gchar *reason)
{
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, reason);
  return FALSE;
}

static gboolean
span_has_size (ValidityCaptureSpan span, gsize size)
{
  return span.data != NULL && span.length == size;
}

/* Complete a3520/a33a0/a3270 byte-category framing. The selected absent46
 * supplies zero control counts: kind5 contributes zero expanded bytes.
 * Decode only facts used by the admission predicates; no command execution.
 */
static gboolean
command_facts_match (const guint8 *body, GError **error)
{
  guint expanded = 0, kind6_count = 0;
  guint offsets[3] = {0}, registers[3] = {0};
  gboolean seen[3] = {FALSE};
  const guint wanted_offsets[3] = {172, 303, 412};
  const guint wanted_registers[3] = {0, 181, 184};
  const guint32 addresses[3] = {0x800020fc, 0x8000203c, 0x80002040};

  for (guint at = 0; at < 536; )
    {
      guint8 c = body[at];
      guint kind, size;

      if (c <= 4)
        { kind = c; size = 1; }
      else if (c == 5 || c == 6 || c == 7)
        { kind = c; size = 2; }
      else if ((c & 0xfe) == 8 || (c & 0xfe) == 10)
        { kind = (c & 0xfe) == 8 ? 8 : 9; size = 2; }
      else if ((c & 0xfc) == 12)
        { kind = 10; size = 1; }
      else if ((c & 0xf8) == 16)
        { kind = 11; size = 3; }
      else if ((c & 0xe0) == 32)
        { kind = 12; size = 1; }
      else if ((c & 0xc0) == 64)
        { kind = 13; size = 3; }
      else if ((c & 0xc0) == 128 || (c & 0xc0) == 192)
        { kind = (c & 0xc0) == 128 ? 14 : 15; size = kind == 14 ? 1 : 2; }
      else
        return capture_invalid (error, "unsupported ROM33 command record");

      if (size > 536 - at)
        return capture_invalid (error, "truncated ROM33 command record");
      if (kind == 6)
        {
          kind6_count++;
          if (kind6_count >= 2 && kind6_count <= 4)
            offsets[kind6_count - 2] = expanded;
        }
      if (kind == 13)
        for (guint i = 0; i < 3; i++)
          if (!seen[i] && 0x80002000u + 4u * (c & 63) == addresses[i])
            {
              registers[i] = at + 1;
              seen[i] = TRUE;
            }
      if (kind != 5)
        expanded += size;
      at += size;
    }

  if (memcmp (offsets, wanted_offsets, sizeof (offsets)) != 0 ||
      memcmp (registers, wanted_registers, sizeof (registers)) != 0)
    return capture_invalid (error, "unsupported ROM33 command offsets");
  return TRUE;
}

static void
prefix_edit (guint8 *body)
{
  for (guint at = 0; 536 - at >= 3; )
    {
      if ((body[at] & 0xf8) == 0x10)
        {
          if (body[at + 2] > 1)
            {
              body[at + 2] = body[at + 2] * 2;
              body[at + 1]++;
            }
          at += 3;
        }
      else if (body[at] == 0)
        at++;
      else if (body[at] == 7)
        at += 2;
      else
        break;
    }
}

/* The order/length allowlist fixes singleton34/35/2f and absent2a/2c/30/46.
 * Scan every supplied register table, including tables after a match, before
 * admitting the final stage's missing8000203c early exit. UInt32 addition
 * intentionally wraps just as the source lookup does.
 */
static gboolean
admit_template (guint8 *template, guint *command_at, GError **error)
{
  static const guint16 layout[][2] = {
    {0x23, 0}, {0x20, 8}, {0x32, 92}, {0x33, 40}, {0x32, 64},
    {0x33, 868}, {0x32, 12}, {0x34, 536}, {0x42, 8}, {0x2f, 4},
    {0x29, 4}, {0x35, 4},
  };
  guint at = 0;
  gboolean found_final = FALSE;

  for (guint i = 0; i < G_N_ELEMENTS (layout); i++)
    {
      guint tag = layout[i][0], length = layout[i][1];
      guint8 *body;

      if (at + 4 > 1688 || read_le16 (template + at) != tag ||
          read_le16 (template + at + 2) != length || length > 1688 - at - 4)
        return capture_invalid (error, "unsupported ROM33 template layout");
      body = template + at + 4;
      if (tag == 0x20)
        {
          if (length < 8)
            return capture_invalid (error, "truncated ROM33 register");
          found_final |= read_le32 (body) == 0x8000203c;
        }
      else if (tag == 0x32 || tag == 0x33)
        {
          guint step = tag == 0x32 ? 4 : 6;
          guint32 base = read_le32 (body);
          if (length < 4 + step || (length - 4) % step != 0)
            return capture_invalid (error, "malformed ROM33 register table");
          for (guint offset = 4; offset < length; offset += step)
            found_final |= (guint32) (base + read_le16 (body + offset)) == 0x8000203c;
        }
      else if (tag == 0x34)
        *command_at = at + 4;
      else if (tag == 0x2f && read_le32 (body) != 56)
        return capture_invalid (error, "unsupported ROM33 tag2f row count");
      at += 4 + length;
    }
  if (at != 1688 || found_final)
    return capture_invalid (error, "ROM33 final register edit is not admitted");
  prefix_edit (template + *command_at);
  return command_facts_match (template + *command_at, error);
}

static guint8
scale_sample (guint8 sample)
{
  /* Signed C division truncates toward zero, before signed saturation. */
  gint value = ((gint) sample - 128) * 10 / 4;
  return (guint8) CLAMP (value, -128, 127);
}

gboolean
validity_capture_resources_validate_rom33 (const ValidityCaptureResources *resources,
                                           GError **error)
{
  guint8 template[1688];
  guint command_at = 0;

  if (resources == NULL || !span_has_size (resources->template, 1688) ||
      !span_has_size (resources->static_data, 56))
    return capture_invalid (error, "unsupported ROM33 resource extent");
  memcpy (template, resources->template.data, sizeof (template));
  return admit_template (template, &command_at, error);
}

static gboolean
compress_s68 (ValidityCaptureSpan s68, guint8 compressed[56],
              guint *bits, guint8 *minimum, guint *compressed_len,
              GError **error)
{
  guint8 maximum = 0;
  if (!span_has_size (s68, 56))
    return capture_invalid (error, "unsupported ROM33 S68 extent");
  *minimum = 255;
  *bits = 0;
  memset (compressed, 0, 56);
  for (guint i = 0; i < 56; i++)
    {
      *minimum = MIN (*minimum, s68.data[i]);
      maximum = MAX (maximum, s68.data[i]);
    }
  if (*minimum == maximum)
    return capture_invalid (error, "constant ROM33 S68 compression is not admitted");
  for (guint range = maximum - *minimum; range != 0; range >>= 1)
    (*bits)++;
  *compressed_len = (*bits * 56 + 7) / 8;
  for (guint i = 0; i < 56; i++)
    {
      guint value = s68.data[i] - *minimum;
      guint byte = i * *bits / 8, shift = i * *bits % 8;
      compressed[byte] |= value << shift;
      if (8 - shift < *bits)
        compressed[byte + 1] |= value >> (8 - shift);
    }
  return TRUE;
}

static void
post_edit (guint8 *body, ValidityCaptureSpan s80)
{
  if (s80.data == NULL)
    return;
  for (guint i = 0; i < 144; i++)
    {
      guint row = 18 + 10 * (i / 48);
      guint8 sample = scale_sample (s80.data[row * 152 + 8 + i]);
      body[i] = sample == 5 ? 4 : sample;
    }
}

static void
write_configuration (guint8 *out, const ValidityCaptureInputs *inputs)
{
  guint32 difference = inputs->c234 - inputs->c230;
  guint32 product = (100u - inputs->c238) * difference;
  guint32 value = product / 100u + inputs->c230;

  write_le16 (out, 0x26);
  write_le16 (out + 2, 40);
  write_le16 (out + 4, 0xb2fb);
  write_le16 (out + 6, 15);
  write_le16 (out + 10, 15);
  write_le32 (out + 12, 0x30);
  write_le32 (out + 16, value + 0x20000u);
  write_le32 (out + 20, value + 0x9ffe0u);
  write_le32 (out + 24, 0x8001);
  write_le32 (out + 28, 0x20a);
  write_le32 (out + 32, 0x190b);
  write_le16 (out + 36, 0xc350);
  write_le16 (out + 38, 0xea60);
  out[40] = 1;
  out[41] = 9;
  out[42] = 16;
}

static void
write_mode2 (guint8 *out, const ValidityCaptureResources *resources,
             const ValidityCaptureInputs *inputs)
{
  write_le16 (out, 0x2e);
  write_le16 (out + 2, 28);
  write_le16 (out + 4, 2);
  write_le16 (out + 6, 24);
  write_le32 (out + 8, (inputs->argument6 == 1 ? 3 : 2) | (inputs->enrollment_hold ? 0x20 : 0) |
                       (inputs->finger_up ? 0x10 : 0));
  write_le16 (out + 12, 144);
  write_le16 (out + 14, 56);
  write_le16 (out + 16, resources->word0e);
  write_le16 (out + 18, resources->word9c);
  write_le16 (out + 20, resources->threshold0);
  write_le16 (out + 22, resources->threshold1);
  out[24] = 60;
  out[25] = 50;
  out[26] = 50;
  out[27] = resources->byte3;
  out[28] = resources->byte4;
  out[29] = 10;
  out[30] = 2;
  out[31] = 2;
}

/* Six base tuples and, with S80, 36 column tuples. Base tuples are secondary;
 * row-table payloads are normal and already four-byte aligned. Secondary
 * packing headers precede each payload; padding follows their combined data.
 */
static gsize
write_translation (guint8 *out, ValidityCaptureSpan static_data,
                   ValidityCaptureSpan s80,
                   const guint8 *compressed, guint compressed_len,
                   guint bits, guint8 minimum)
{
  static const guint32 operations[6] = {0xff, 0xff, 0xff, 0xffff, 0xffff, 0xff};
  static const guint32 flags[6] = {
    0x072000ad, 0x073000b5, 0x074000b8, 0x4750012f, 0x4760019c, 0x17700374,
  };
  guint secondary_len = (80 + 2 * compressed_len + 3) & ~3u;
  guint columns = s80.data != NULL ? 36 : 0;
  guint count = 6 + columns, body30_len = 4 + count * 8 + columns * 224;
  guint at = 0;

  write_le16 (out, 0x44);
  write_le16 (out + 2, 4);
  write_le32 (out + 4, 1);
  write_le16 (out + 8, 0x30);
  write_le16 (out + 10, body30_len);
  write_le32 (out + 12, count);
  at = 16;
  for (guint i = 0; i < count; i++)
    {
      write_le32 (out + at, i < 6 ? operations[i] : 0xffffffff);
      write_le32 (out + at + 4, i < 6 ? flags[i] : 0x85000000 | (i - 6) * 4);
      at += 8;
    }
  for (guint column = 0; column < columns; column++)
    for (guint row = 0; row < 56; row++)
      for (guint byte = 0; byte < 4; byte++)
        out[at++] = scale_sample (s80.data[8 + column * 4 + row * 152 + byte]);
  write_le16 (out + at, 0x43);
  write_le16 (out + at + 2, secondary_len);
  at += 4;
  out[at] = 15;
  at += 4;
  memcpy (out + at, static_data.data, 56);
  at += 56;
  for (guint i = 0; i < 2; i++)
    {
      out[at] = (bits - 1) | 8;
      out[at + 1] = minimum;
      at += 4;
      memcpy (out + at, compressed, compressed_len);
      at += compressed_len;
    }
  at += 8;                       /* Empty475/476 payload packing headers. */
  out[at + 1] = 12;
  return 8 + 4 + body30_len + 4 + secondary_len;
}

guint8 *
validity_capture_build_rom33 (const ValidityCaptureResources *resources,
                              const ValidityCaptureInputs    *inputs,
                              gsize                          *out_len,
                              GError                        **error)
{
  guint8 template[1688], compressed[56], minimum;
  guint bits, command_at = 0, compressed_len, secondary_len;
  gsize translated_len, length, at;
  guint8 *out;

  if (out_len != NULL)
    *out_len = 0;
  if (out_len == NULL || resources == NULL || inputs == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "ROM33 resources, inputs and output length are required");
      return NULL;
    }
  if (!span_has_size (resources->template, 1688) ||
      !span_has_size (resources->static_data, 56) ||
      !span_has_size (inputs->s80, 8512) ||
      !span_has_size (inputs->baseline, 8512) ||
      (inputs->rows != 0 && inputs->rows != 56))
    {
      capture_invalid (error, "unsupported ROM33 resource/state/baseline extent or rows");
      return NULL;
    }
  if (!compress_s68 (inputs->s68, compressed, &bits, &minimum, &compressed_len, error))
    return NULL;
  memcpy (template, resources->template.data, sizeof (template));
  if (!admit_template (template, &command_at, error))
    return NULL;

  secondary_len = (80 + 2 * compressed_len + 3) & ~3u;
  translated_len = 8420 + secondary_len;
  length = 5 + 1688 + 4 + 44 + 32 + 4 + translated_len + 8520;
  if (length % 64 == 0)
    length += 4;
  out = g_try_malloc0 (length);
  if (out == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NO_SPACE,
                           "unable to allocate ROM33 capture command");
      return NULL;
    }

  /* Only the template copy is edited; records still read immutable S80. */
  post_edit (template + command_at, inputs->s80);
  out[0] = 2;
  write_le16 (out + 1, 152);
  write_le16 (out + 3, inputs->rows);
  memcpy (out + 5, template, sizeof (template));
  at = 5 + sizeof (template);
  write_le16 (out + at, 0x17);
  at += 4;
  write_configuration (out + at, inputs);
  at += 44;
  write_mode2 (out + at, resources, inputs);
  at += 32;
  write_le16 (out + at, 0x47);
  at += 4;
  at += write_translation (out + at, resources->static_data, inputs->s80,
                           compressed, compressed_len, bits, minimum);
  write_le16 (out + at, 0x48);
  write_le16 (out + at + 2, 8516);
  write_le16 (out + at + 4, 152);
  write_le16 (out + at + 6, 56);
  memcpy (out + at + 8, inputs->baseline.data, 8512);
  *out_len = length;
  return out;
}

guint8 *
validity_capture_build_calibration_rom33 (ValidityCaptureSpan resource_template,
                                         ValidityCaptureSpan static_data,
                                         ValidityCaptureSpan s68,
                                         ValidityCaptureSpan s80,
                                         gsize              *out_len,
                                         GError            **error)
{
  guint8 template[1688], compressed[56], minimum;
  guint bits, compressed_len, command_at = 0;
  gsize length;
  guint8 *out;

  if (out_len != NULL)
    *out_len = 0;
  if (out_len == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                           "calibration command output length is required");
      return NULL;
    }
  if (!span_has_size (resource_template, 1688) || !span_has_size (static_data, 56) ||
      !((s80.data == NULL && s80.length == 0) || span_has_size (s80, 8512)))
    {
      capture_invalid (error, "unsupported calibration resource or optional S80 extent");
      return NULL;
    }
  if (!compress_s68 (s68, compressed, &bits, &minimum, &compressed_len, error))
    return NULL;
  memcpy (template, resource_template.data, sizeof (template));
  if (!admit_template (template, &command_at, error))
    return NULL;
  length = 1765 + ((80 + 2 * compressed_len + 3) & ~3u) + (s80.data != NULL ? 8352 : 0);
  out = g_try_malloc0 (length);
  if (out == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NO_SPACE,
                           "unable to allocate calibration command");
      return NULL;
    }
  post_edit (template + command_at, s80);
  out[0] = 2;
  write_le16 (out + 1, 152);
  write_le16 (out + 3, 337);
  memcpy (out + 5, template, sizeof (template));
  write_le16 (out + 1693, 0x17);
  write_translation (out + 1697, static_data, s80, compressed, compressed_len, bits, minimum);
  *out_len = length;
  return out;
}
