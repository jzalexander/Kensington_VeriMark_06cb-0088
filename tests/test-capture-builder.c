/* Wholly synthetic ROM33 resources and full-command expectations.
 * Recipe and golden hashes are from the independently reviewed explicit-input
 * reference freeze27aa0ed8f2df7ebb6b5364e1307477108afc43c9cc241501ee700bfb05c2b931.
 * No vendor payload, private input, resource acquisition or runtime file is used.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include <gio/gio.h>
#include <string.h>

#include "validity-capture-builder.h"

static gboolean fail_allocation;
gpointer __real_g_try_malloc0 (gsize size);
gpointer
__wrap_g_try_malloc0 (gsize size)
{
  return fail_allocation ? NULL : __real_g_try_malloc0 (size);
}

typedef struct {
  guint8 template[1688], static_data[56], s68[56], s80[8512], baseline[8512];
  ValidityCaptureResources resources;
  ValidityCaptureInputs inputs;
  guint command_at, tag2f_at;
} Fixture;

static guint16
le16 (const guint8 *p)
{
  return p[0] | (guint16) p[1] << 8;
}

static guint32
le32 (const guint8 *p)
{
  return p[0] | (guint32) p[1] << 8 | (guint32) p[2] << 16 | (guint32) p[3] << 24;
}

static void
put16 (guint8 *p, guint16 value)
{
  p[0] = value;
  p[1] = value >> 8;
}

static void
put32 (guint8 *p, guint32 value)
{
  for (guint i = 0; i < 4; i++)
    p[i] = value >> (8 * i);
}

/* Fabricated ramps, independent register-table values and explicit marker
 * witnesses. Table bodies have zero bases; no original template body is copied.
 */
static void
fixture_init (Fixture *f, guint seed, guint bits, guint minimum, guint rows,
              guint32 argument6, guint32 lo, guint32 hi, guint32 percent)
{
  const guint16 layout[][2] = {
    {0x23, 0}, {0x20, 8}, {0x32, 92}, {0x33, 40}, {0x32, 64},
    {0x33, 868}, {0x32, 12}, {0x34, 536}, {0x42, 8}, {0x2f, 4},
    {0x29, 4}, {0x35, 4},
  };
  guint at = 0, maximum = (1u << bits) - 1;
  memset (f, 0, sizeof (*f));
  for (guint i = 0; i < G_N_ELEMENTS (layout); i++)
    {
      guint tag = layout[i][0], size = layout[i][1];
      guint8 *body = f->template + at + 4;
      put16 (f->template + at, tag);
      put16 (f->template + at + 2, size);
      if (tag == 0x34)
        {
          const guint markers[] = {160, 172, 303, 412};
          const guint8 triplets[] = {0x10, 11, 3, 0x11, 13, 5, 0x12, 17, 7};
          f->command_at = at + 4;
          memcpy (body + 148, triplets, sizeof (triplets));
          for (guint j = 0; j < G_N_ELEMENTS (markers); j++)
            {
              body[markers[j]] = 6;
              body[markers[j] + 1] = markers[j] + seed;
            }
          body[180] = 0x4f; body[181] = seed; body[182] = seed + 1;
          body[183] = 0x50; body[184] = seed + 2; body[185] = seed + 3;
        }
      else if (tag == 0x2f)
        { f->tag2f_at = at + 4; put32 (body, 56); }
      else if (tag == 0x20)
        put32 (body + 4, seed * 123);
      else if (tag == 0x32 || tag == 0x33)
        {
          guint step = tag == 0x32 ? 4 : 6;
          for (guint j = 4; j < size; j += step)
            {
              put16 (body + j, j + seed);
              for (guint k = 2; k < step; k++)
                body[j + k] = j * 7 + k + seed;
            }
        }
      else
        for (guint j = 0; j < size; j++)
          body[j] = seed + j * 9;
      at += 4 + size;
    }
  g_assert_cmpuint (at, ==, sizeof (f->template));
  for (guint i = 0; i < 56; i++)
    {
      f->static_data[i] = i * 7 + seed;
      f->s68[i] = minimum + (i < 2 ? i * maximum : ((i - 2) * 13 + seed) % (maximum + 1));
    }
  for (guint i = 0; i < 8512; i++)
    {
      f->s80[i] = i * 17 + seed;
      f->baseline[i] = i * 29 + seed + 1;
    }
  f->resources = (ValidityCaptureResources) {
    .template = {f->template, sizeof (f->template)},
    .static_data = {f->static_data, sizeof (f->static_data)},
    .word0e = 11 + seed, .word9c = 7 + seed,
    .threshold0 = 11 + seed, .threshold1 = 22 + seed,
    .byte3 = 33 + seed, .byte4 = 44 + seed,
  };
  f->inputs = (ValidityCaptureInputs) {
    .s68 = {f->s68, sizeof (f->s68)}, .s80 = {f->s80, sizeof (f->s80)},
    .baseline = {f->baseline, sizeof (f->baseline)}, .rows = rows,
    .argument6 = argument6, .c230 = lo, .c234 = hi, .c238 = percent,
  };
}

static guint8 *
build (Fixture *f, gsize *length)
{
  GError *error = NULL;
  guint8 *out = validity_capture_build_rom33 (&f->resources, &f->inputs, length, &error);
  g_assert_no_error (error);
  g_assert_nonnull (out);
  return out;
}

static const guint8 *
find_body (const guint8 *out, gsize length, guint tag, guint *size)
{
  for (gsize at = 5; at + 4 <= length; )
    {
      guint body_size = le16 (out + at + 2);
      g_assert_cmpuint (at + 4 + body_size, <=, length);
      if (le16 (out + at) == tag)
        { *size = body_size; return out + at + 4; }
      at += 4 + body_size;
    }
  g_assert_not_reached ();
}

static void
test_goldens (void)
{
  const struct {
    guint seed, bits, minimum, rows;
    guint32 argument6, lo, hi, percent;
    gsize length;
    const gchar *hash;
  } cases[] = {
    {3, 1, 0, 0, 0, 100, 200, 40, 18813,
     "d5848988bd81501ac23101a9294bcb755928b638de9cad3fdb7680dcc273b70c"},
    {3, 1, 0, 56, 0, 100, 200, 40, 18813,
     "2da886b685e4a39a30ddb9d3ac3e7a34e1f2a466bd9eaa1a8a709c5b2490c6e2"},
    {9, 8, 0, 56, 1, 100, 200, 40, 18909,
     "fe19101c99e1591b87d25b0fec8fdf8c1c8def51530433ce1d8be84fef7d6347"},
    {5, 3, 50, 0, 0xffffffff, 0xfffffff0, 16, 101, 18841,
     "39db04b4efd0360e6de40c281eed894e24c833ab1bb268140476e4fc41f27b3b"},
  };
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      Fixture f;
      gsize length;
      fixture_init (&f, cases[i].seed, cases[i].bits, cases[i].minimum, cases[i].rows,
                    cases[i].argument6, cases[i].lo, cases[i].hi, cases[i].percent);
      g_autofree guint8 *out = build (&f, &length);
      g_autofree gchar *hash = g_compute_checksum_for_data (G_CHECKSUM_SHA256, out, length);
      g_assert_cmpuint (length, ==, cases[i].length);
      g_assert_cmpstr (hash, ==, cases[i].hash);
    }
}

/* Enrollment's control word: 0x02 | 0x01 (argument6 = 1) | 0x20 (hold).
 * The hold bit changes that one byte and nothing else. */
static void
test_enrollment_control (void)
{
  Fixture f;
  gsize plain_length, hold_length;
  fixture_init (&f, 3, 1, 0, 56, 1, 100, 200, 40);
  g_autofree guint8 *plain = build (&f, &plain_length);
  f.inputs.enrollment_hold = TRUE;
  g_autofree guint8 *hold = build (&f, &hold_length);
  g_assert_cmpuint (plain_length, ==, hold_length);
  guint differences = 0;
  for (gsize i = 0; i < plain_length; i++)
    if (plain[i] != hold[i])
      {
        differences++;
        g_assert_cmpuint (plain[i], ==, 0x03);
        g_assert_cmpuint (hold[i], ==, 0x23);
      }
  g_assert_cmpuint (differences, ==, 1);
}

static guint8
expected_scale (guint8 sample)
{
  gint magnitude = ABS ((gint) sample - 128) * 10 / 4;
  gint value = sample < 128 ? -magnitude : magnitude;
  return (guint8) MIN (127, MAX (-128, value));
}

static void
test_records_and_scalars (void)
{
  for (guint width = 1; width <= 8; width++)
    {
      Fixture f;
      gsize length;
      guint size;
      const guint8 *body;
      fixture_init (&f, 3, width, width < 8 ? 7 : 0, 0, 1, 100, 200, 40);
      f.resources.word0e = 0xffff; f.resources.word9c = 0x8123;
      f.resources.threshold0 = 0x8000; f.resources.threshold1 = 0xff01;
      f.resources.byte3 = 0xff; f.resources.byte4 = 0x80;
      g_autofree guint8 *out = build (&f, &length);
      body = find_body (out, length, 0x43, &size);
      g_assert_cmpmem (body + 4, 56, f.static_data, 56);
      /* Two independent compressed records unpack every width, including
       * nonzero minima and values crossing encoded byte boundaries. */
      for (guint repeat = 0; repeat < 2; repeat++)
        {
          const guint8 *packing = body + 60 + repeat * (4 + 7 * width);
          g_assert_cmpuint (packing[0], ==, (width - 1) | 8);
          g_assert_cmpuint (packing[1], ==, width < 8 ? 7 : 0);
          for (guint i = 0; i < 56; i++)
            {
              guint value = 0;
              for (guint b = 0; b < width; b++)
                value |= ((packing[4 + (i * width + b) / 8] >> ((i * width + b) % 8)) & 1) << b;
              g_assert_cmpuint (value + packing[1], ==, f.s68[i]);
            }
        }
      body = find_body (out, length, 0x30, &size);
      g_assert_cmpuint (le32 (body), ==, 42);
      for (guint column = 0; column < 36; column++)
        for (guint row = 0; row < 56; row++)
          for (guint b = 0; b < 4; b++)
            g_assert_cmpuint (body[340 + column * 224 + row * 4 + b], ==,
                             expected_scale (f.s80[8 + column * 4 + row * 152 + b]));
      body = find_body (out, length, 0x34, &size);
      for (guint i = 0; i < 144; i++)
        {
          guint8 value = expected_scale (f.s80[(18 + i / 48 * 10) * 152 + 8 + i]);
          g_assert_cmpuint (body[i], ==, value == 5 ? 4 : value);
        }
      const guint8 edited[] = {0x10, 12, 6, 0x11, 14, 10, 0x12, 18, 14};
      g_assert_cmpmem (body + 148, 9, edited, sizeof (edited));
      body = find_body (out, length, 0x2e, &size);
      g_assert_cmpuint (le32 (body + 4), ==, 3);
      g_assert_cmpuint (le16 (body + 12), ==, 0xffff);
      g_assert_cmpuint (le16 (body + 14), ==, 0x8123);
      g_assert_cmpuint (le16 (body + 16), ==, 0x8000);
      g_assert_cmpuint (le16 (body + 18), ==, 0xff01);
      g_assert_cmpuint (body[23], ==, 0xff);
      g_assert_cmpuint (body[24], ==, 0x80);
      body = find_body (out, length, 0x48, &size);
      g_assert_cmpmem (body + 4, 8512, f.baseline, 8512);
    }
}

static void
test_independent_rows_and_ownership (void)
{
  Fixture f;
  gsize length0, length56, length_again;
  fixture_init (&f, 3, 1, 0, 0, 0, 100, 200, 40);
  g_autofree guint8 *before = g_memdup2 (&f, sizeof (f));
  g_autofree guint8 *out0 = build (&f, &length0);
  g_autofree guint8 *again = build (&f, &length_again);
  g_assert_cmpmem (&f, sizeof (f), before, sizeof (f));
  g_assert_true (out0 != again);
  g_assert_cmpmem (out0, length0, again, length_again);
  f.inputs.rows = 56;
  g_autofree guint8 *out56 = build (&f, &length56);
  g_assert_cmpuint (length0, ==, length56);
  for (gsize i = 0; i < length0; i++)
    g_assert_cmpuint (out0[i], ==, i == 3 ? 0 : out56[i]);
  g_assert_cmpuint (out56[3], ==, 56);
  memset (f.template, 0, sizeof (f.template));
  memset (f.static_data, 0, sizeof (f.static_data));
  memset (f.s68, 0, sizeof (f.s68));
  memset (f.s80, 0, sizeof (f.s80));
  memset (f.baseline, 0, sizeof (f.baseline));
  g_assert_cmpmem (out0, length0, again, length_again);
  out0[10] ^= 255;
  g_assert_cmpuint (out0[10], !=, again[10]);
}

static void
assert_rejected (Fixture *f)
{
  GError *error = NULL;
  gsize length = 123;
  guint8 *out = validity_capture_build_rom33 (&f->resources, &f->inputs, &length, &error);
  g_assert_null (out);
  g_assert_cmpuint (length, ==, 0);
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
  g_clear_error (&error);
}

static void
test_refusals (void)
{
  Fixture f;
  for (guint failure = 0; failure < 18; failure++)
    {
      fixture_init (&f, 3, 1, 0, 0, 0, 100, 200, 40);
      switch (failure)
        {
        case 0: f.resources.template.length--; break;
        case 1: f.resources.template.data = NULL; break;
        case 2: f.resources.static_data.length++; break;
        case 3: f.inputs.s68.data = NULL; break;
        case 4: f.inputs.s68.length--; break;
        case 5: memset (f.s68, 3, 56); break;
        case 6: f.inputs.s80.length--; break;
        case 7: f.inputs.s80.data = NULL; break;
        case 8: f.inputs.baseline.data = NULL; break;
        case 9: f.inputs.baseline.length++; break;
        case 10: f.inputs.rows = 1; break;
        case 11: put16 (f.template + 2, 1); break;
        case 12: put32 (f.template + f.tag2f_at, 55); break;
        case 13: put32 (f.template + 8, 0x8000203c); break;
        case 14: /* Table base+delta must also refuse the final edit. */
          put32 (f.template + 20, 0x80002038); put16 (f.template + 24, 4); break;
        case 15: f.template[f.command_at + 172] = 0; break;
        case 16: f.template[f.command_at + 180] = 0x51; break;
        case 17: f.template[f.command_at + 100] = 5; break;
        }
      assert_rejected (&f);
    }
  /* Framing traverses the full body after all derived offsets were found. */
  const guint8 invalid_tail[] = {5, 6, 7, 8, 10, 16, 64, 192, 24};
  for (guint i = 0; i < G_N_ELEMENTS (invalid_tail); i++)
    {
      fixture_init (&f, 3, 1, 0, 0, 0, 100, 200, 40);
      f.template[f.command_at + 535] = invalid_tail[i];
      assert_rejected (&f);
    }
  /* Other admitted byte categories after the required offsets must parse
   * completely; absent46 leaves kind5 expansion zero. Reserved24 above fails. */
  fixture_init (&f, 3, 1, 0, 0, 0, 100, 200, 40);
  const guint8 tail[] = {1, 2, 3, 4, 5, 0xff, 6, 0, 7, 0,
                        8, 0, 9, 0xff, 10, 0, 11, 0xff,
                        12, 15, 16, 0, 0, 23, 255, 255,
                        32, 63, 64, 1, 2, 128, 191, 192, 0, 255, 255};
  memcpy (f.template + f.command_at + 420, tail, sizeof (tail));
  gsize admitted_length;
  g_autofree guint8 *admitted = build (&f, &admitted_length);
  g_assert_cmpuint (admitted_length, ==, 18813);
  /* Opaque35 cannot select a final edit when the register is absent. */
  fixture_init (&f, 3, 1, 0, 0, 0, 100, 200, 40);
  memset (f.template + 1684, 255, 4);
  gsize length;
  g_autofree guint8 *out = build (&f, &length);
  g_assert_cmpmem (out + 5 + 1684, 4, f.template + 1684, 4);
  GError *error = NULL;
  length = 123;
  g_assert_null (validity_capture_build_rom33 (NULL, &f.inputs, &length, &error));
  g_assert_cmpuint (length, ==, 0);
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
  g_clear_error (&error);
}

/* Calibration hashes are frozen by independently reviewed explicit-input
 * reference e7eb603c9752e90bb8de5036ce336a4b00d8cf6598512670bb27e2cfbb06ed24.
 * Same fabricated recipe, minima7 except width8/minimum0. */
static void
test_calibration_commands (void)
{
  const gchar *hashes[8][2] = {
    {"b2bf9ac2c56a775a5ea87938fb66e96e27d5ce6b223f1826a120935d62bd222e", "5b7a10a59a1eec85004d5ae13f91c0a7605d0a5fc902937a3ed010b93a26d2bf"},
    {"a0ccfcf1efc41314d194eee6b76257f8edd1058492e8fc000f1c328569f47c11", "e3da425f5be9124f3aad30a2f6a6d35940e95fe1c5b3e28401ce7721e72a8c38"},
    {"2614aad6837134655f1037baba9577c85efe7b4106b629d7048d14cbdcf46404", "904282013ff7316fea6c990f818e79207dc5ced673267e0fb486186537c3b552"},
    {"8e0b33a198d7e48536916d0b03decfe1b0ae2fbafc160b3bd615e50007abc94a", "b665308315289e9f44b8bdff53a3a4e213cf20dc48b24c252ee0459f15079442"},
    {"2d50da150104305eac5d7103c00f97c6561c0e8d5a6f95567551cecc1fa3a0ae", "b6749aebffb0b4136e390ec6ab8384b915a484ebb74025113b885452d7f8c3ea"},
    {"6b22c6251aafeadca3a86d525e8e3c89e09a96daa2bc7a9f8e2ee28aa30a2d64", "dc6c6a94048df71b713129cabfe5fcfb768bb8a4205285991a60dcf15798ea8c"},
    {"5f0889f5ff108e1d45eb756e541ab34991e0e83d87991fc1e74f592e059023ac", "21f991e745220be4a451520b218a56301c32a82f887ce1eebeb9b64c64287d5a"},
    {"c9c93e2ef640d519a123d7b4dd5ca853fd1ca765c38bf686108f258096153e84", "921a3e7b0d39cb596fc22dafed803a431cc2c5d73f7c355ef3138d9bae316618"},
  };
  for (guint bits = 1; bits <= 8; bits++)
    {
      Fixture f;
      fixture_init (&f, 3, bits, bits < 8 ? 7 : 0, 0, 0, 100, 200, 40);
      g_autofree guint8 *before = g_memdup2 (&f, sizeof (f));
      for (guint later = 0; later < 2; later++)
        {
          ValidityCaptureSpan s80 = later ? f.inputs.s80 : (ValidityCaptureSpan) {NULL, 0};
          GError *error = NULL;
          gsize length, again_length;
          g_autofree guint8 *out = validity_capture_build_calibration_rom33 (
              f.resources.template, f.resources.static_data, f.inputs.s68, s80, &length, &error);
          g_assert_no_error (error);
          g_assert_nonnull (out);
          g_assert_cmpuint (length, ==, 1765 + ((80 + 14 * bits + 3) & ~3u) + later * 8352);
          g_autofree gchar *hash = g_compute_checksum_for_data (G_CHECKSUM_SHA256, out, length);
          g_assert_cmpstr (hash, ==, hashes[bits - 1][later]);
          g_assert_cmpuint (out[0], ==, 2);
          g_assert_cmpuint (le16 (out + 1), ==, 152);
          g_assert_cmpuint (le16 (out + 3), ==, 337);
          guint size;
          const guint8 *body = find_body (out, length, 0x30, &size);
          g_assert_cmpuint (size, ==, later ? 8404 : 52);
          g_assert_cmpuint (le32 (body), ==, later ? 42 : 6);
          body = find_body (out, length, 0x34, &size);
          for (guint i = 0; i < 144; i++)
            {
              guint8 value = later ? expected_scale (f.s80[(18 + i / 48 * 10) * 152 + 8 + i]) : 0;
              g_assert_cmpuint (body[i], ==, value == 5 ? 4 : value);
            }
          g_autofree guint8 *again = validity_capture_build_calibration_rom33 (
              f.resources.template, f.resources.static_data, f.inputs.s68, s80, &again_length, &error);
          g_assert_no_error (error);
          g_assert_true (out != again);
          g_assert_cmpmem (out, length, again, again_length);
          g_assert_cmpmem (&f, sizeof (f), before, sizeof (f));
          memset (&f, 0, sizeof (f));
          g_assert_cmpmem (out, length, again, again_length);
          out[10] ^= 255;
          g_assert_cmpuint (out[10], !=, again[10]);
          memcpy (&f, before, sizeof (f));
        }
    }
  Fixture f;
  fixture_init (&f, 3, 8, 0, 0, 0, 100, 200, 40);
  f.s80[18 * 152 + 8] = 130; /* scaled5 is replaced only in the template. */
  GError *error = NULL;
  gsize length;
  g_autofree guint8 *out = validity_capture_build_calibration_rom33 (
      f.resources.template, f.resources.static_data, f.inputs.s68, f.inputs.s80, &length, &error);
  g_assert_no_error (error);
  guint size;
  g_assert_cmpuint (find_body (out, length, 0x34, &size)[0], ==, 4);
  g_assert_cmpuint (find_body (out, length, 0x30, &size)[340 + 18 * 4], ==, 5);
}

static void
test_calibration_refusals (void)
{
  Fixture f;
  for (guint failure = 0; failure < 11; failure++)
    {
      fixture_init (&f, 3, 1, 0, 0, 0, 100, 200, 40);
      switch (failure)
        {
        case 0: f.resources.template.data = NULL; break;
        case 1: f.resources.template.length--; break;
        case 2: f.resources.static_data.length--; break;
        case 3: f.inputs.s68.data = NULL; break;
        case 4: f.inputs.s68.length--; break;
        case 5: memset (f.s68, 3, 56); break;
        case 6: f.inputs.s80.length = 0; break; /* nonnull empty is not absence */
        case 7: f.inputs.s80.data = NULL; break; /* NULL with nonzero extent */
        case 8: f.inputs.s80.length--; break;
        case 9: put32 (f.template + f.tag2f_at, 55); break;
        case 10: f.template[f.command_at + 535] = 6; break;
        }
      GError *error = NULL;
      gsize length = 123;
      g_autofree guint8 *before = g_memdup2 (&f, sizeof (f));
      g_assert_null (validity_capture_build_calibration_rom33 (
          f.resources.template, f.resources.static_data, f.inputs.s68, f.inputs.s80, &length, &error));
      g_assert_cmpuint (length, ==, 0);
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
      g_clear_error (&error);
      g_assert_cmpmem (&f, sizeof (f), before, sizeof (f));
    }
  fixture_init (&f, 3, 1, 0, 0, 0, 100, 200, 40);
  GError *error = NULL;
  g_assert_null (validity_capture_build_calibration_rom33 (
      f.resources.template, f.resources.static_data, f.inputs.s68, f.inputs.s80, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
  g_clear_error (&error);
  fail_allocation = TRUE;
  gsize length = 123;
  g_assert_null (validity_capture_build_calibration_rom33 (
      f.resources.template, f.resources.static_data, f.inputs.s68, f.inputs.s80, &length, &error));
  fail_allocation = FALSE;
  g_assert_cmpuint (length, ==, 0);
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NO_SPACE);
  g_clear_error (&error);
}

static void
test_resource_preflight (void)
{
  Fixture f;
  fixture_init (&f, 3, 1, 0, 0, 0, 100, 200, 40);
  guint8 before[1688];
  memcpy (before, f.template, sizeof before);
  g_assert_true (validity_capture_resources_validate_rom33 (&f.resources, NULL));
  g_assert_cmpmem (f.template, sizeof f.template, before, sizeof before);
  g_assert_false (validity_capture_resources_validate_rom33 (NULL, NULL));
  f.resources.template.length--;
  g_assert_false (validity_capture_resources_validate_rom33 (&f.resources, NULL));
  f.resources.template.length++;
  f.resources.static_data.data = NULL;
  g_assert_false (validity_capture_resources_validate_rom33 (&f.resources, NULL));
  f.resources.static_data.data = f.static_data;
  f.template[0] = 0;
  GError *error = NULL;
  g_assert_false (validity_capture_resources_validate_rom33 (&f.resources, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
  g_clear_error (&error);
  memcpy (f.template, before, sizeof before);
  put32 (f.template + f.tag2f_at, 55);
  g_assert_false (validity_capture_resources_validate_rom33 (&f.resources, NULL));
  ValidityRomInfo rom = {.valid=TRUE,.build=154,.major=6,.minor=20,.product=0x33,.u1=1};
  g_assert_true (validity_rom_info_is_supported_capture_family (&rom));
  rom.product = 0;
  g_assert_false (validity_rom_info_is_supported_capture_family (&rom));
  g_assert_false (validity_rom_info_is_supported_capture_family (NULL));
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/capture-builder/resource-preflight", test_resource_preflight);
  g_test_add_func ("/capture-builder/full-command-goldens", test_goldens);
  g_test_add_func ("/capture-builder/enrollment-control", test_enrollment_control);
  g_test_add_func ("/capture-builder/records-and-scalars", test_records_and_scalars);
  g_test_add_func ("/capture-builder/independent-rows-and-ownership", test_independent_rows_and_ownership);
  g_test_add_func ("/capture-builder/refusals", test_refusals);
  g_test_add_func ("/capture-builder/calibration-commands", test_calibration_commands);
  g_test_add_func ("/capture-builder/calibration-refusals", test_calibration_refusals);
  return g_test_run ();
}
