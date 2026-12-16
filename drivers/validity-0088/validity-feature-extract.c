/* Pure C translation of the frozen selected private composition arithmetic.
 * Full128-bit preprojection decisions; no vendor defaults or projection bank.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "validity-feature-extract.h"
#include <float.h>
#include <fenv.h>
#include <math.h>
#include <string.h>
#if defined(__x86_64__)
#include <xmmintrin.h>
#endif

#define WIDTH 68
#define MAX_HEIGHT 40
#define MAP_LENGTH (WIDTH * MAX_HEIGHT)
#define SLOT_COUNT 500
#define PEAK_COUNT 125

typedef struct
{
  gint32 x, y, strength, angle;
  guint payload;
  guint8 class, region, quality;
} Slot;

typedef struct
{
  guint8 image[8064];
  gint32 maps[6][MAP_LENGTH];
  Slot slots[SLOT_COUNT], peaks[PEAK_COUNT];
  guint8 values[250][16];
  guint count;
} Scratch;

static gint32
wrap (gint64 value)
{
  guint32 bits = (guint32) value;
  gint32 result;
  memcpy (&result, &bits, sizeof result);
  return result;
}

static gint32
sar (gint32 value, guint shift)
{
  return value >= 0 ? value >> shift : -1 - ((-(gint64) value - 1) >> shift);
}

static gint32 add (gint32 a, gint32 b) { return wrap ((gint64) a + b); }
static gint32 sub (gint32 a, gint32 b) { return wrap ((gint64) a - b); }
static gint32 mul (gint32 a, gint32 b) { return wrap ((gint64) a * b); }
static gint32 neg (gint32 a) { return wrap (-(gint64) a); }
static gint32 shl (gint32 a, guint n) { return wrap ((guint64) (guint32) a << n); }

static gboolean
divide (gint32 numerator, gint32 denominator, gint32 *out)
{
  if (!denominator || (numerator == G_MININT32 && denominator == -1))
    return FALSE;
  *out = numerator / denominator;
  return TRUE;
}

static gboolean
environment_supported (void)
{
#if defined(__x86_64__) && !defined(__FAST_MATH__) && FLT_EVAL_METHOD == 0 && \
    (!defined(__FINITE_MATH_ONLY__) || __FINITE_MATH_ONLY__ == 0)
  guint16 control;
  guint mxcsr = _mm_getcsr ();
  __asm__ volatile ("fnstcw %0" : "=m" (control));
  return sizeof (float) == 4 && sizeof (double) == 8 && FLT_RADIX == 2 &&
         FLT_MANT_DIG == 24 && DBL_MANT_DIG == 53 &&
         FLT_MAX_EXP == 128 && DBL_MAX_EXP == 1024 &&
         (control & 0x3f) == 0x3f && (control & 0xc00) == 0 &&
         (mxcsr & 0x1f80) == 0x1f80 && (mxcsr & 0xe040) == 0 &&
         fegetround () == FE_TONEAREST;
#else
  return FALSE;
#endif
}

static double
from_bits (guint64 bits)
{
  double value;
  memcpy (&value, &bits, sizeof value);
  return value;
}

static gboolean
positive_finite_bits (guint64 bits)
{
  return bits && bits < G_GUINT64_CONSTANT (0x7ff0000000000000);
}

static ValidityFeatureExtractStatus
resource_status (const ValidityFeatureExtractResources *r)
{
  if (!r || !r->orientation_weights || r->orientation_weight_count != 49 ||
      !r->cosine || r->cosine_count != 360 || !r->sine || r->sine_count != 360 ||
      !r->regions || r->region_count != 29 || !r->pairs || r->pair_count != 128)
    return VALIDITY_FEATURE_EXTRACT_INVALID_INPUT;
  if (!positive_finite_bits (r->angle_divisor_bits) ||
      !positive_finite_bits (r->final_angle_multiplier_bits))
    return VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED;
  for (guint i = 0; i < 29; i++)
    {
      gint32 kind = r->regions[i][0];
      if (kind < 0 || kind > 2)
        return VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED;
      gint side = kind == 0 ? 7 : kind == 1 ? 5 : 3;
      for (guint j = 1; j < 3; j++)
        if (r->regions[i][j] < -7 || r->regions[i][j] > 9 - side)
          return VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED;
    }
  for (guint i = 0; i < 128; i++)
    for (guint j = 0; j < 2; j++)
      if (r->pairs[i][j] < 0 || r->pairs[i][j] >= 58)
        return VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED;
  return VALIDITY_FEATURE_EXTRACT_OK;
}

static void
axis (const gint32 *input, gint32 *output, guint height,
      const gint32 *kernel, guint count, gboolean vertical, guint shift)
{
  gint radius = count / 2;
  for (gint y = 0; y < (gint) height; y++)
    for (gint x = 0; x < WIDTH; x++)
      {
        gint32 sum = 0;
        for (gint j = -radius; j <= radius; j++)
          {
            gint xx = x + (vertical ? 0 : j), yy = y + (vertical ? j : 0);
            if (xx >= 0 && xx < WIDTH && yy >= 0 && yy < (gint) height)
              sum = add (sum, sar (mul (input[yy * WIDTH + xx], kernel[radius - j]), shift));
          }
        output[y * WIDTH + x] = sum;
      }
}

static void
filter (Scratch *s, gint32 *input, gint32 *output, guint height,
        gboolean fx, gboolean fy)
{
  static const gint32 smooth[] = { 96, 320, 96 }, derivative[] = { 1024, 0, -1024 };
  guint count = WIDTH * height;
  for (guint i = 0; i < count; i++)
    s->maps[3][i] = sar (input[i], 6);
  axis (s->maps[3], s->maps[4], height, fx ? derivative : smooth, 3, FALSE, 10);
  axis (s->maps[4], s->maps[5], height, fy ? derivative : smooth, 3, TRUE, 10);
  for (guint i = 0; i < count; i++)
    {
      output[i] = shl (s->maps[5][i], 6);
      if (input != output)
        input[i] = shl (s->maps[3][i], 6);
    }
}

static void
prepare (Scratch *s, guint tile, guint *height)
{
  static const guint xs[] = { 0, 38, 86 }, xe[] = { 58, 106, 144 };
  static const guint ys[] = { 0, 8, 26 }, ye[] = { 28, 46, 56 };
  static const gint32 taps[] = { 287, 927, 1666, 927, 287 };
  guint tr = tile / 3, tc = tile % 3, left = tc == 0 ? 10 : 0;
  guint top = tr == 0 ? 10 : 0;
  *height = ye[tr] - ys[tr] + (tr == 0 || tr == 2 ? 10 : 0);
  for (guint i = 0; i < WIDTH * *height; i++)
    s->maps[0][i] = 128 << 16;
  for (guint y = ys[tr]; y < ye[tr]; y++)
    for (guint x = xs[tc]; x < xe[tc]; x++)
      s->maps[0][(y - ys[tr] + top) * WIDTH + x - xs[tc] + left] = s->image[y * 144 + x] << 16;
  for (guint i = 0; i < WIDTH * *height; i++)
    s->maps[3][i] = sar (s->maps[0][i], 6);
  axis (s->maps[3], s->maps[4], *height, taps, 5, FALSE, 12);
  axis (s->maps[4], s->maps[5], *height, taps, 5, TRUE, 12);
  for (guint i = 0; i < WIDTH * *height; i++)
    s->maps[0][i] = shl (s->maps[5][i], 6);
}

static gboolean
correction (const gint32 *response, guint height, gint x, gint y,
            gboolean *valid, gint32 *X, gint32 *Y)
{
  *valid = FALSE;
  if (x < 1 || x >= WIDTH - 1 || y < 1 || y >= (gint) height - 1)
    return FALSE;
#define AT(dx,dy) response[(y + (dy)) * WIDTH + x + (dx)]
  gint32 C = AT (0, 0), L = AT (-1, 0), R = AT (1, 0), T = AT (0, -1), B = AT (0, 1);
  gint32 hxx = sar (add (sub (R, mul (2, C)), L), 2);
  gint32 hyy = sar (add (sub (B, mul (2, C)), T), 2);
  gint32 hxy = sar (sub (sar (add (AT (1, 1), AT (-1, -1)), 2),
                         sar (add (AT (-1, 1), AT (1, -1)), 2)), 2);
#undef AT
  gint32 U = sar (neg (sar (sub (R, L), 1)), 2);
  gint32 V = sar (neg (sar (sub (B, T), 1)), 2);
  gint32 a = sar (hxx, 4), b = sar (hxy, 4), d = sar (hyy, 4);
  gint32 e = sar (U, 4), f = sar (V, 4);
  gint32 delta = sub (mul (d, a), mul (b, b));
  gint32 xd = sar (delta, 7), yd = sar (neg (delta), 7);
  if (!xd || !yd)
    return TRUE;
  if (!divide (sub (mul (d, e), mul (b, f)), xd, X) ||
      !divide (sub (mul (b, e), mul (a, f)), yd, Y) ||
      *X == G_MININT32 || *Y == G_MININT32)
    return FALSE;
  *valid = TRUE;
  return TRUE;
}

static void
selective (Slot *to, const Slot *from)
{
  /* Keep physical payload/region/quality fields; move only source-defined fields. */
  to->angle = from->angle;
  to->class = from->class;
  to->x = from->x;
  to->y = from->y;
  to->strength = from->strength;
}

static gboolean
detect (Scratch *s, guint tile)
{
  guint height;
  prepare (s, tile, &height);
  gint32 *A = s->maps[0], *B = s->maps[1], *C = s->maps[2];
  filter (s, A, B, height, FALSE, TRUE);
  filter (s, A, A, height, TRUE, FALSE);
  filter (s, A, C, height, FALSE, TRUE);
  filter (s, A, A, height, TRUE, FALSE);
  filter (s, B, B, height, FALSE, TRUE);
  for (guint i = 0; i < WIDTH * height; i++)
    C[i] = sub (mul (sar (B[i], 12), sar (A[i], 12)), mul (sar (C[i], 12), sar (C[i], 12)));
  guint start = s->count, peaks = 0;
  if (s->count < SLOT_COUNT)
    for (guint y = 10; y < height - 10 && peaks < PEAK_COUNT; y++)
      for (guint x = 10; x < WIDTH - 10 && peaks < PEAK_COUNT; x++)
        {
          guint j = y * WIDTH + x;
          gint32 value = C[j];
          gboolean strict = value > 5592 && value >= 168;
          for (gint dy = -1; dy <= 1; dy++)
            for (gint dx = -1; dx <= 1; dx++)
              if (dx || dy)
                strict = strict && value > C[(y + dy) * WIDTH + x + dx];
          if (strict)
            s->peaks[peaks++] = (Slot) { .x = x, .y = y, .strength = value,
                                        .class = !(A[j] < 0 && B[j] < 0) };
        }
  for (guint i = 0; i < peaks && s->count < SLOT_COUNT; i++)
    {
      Slot *slot = &s->slots[s->count++];
      slot->x = shl (s->peaks[i].x, 16);
      slot->y = shl (s->peaks[i].y, 16);
      slot->angle = 0;
      slot->class = s->peaks[i].class;
      slot->strength = s->peaks[i].strength;
    }
  guint p = start;
  while (p < s->count)
    {
      Slot *slot = &s->slots[p];
      gint32 x = sar (add (slot->x, 32768), 16), y = sar (add (slot->y, 32768), 16);
      gint32 X = 0, Y = 0;
      gboolean valid;
      if (!correction (C, height, x, y, &valid, &X, &Y))
        return FALSE;
      if (valid && ABS (X) <= 128 && ABS (Y) <= 128)
        {
          slot->x = shl (add (shl (x, 7), X), 9);
          slot->y = shl (add (shl (y, 7), Y), 9);
          slot->angle = 0;
          p++;
        }
      else
        {
          for (guint j = p; j < s->count - 1; j++)
            selective (&s->slots[j], &s->slots[j + 1]);
          s->count--;
        }
    }
  static const gint xs[] = { 0, 38, 86 }, ys[] = { 0, 8, 26 };
  gint left = tile % 3 == 0 ? 10 : 0, top = tile / 3 == 0 ? 10 : 0;
  guint destination = start;
  for (guint j = start; j < s->count; j++)
    {
      gint32 gx = sar (add (s->slots[j].x, shl (xs[tile % 3] - left, 16)), 16);
      gint32 gy = sar (add (s->slots[j].y, shl (ys[tile / 3] - top, 16)), 16);
      if (gx >= 3 && gx < 141 && gy >= 3 && gy < 53)
        s->slots[destination++] = s->slots[j];
    }
  s->count = destination;
  for (guint j = start; j < s->count; j++)
    s->slots[j].region = tile;
  return TRUE;
}

static gint
compare_slot (const Slot *a, const Slot *b, guint kind)
{
  if (kind == 1 && a->region != b->region)
    return a->region > b->region ? 1 : -1;
  if (kind == 2 && a->class != b->class)
    return a->class < b->class ? 1 : -1;
  if (kind == 3)
    return (a->angle > b->angle) - (a->angle < b->angle);
  gint32 difference = sub (b->strength, a->strength);
  if (kind == 2 && difference == 0)
    return 1;
  return (difference > 0) - (difference < 0);
}

static guint
median3 (Slot *slots, guint x, guint y, guint z, guint kind)
{
  gint xy = compare_slot (&slots[x], &slots[y], kind);
  if (xy < 0)
    return compare_slot (&slots[y], &slots[z], kind) < 0 ? y :
           compare_slot (&slots[x], &slots[z], kind) < 0 ? z : x;
  return compare_slot (&slots[y], &slots[z], kind) > 0 ? y :
         compare_slot (&slots[x], &slots[z], kind) < 0 ? x : z;
}

static void
swap_slot (Slot *slots, guint i, guint j)
{
  Slot temporary = slots[i];
  slots[i] = slots[j];
  slots[j] = temporary;
}

static void
insertion (Slot *slots, guint base, guint count, guint kind)
{
  for (guint i = base + 1; i < base + count; i++)
    for (guint j = i; j > base && compare_slot (&slots[j - 1], &slots[j], kind) > 0; j--)
      swap_slot (slots, j, j - 1);
}

/* Exact source9510 partitioning, including nonzero equal-class comparison.
 * Each partition shrinks bounded500-slot input; standard-library sort differs.
 */
static void
sort9510 (Slot *slots, guint base, guint count, guint kind)
{
  while (TRUE)
    {
      if (count < 7)
        { insertion (slots, base, count, kind); return; }
      guint middle = base + count / 2;
      if (count > 7)
        {
          guint first = base, last = base + count - 1;
          if (count > 40)
            {
              guint d = count >> 3;
              first = median3 (slots, first, first + d, first + 2 * d, kind);
              middle = median3 (slots, middle - d, middle, middle + d, kind);
              last = median3 (slots, last - 2 * d, last - d, last, kind);
            }
          middle = median3 (slots, first, middle, last, kind);
        }
      swap_slot (slots, base, middle);
      guint pa = base + 1, pb = pa;
      gint pc = base + count - 1, pd = pc;
      gboolean swapped = FALSE;
      while (TRUE)
        {
          while ((gint) pb <= pc)
            {
              gint order = compare_slot (&slots[pb], &slots[base], kind);
              if (order > 0) break;
              if (order == 0) { swapped = TRUE; swap_slot (slots, pa, pb); pa++; }
              pb++;
            }
          while ((gint) pb <= pc)
            {
              gint order = compare_slot (&slots[pc], &slots[base], kind);
              if (order < 0) break;
              if (order == 0) { swapped = TRUE; swap_slot (slots, pc, pd); pd--; }
              pc--;
            }
          if ((gint) pb > pc) break;
          swap_slot (slots, pb, pc);
          swapped = TRUE; pb++; pc--;
        }
      if (!swapped) { insertion (slots, base, count, kind); return; }
      guint block = MIN (pa - base, pb - pa);
      for (guint j = 0; j < block; j++) swap_slot (slots, base + j, pb - block + j);
      block = MIN (pd - pc, (gint) (base + count) - pd - 1);
      for (guint j = 0; j < block; j++) swap_slot (slots, pb + j, base + count - block + j);
      guint left = pb - pa, right = pd - pc;
      if (left > 1) sort9510 (slots, base, left, kind);
      if (right <= 1) return;
      base += count - right; count = right;
    }
}

static gboolean
angle3050 (gint32 y, gint32 x, gint32 *out)
{
  if (x == G_MININT32 || y == G_MININT32)
    return FALSE;
  gint32 ax = ABS (x), ay = ABS (y), ratio;
  if (!divide (mul (MIN (ax, ay), 256), add (MAX (ax, ay), 1), &ratio))
    return FALSE;
  ratio = shl (ratio, 8);
  gint32 t = sar (ratio, 4), u = sar (sar (mul (sar (ratio, 6), sar (ratio, 6)), 4), 4);
  gint32 p = add (sar (mul (-2601, u), 12), 9127);
  p = sub (sar (mul (p, u), 12), 19116);
  p = add (sar (mul (p, u), 12), 58658);
  gint32 angle = sar (mul (p, t), 6);
  if (ax < ay) angle = sub (0x5a0000, angle);
  if (x < 0) angle = sub (0xb40000, angle);
  if (y < 0) angle = sub (0x1680000, angle);
  *out = sar (mul (sar (angle, 8), 71), 4);
  return TRUE;
}

static gboolean
angle3100 (gint32 x, gint32 y, gint32 *out)
{
  if (x == G_MININT32 || y == G_MININT32)
    return FALSE;
  gint32 a;
  if (!angle3050 (ABS (y), ABS (x), &a))
    return FALSE;
  *out = x >= 0 ? (y >= 0 ? a : sub (0x6487e, a)) :
                 (y >= 0 ? sub (0x3243f, a) : add (0x3243f, a));
  return TRUE;
}

static gboolean
float_to_i32 (double value, gint32 *out)
{
  if (!isfinite (value) || value < -2147483648.0 || value > 2147483647.0)
    return FALSE;
  *out = (gint32) value;
  return TRUE;
}

static gboolean
descriptor (Scratch *scratch, Slot *slot, guint height,
            const ValidityFeatureExtractResources *r, guint8 packed[16])
{
  gint32 cx = sar (add (slot->x, 32768), 16), cy = sar (add (slot->y, 32768), 16);
  gint32 sumx[42] = { 0 }, sumy[42] = { 0 }, histogram[42] = { 0 };
  gint32 *gx = scratch->maps[0], *gy = scratch->maps[1];
  for (gint dx = -6; dx <= 6; dx++)
    for (gint dy = -6; dy <= 6; dy++)
      if (dx * dx + dy * dy < 36)
        {
          gint x = cx + dx, y = cy + dy;
          if (x < 0 || x >= WIDTH || y < 0 || y >= (gint) height)
            return FALSE;
          gint32 weight = r->orientation_weights[ABS (dx) * 7 + ABS (dy)];
          gint32 xw = sar (mul (sar (gx[y * WIDTH + x], 10), weight), 4);
          gint32 yw = sar (mul (sar (gy[y * WIDTH + x], 10), weight), 4), angle;
          if (!angle3050 (yw, xw, &angle))
            return FALSE;
          gint32 n = shl (angle, 12);
          gint64 product = (gint64) n * G_GINT64_CONSTANT (0x6aaaaabd);
          gint32 high = wrap (product >= 0 ? product >> 32 : -1 - ((-product - 1) >> 32));
          gint32 bin = sar (high, 24);
          bin = add (bin, bin < 0 ? 1 : 0);
          if (bin < 0 || bin >= 42)
            return FALSE;
          histogram[bin] = add (histogram[bin], 1);
          for (gint j = 0; j < 7; j++)
            {
              guint index = (bin - j + 42) % 42;
              sumx[index] = add (sumx[index], xw);
              sumy[index] = add (sumy[index], yw);
            }
        }
  gint32 total = 0, best = 0, mean, variance = 0, quality, produced;
  guint winner = 0;
  for (guint j = 0; j < 42; j++)
    {
      histogram[j] = mul (histogram[j], 4);
      total = add (total, histogram[j]);
      gint32 strength = add (mul (sar (sumx[j], 13), sar (sumx[j], 13)),
                             mul (sar (sumy[j], 13), sar (sumy[j], 13)));
      if (strength > best) { best = strength; winner = j; }
    }
  if (!divide (total, 42, &mean)) return FALSE;
  for (guint j = 0; j < 42; j++)
    variance = add (variance, mul (sub (histogram[j], mean), sub (histogram[j], mean)));
  if (!divide (variance, 42, &quality) ||
      !angle3100 (sar (sumx[winner], 10), sar (sumy[winner], 10), &produced))
    return FALSE;
  quality = sar (quality, 2);
  slot->quality = quality < 255 ? (guint8) quality : 255;
  volatile double quotient = (double) produced / from_bits (r->angle_divisor_bits);
  volatile double index_value = quotient * 180.0;
  gint32 index;
  if (!float_to_i32 (index_value, &index) || index < 0 || index >= 360)
    return FALSE;
  gint32 c = r->cosine[index], s = r->sine[index];
  gint32 gridx[256], gridy[256];
  guint cell = 0;
  for (gint v = -7; v <= 8; v++)
    for (gint u = -7; u <= 8; u++)
      {
        gint32 x = sar (add (sub (add (slot->x, mul (c, v)), mul (s, u)), 32768), 16);
        gint32 y = sar (add (add (add (slot->y, mul (s, v)), mul (c, u)), 32768), 16);
        gint32 px = 8388608, py = 8388608;
        if (x >= 0 && x < WIDTH && y >= 0 && y < (gint) height)
          { px = gx[y * WIDTH + x]; py = gy[y * WIDTH + x]; }
        px = sar (px, 8); py = sar (py, 8);
        gridx[cell] = add (sar (mul (c, px), 8), sar (mul (s, py), 8));
        gridy[cell++] = add (sar (mul (c, py), 8), sar (neg (mul (s, px)), 8));
      }
  gint32 aggregates[58];
  for (guint region = 0; region < 29; region++)
    {
      gint side = r->regions[region][0] == 0 ? 7 : r->regions[region][0] == 1 ? 5 : 3;
      guint row = r->regions[region][1] + 7, column = r->regions[region][2] + 7;
      for (guint axis_index = 0; axis_index < 2; axis_index++)
        {
          gint32 sum = 0, *grid = axis_index ? gridy : gridx;
          for (gint y = 0; y < side; y++)
            for (gint x = 0; x < side; x++)
              sum = add (sum, grid[(row + y) * 16 + column + x]);
          aggregates[2 * region + axis_index] = sum;
        }
    }
  memset (packed, 0, 16);
  for (guint i = 0; i < 128; i++)
    if (aggregates[r->pairs[i][0]] > aggregates[r->pairs[i][1]])
      packed[i / 8] |= 1u << (i % 8);
  volatile float stage32 = (float) produced;
  volatile double wide = (double) stage32;
  volatile double product = wide * from_bits (r->final_angle_multiplier_bits);
  volatile double plus = product + 0.5;
  gint32 final;
  if (!float_to_i32 (plus, &final)) return FALSE;
  slot->angle = final == 180 ? 0 : final;
  return TRUE;
}

static gboolean
finish (Scratch *s, const ValidityFeatureExtractResources *r,
        ValidityFeatureExtractResult *out)
{
  sort9510 (s->slots, 0, s->count, 0);
  s->count = MIN (s->count, 250);
  sort9510 (s->slots, 0, s->count, 1);
  for (guint j = 0; j < 250; j++) s->slots[j].payload = j + 1;
  guint start = 0;
  static const gint xs[] = { 0, 38, 86 }, ys[] = { 0, 8, 26 };
  for (guint region = 0; region < 9; region++)
    {
      guint end = start, height;
      while (end < s->count && s->slots[end].region == region) end++;
      prepare (s, region, &height);
      filter (s, s->maps[0], s->maps[1], height, FALSE, TRUE);
      filter (s, s->maps[0], s->maps[0], height, TRUE, FALSE);
      for (guint j = start; j < end; j++)
        {
          if (s->slots[j].payload != j + 1 ||
              !descriptor (s, &s->slots[j], height, r, s->values[j]))
            return FALSE;
        }
      gint left = region % 3 == 0 ? 10 : 0, top = region / 3 == 0 ? 10 : 0;
      for (guint j = start; j < end; j++)
        {
          s->slots[j].x = sar (add (s->slots[j].x, shl (xs[region % 3] - left, 16)), 16);
          s->slots[j].y = sar (add (s->slots[j].y, shl (ys[region / 3] - top, 16)), 16);
        }
      start = end;
    }
  if (start != s->count) return FALSE;
  sort9510 (s->slots, 0, s->count, 2);
  guint boundary = 0;
  while (boundary < s->count && s->slots[boundary].class) boundary++;
  sort9510 (s->slots, 0, boundary, 3);
  sort9510 (s->slots, boundary, s->count - boundary, 3);
  out->count = s->count; out->class_boundary = boundary;
  for (guint j = 0; j < s->count; j++)
    {
      Slot *slot = &s->slots[j];
      if (slot->payload < 1 || slot->payload > 250) return FALSE;
      ValidityExtractedFeature *record = &out->records[j];
      *record = (ValidityExtractedFeature) { .x = slot->x, .y = slot->y,
          .strength = slot->strength, .angle = slot->angle, .class = slot->class,
          .region = slot->region, .quality = slot->quality };
      memcpy (record->descriptor, s->values[slot->payload - 1], 16);
    }
  return TRUE;
}

void
validity_feature_extract_result_free (ValidityFeatureExtractResult *result)
{
  g_free (result);
}

ValidityFeatureExtractStatus
validity_feature_extract (const guint8 *raw, gsize length,
                          const ValidityFeatureExtractResources *resources,
                          ValidityFeatureExtractResult **out_result)
{
  if (out_result) *out_result = NULL;
  if (!out_result || !raw || length != VALIDITY_FEATURE_EXTRACT_IMAGE_LENGTH)
    return VALIDITY_FEATURE_EXTRACT_INVALID_INPUT;
  ValidityFeatureExtractStatus status = resource_status (resources);
  if (status != VALIDITY_FEATURE_EXTRACT_OK) return status;
  if (!environment_supported ()) return VALIDITY_FEATURE_EXTRACT_ENVIRONMENT_UNSUPPORTED;
  Scratch *scratch = g_try_malloc0 (sizeof (*scratch));
  ValidityFeatureExtractResult *result = g_try_malloc0 (sizeof (*result));
  status = VALIDITY_FEATURE_EXTRACT_ALLOCATION_FAILURE;
  if (!scratch || !result) goto done;
  for (guint y = 0; y < 56; y++)
    memcpy (scratch->image + 144 * y, raw + 144 * (55 - y), 144);
  for (guint j = 0; j < SLOT_COUNT; j++) scratch->slots[j].payload = j + 1;
  status = VALIDITY_FEATURE_EXTRACT_DOMAIN_UNSUPPORTED;
  for (guint tile = 0; tile < 9; tile++)
    if (!detect (scratch, tile)) goto done;
  if (!finish (scratch, resources, result)) goto done;
  *out_result = result; result = NULL;
  status = VALIDITY_FEATURE_EXTRACT_OK;
done:
  g_free (scratch); g_free (result);
  return status;
}
