/*
 * Pure C translation of the frozen private preprojection pair semantics.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include "validity-feature-match.h"

#include <math.h>

#if !defined(__SIZEOF_INT128__)
#error "Feature-pair exact radical comparisons require GNU signed 128-bit integers"
#endif

typedef __int128 Wide;

typedef struct
{
  ValidityFeaturePoint p;
  guint start, count;
} Location;

typedef struct
{
  guint8 distance;
  guint16 query_ordinal, gallery_ordinal;
} Cell;

typedef struct
{
  guint query_order[250], gallery_order[250];
  Location query[250], gallery[250];
  Cell grid[250][250];
  guint query_choice[250], gallery_choice[250], edge_order[250];
} Scratch;

typedef struct
{
  ValidityFeatureMatchLimits limits;
  ValidityFeatureMatchOperations used;
  ValidityFeatureMatchOperation exhausted;
} Budget;

static const ValidityFeatureMatchLimits default_limits = {
  { 5625000, 5602500, 200000000, 200000000 }
};

const ValidityFeatureMatchLimits *
validity_feature_match_default_limits (void)
{
  return &default_limits;
}

void
validity_feature_match_result_free (ValidityFeatureMatchResult *result)
{
  g_free (result);
}

static gboolean
tick (Budget *budget, ValidityFeatureMatchOperation lane)
{
  if (++budget->used.counts[lane] <= budget->limits.counts[lane])
    return TRUE;
  budget->exhausted = lane;
  return FALSE;
}

static gint
record_order (gconstpointer a, gconstpointer b, gpointer data)
{
  const ValidityFeatureRecord *records = data;
  guint i = *(const guint *) a, j = *(const guint *) b;

  if (records[i].y != records[j].y)
    return records[i].y < records[j].y ? -1 : 1;
  if (records[i].x != records[j].x)
    return records[i].x < records[j].x ? -1 : 1;
  return (i > j) - (i < j);
}

/* At most 250 indices: deterministic bounded ordering without a fallible
 * allocator hidden inside a sorting library. Inputs are never rearranged.
 */
static void
sort_indices (guint *indices, guint count, GCompareDataFunc compare, gpointer data)
{
  for (guint i = 1; i < count; i++)
    {
      guint value = indices[i], j = i;

      while (j && compare (&value, &indices[j - 1], data) < 0)
        { indices[j] = indices[j - 1]; j--; }
      indices[j] = value;
    }
}

static guint
group (const ValidityFeatureRecord *records, guint count,
       guint *order, Location *locations)
{
  guint n = 0;

  for (guint i = 0; i < count; i++)
    order[i] = i;
  sort_indices (order, count, record_order, (gpointer) records);
  for (guint i = 0; i < count; i++)
    {
      ValidityFeaturePoint p = { records[order[i]].x, records[order[i]].y };

      if (!n || p.x != locations[n - 1].p.x || p.y != locations[n - 1].p.y)
        locations[n++] = (Location) { p, i, 0 };
      locations[n - 1].count++;
    }
  return n;
}

static gboolean
candidates (const ValidityFeatureRecord *query,
            const ValidityFeatureRecord *gallery,
            Scratch *scratch, Budget *budget, ValidityFeatureMatchResult *out)
{
  guint nq = out->query_locations, ng = out->gallery_locations;

  for (guint i = 0; i < nq; i++)
    for (guint j = 0; j < ng; j++)
      {
        Location *p = &scratch->query[i], *q = &scratch->gallery[j];
        Cell best = { 129, 251, 251 };

        for (guint pi = 0; pi < p->count; pi++)
          for (guint qi = 0; qi < q->count; qi++)
            {
              guint a = scratch->query_order[p->start + pi];
              guint b = scratch->gallery_order[q->start + qi];
              guint distance = 0;

              if (!tick (budget, VALIDITY_FEATURE_MATCH_DISTANCES))
                return FALSE;
              for (guint k = 0; k < 16; k++)
                distance += __builtin_popcount ((guint)
                    (query[a].descriptor[k] ^ gallery[b].descriptor[k]));
              if (distance < best.distance ||
                  (distance == best.distance &&
                   (a < best.query_ordinal ||
                    (a == best.query_ordinal && b < best.gallery_ordinal))))
                best = (Cell) { distance, a, b };
            }
        scratch->grid[i][j] = best;
        if (!out->has_distance)
          out->distance_min = out->distance_max = best.distance;
        else
          {
            out->distance_min = MIN (out->distance_min, best.distance);
            out->distance_max = MAX (out->distance_max, best.distance);
          }
        out->has_distance = TRUE;
        out->distance_sum += best.distance;
        out->location_pairs++;
      }
  for (guint i = 0; i < nq; i++)
    {
      guint minimum = 129;

      for (guint j = 0; j < ng; j++)
        minimum = MIN (minimum, scratch->grid[i][j].distance);
      for (guint j = 0; j < ng; j++)
        if (scratch->grid[i][j].distance == minimum)
          {
            out->query_minimum_multiplicities[i]++;
            scratch->query_choice[i] = j;
          }
    }
  for (guint j = 0; j < ng; j++)
    {
      guint minimum = 129;

      for (guint i = 0; i < nq; i++)
        minimum = MIN (minimum, scratch->grid[i][j].distance);
      for (guint i = 0; i < nq; i++)
        if (scratch->grid[i][j].distance == minimum)
          {
            out->gallery_minimum_multiplicities[j]++;
            scratch->gallery_choice[j] = i;
          }
    }
  for (guint i = 0; i < nq; i++)
    if (out->query_minimum_multiplicities[i] == 1)
      {
        guint j = scratch->query_choice[i];

        if (out->gallery_minimum_multiplicities[j] == 1 &&
            scratch->gallery_choice[j] == i)
          {
            Cell cell = scratch->grid[i][j];
            guint id = out->candidate_count++;

            out->candidates[id] = (ValidityFeatureCandidate) {
              id, scratch->query[i].p, scratch->gallery[j].p,
              cell.distance, { cell.query_ordinal, cell.gallery_ordinal }
            };
          }
      }
  for (guint i = 0; i < nq; i++)
    {
      guint n = out->query_minimum_multiplicities[i];

      out->ambiguous_query += n > 1;
      out->rejected_nearest_edges += n;
      out->rejected_unique_query_edges += n == 1;
    }
  for (guint j = 0; j < ng; j++)
    out->ambiguous_gallery += out->gallery_minimum_multiplicities[j] > 1;
  out->rejected_query_locations = nq - out->candidate_count;
  out->rejected_gallery_locations = ng - out->candidate_count;
  out->rejected_nearest_edges -= out->candidate_count;
  out->rejected_unique_query_edges -= out->candidate_count;
  return TRUE;
}

static gint64
squared_distance (ValidityFeaturePoint a, ValidityFeaturePoint b)
{
  gint64 x = (gint64) a.x - b.x, y = (gint64) a.y - b.y;

  return x * x + y * y;
}

static gboolean
separated (const ValidityFeatureCandidate *a, const ValidityFeatureCandidate *b,
           Budget *budget, gboolean *answer)
{
  if (!tick (budget, VALIDITY_FEATURE_MATCH_SPACING))
    return FALSE;
  *answer = squared_distance (a->p, b->p) >= 36 &&
            squared_distance (a->q, b->q) >= 36;
  return TRUE;
}

static gboolean
membership (Wide L, Wide K, Wide A)
{
  if (L >= 0 && K < 0)
    return FALSE;
  if (L < 0 && K >= 0)
    return TRUE;
  return L >= 0 ? L * L * A <= K * K : L * L * A >= K * K;
}

static gboolean
inlier (const ValidityFeatureCandidate *e, const ValidityFeatureCandidate *a,
        Wide C, Wide S, Wide A, Budget *budget, gboolean *answer)
{
  Wide hx = e->p.x - a->p.x, hy = e->p.y - a->p.y;
  Wide kx = e->q.x - a->q.x, ky = e->q.y - a->q.y;
  Wide L = hx * hx + hy * hy + kx * kx + ky * ky - 4;
  Wide K = 2 * ((hx * kx + hy * ky) * C + (hx * ky - hy * kx) * S);

  if (!tick (budget, VALIDITY_FEATURE_MATCH_RESIDUALS))
    return FALSE;
  *answer = membership (L, K, A);
  return TRUE;
}

static gboolean
spread (const ValidityFeatureWitness *row, const ValidityFeatureMatchResult *out,
        gboolean query)
{
  gboolean xs = FALSE, ys = FALSE;
  ValidityFeaturePoint first;

  if (!row->retained_count)
    return FALSE;
  first = query ? out->candidates[row->retained_ids[0]].p :
                  out->candidates[row->retained_ids[0]].q;
  for (guint i = 0; i < row->retained_count; i++)
    {
      const ValidityFeatureCandidate *e = &out->candidates[row->retained_ids[i]];
      ValidityFeaturePoint p = query ? e->p : e->q;

      xs |= p.x / 4 != first.x / 4;
      ys |= p.y / 4 != first.y / 4;
    }
  return xs && ys;
}

static gint
edge_order (gconstpointer a, gconstpointer b, gpointer data)
{
  const ValidityFeatureMatchResult *out = data;
  const ValidityFeatureCandidate *p = &out->candidates[*(const guint *) a];
  const ValidityFeatureCandidate *q = &out->candidates[*(const guint *) b];
  guint left[] = { p->distance, p->p.y, p->p.x, p->q.y, p->q.x };
  guint right[] = { q->distance, q->p.y, q->p.x, q->q.y, q->q.x };

  for (guint i = 0; i < G_N_ELEMENTS (left); i++)
    if (left[i] != right[i])
      return left[i] < right[i] ? -1 : 1;
  return 0;
}

static gboolean
better (const ValidityFeatureWitness *row, const ValidityFeatureWitness *best,
        gboolean upper)
{
  guint first = upper ? row->U : row->L, second = upper ? row->L : row->U;
  guint best_first = upper ? best->U : best->L;
  guint best_second = upper ? best->L : best->U;

  if (!best->present)
    return TRUE;
  if (first != best_first)
    return first > best_first;
  if (second != best_second)
    return second > best_second;
  if (row->distance_sum != best->distance_sum)
    return row->distance_sum < best->distance_sum;
  if (row->anchors[0] != best->anchors[0])
    return row->anchors[0] < best->anchors[0];
  return row->anchors[1] < best->anchors[1];
}

static gboolean
geometry (Scratch *scratch, Budget *budget, ValidityFeatureMatchResult *out)
{
  for (guint i = 0; i < out->candidate_count; i++)
    scratch->edge_order[i] = i;
  sort_indices (scratch->edge_order, out->candidate_count, edge_order, out);
  for (guint i = 0; i < out->candidate_count; i++)
    for (guint j = i + 1; j < out->candidate_count; j++)
      {
        gboolean distant;

        if (!separated (&out->candidates[i], &out->candidates[j], budget, &distant))
          return FALSE;
        if (!distant)
          continue;
        for (guint direction = 0; direction < 2; direction++)
          {
            const ValidityFeatureCandidate *a = &out->candidates[direction ? j : i];
            const ValidityFeatureCandidate *b = &out->candidates[direction ? i : j];
            Wide ux = b->p.x - a->p.x, uy = b->p.y - a->p.y;
            Wide vx = b->q.x - a->q.x, vy = b->q.y - a->q.y;
            Wide A = (ux * ux + uy * uy) * (vx * vx + vy * vy);
            Wide C = ux * vx + uy * vy, S = ux * vy - uy * vx;
            gboolean first, second;
            ValidityFeatureWitness row = { .present = TRUE,
                                          .anchors = { a->id, b->id } };

            if (!tick (budget, VALIDITY_FEATURE_MATCH_HYPOTHESES))
              return FALSE;
            out->hypotheses_constructed++;
            /* Canvas bounds and separated anchors give A>0; even generous
             * |L|<2^16, |K|<2^32, A<2^30 keep products below signed128 capacity.
             * Both anchor residuals are counted, including when first is false.
             */
            if (!inlier (a, a, C, S, A, budget, &first) ||
                !inlier (b, a, C, S, A, budget, &second))
              return FALSE;
            if (!first || !second)
              continue;
            out->hypotheses_admitted++;
            for (guint k = 0; k < out->candidate_count; k++)
              {
                const ValidityFeatureCandidate *e =
                    &out->candidates[scratch->edge_order[k]];
                gboolean inside;

                if (!inlier (e, a, C, S, A, budget, &inside))
                  return FALSE;
                if (!inside)
                  continue;
                row.inlier_ids[row.inlier_count++] = e->id;
                row.distance_sum += e->distance;
              }
            /* Reference order counts every residual before greedy spacing. */
            for (guint k = 0; k < row.inlier_count; k++)
              {
                const ValidityFeatureCandidate *e =
                    &out->candidates[row.inlier_ids[k]];
                gboolean keep = TRUE;

                for (guint h = 0; h < row.retained_count; h++)
                  {
                    if (!separated (e, &out->candidates[row.retained_ids[h]],
                                    budget, &distant))
                      return FALSE;
                    if (!distant)
                      { keep = FALSE; break; }
                  }
                if (keep)
                  row.retained_ids[row.retained_count++] = e->id;
              }
            row.D = row.retained_count;
            row.U = row.inlier_count;
            row.query_spread = spread (&row, out, TRUE);
            row.gallery_spread = spread (&row, out, FALSE);
            row.L = row.query_spread && row.gallery_spread ? row.D : 0;
            if (better (&row, &out->representative, FALSE))
              out->representative = row;
            if (better (&row, &out->upper_witness, TRUE))
              out->upper_witness = row;
          }
      }
  out->L = out->representative.L;
  out->U = out->upper_witness.U;
  return TRUE;
}

/* See ValidityFeatureMatchResult.aligned_median. */
static void
aligned_agreement (const ValidityFeatureRecord *query, gsize query_count,
                   const ValidityFeatureRecord *gallery, gsize gallery_count,
                   ValidityFeatureMatchResult *out)
{
  const ValidityFeatureWitness *w = &out->representative;
  guint m = w->present ? w->inlier_count : 0, histogram[129] = { 0 };
  out->aligned_pairs = 0;
  out->aligned_median = VALIDITY_FEATURE_MATCH_NO_MEDIAN;
  if (m < 2)
    return;
  /* An inlier id is its candidate's index (candidates()). */
  double mpx = 0, mpy = 0, mgx = 0, mgy = 0, sxx = 0, sxy = 0;
  for (guint k = 0; k < m; k++)
    {
      const ValidityFeatureCandidate *e = &out->candidates[w->inlier_ids[k]];
      mpx += e->p.x; mpy += e->p.y; mgx += e->q.x; mgy += e->q.y;
    }
  mpx /= m; mpy /= m; mgx /= m; mgy /= m;
  for (guint k = 0; k < m; k++)
    {
      const ValidityFeatureCandidate *e = &out->candidates[w->inlier_ids[k]];
      double ax = e->p.x - mpx, ay = e->p.y - mpy, bx = e->q.x - mgx, by = e->q.y - mgy;
      sxx += ax * bx + ay * by;
      sxy += ax * by - ay * bx;
    }
  double norm = sqrt (sxx * sxx + sxy * sxy);
  if (!(norm > 0))
    return;
  double c = sxx / norm, s = sxy / norm;
  double tx = mgx - (c * mpx - s * mpy), ty = mgy - (s * mpx + c * mpy);
  for (gsize i = 0; i < query_count; i++)
    {
      double x = c * query[i].x - s * query[i].y + tx, y = s * query[i].x + c * query[i].y + ty;
      if (x < 0 || x >= 144 || y < 0 || y >= 56)
        continue;
      gssize best = -1;
      double best_d2 = 0;
      for (gsize j = 0; j < gallery_count; j++)
        {
          double dx = fabs (gallery[j].x - x), dy = fabs (gallery[j].y - y);
          if (dx <= 2.5 && dy <= 2.5 && (best < 0 || dx * dx + dy * dy < best_d2))
            {
              best = j;
              best_d2 = dx * dx + dy * dy;
            }
        }
      if (best < 0)
        continue;
      guint d = 0;
      for (guint b = 0; b < VALIDITY_FEATURE_MATCH_DESCRIPTOR_BYTES; b++)
        d += __builtin_popcount (query[i].descriptor[b] ^ gallery[best].descriptor[b]);
      histogram[d]++;
      out->aligned_pairs++;
    }
  if (!out->aligned_pairs)
    return;
  guint rank = (out->aligned_pairs - 1) / 2, seen = 0;
  for (guint d = 0; d < G_N_ELEMENTS (histogram); d++)
    if ((seen += histogram[d]) > rank)
      {
        out->aligned_median = d;
        break;
      }
}

ValidityFeatureMatchStatus
validity_feature_match_pair (const ValidityFeatureRecord *query, gsize query_count,
                             const ValidityFeatureRecord *gallery, gsize gallery_count,
                             const ValidityFeatureMatchLimits *limits,
                             ValidityFeatureMatchResult **out_result,
                             ValidityFeatureMatchFailure *out_failure)
{
  Budget budget = { .limits = limits ? *limits : default_limits,
                    .exhausted = VALIDITY_FEATURE_MATCH_N_OPERATIONS };
  ValidityFeatureMatchStatus status = VALIDITY_FEATURE_MATCH_INVALID_INPUT;
  Scratch *scratch = NULL;
  ValidityFeatureMatchResult *result = NULL;

  if (out_result)
    *out_result = NULL;
  if (!out_result || query_count > 250 || gallery_count > 250 ||
      (query_count && !query) || (gallery_count && !gallery))
    goto done;
  for (guint i = 0; i < VALIDITY_FEATURE_MATCH_N_OPERATIONS; i++)
    if (budget.limits.counts[i] > default_limits.counts[i])
      goto done;
  status = VALIDITY_FEATURE_MATCH_DOMAIN_UNSUPPORTED;
  for (gsize i = 0; i < query_count; i++)
    if (query[i].x < 0 || query[i].x > 143 || query[i].y < 0 || query[i].y > 55)
      goto done;
  for (gsize i = 0; i < gallery_count; i++)
    if (gallery[i].x < 0 || gallery[i].x > 143 || gallery[i].y < 0 || gallery[i].y > 55)
      goto done;
  status = VALIDITY_FEATURE_MATCH_ALLOCATION_FAILURE;
  scratch = g_try_malloc0 (sizeof (*scratch));
  result = g_try_malloc0 (sizeof (*result));
  if (!scratch || !result)
    goto done;
  result->query_locations = group (query, query_count, scratch->query_order,
                                   scratch->query);
  result->gallery_locations = group (gallery, gallery_count, scratch->gallery_order,
                                     scratch->gallery);
  status = VALIDITY_FEATURE_MATCH_WORK_LIMIT;
  if (!candidates (query, gallery, scratch, &budget, result) ||
      !geometry (scratch, &budget, result))
    goto done;
  aligned_agreement (query, query_count, gallery, gallery_count, result);
  status = VALIDITY_FEATURE_MATCH_OK;
  result->operations = budget.used;
  *out_result = result;
  result = NULL;

done:
  g_free (scratch);
  g_free (result);
  if (out_failure)
    *out_failure = (ValidityFeatureMatchFailure) { status, budget.exhausted,
                                                  budget.used };
  return status;
}
