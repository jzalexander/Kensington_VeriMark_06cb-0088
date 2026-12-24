/* Registered biometric actions and their typed print codec.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define FP_COMPONENT "validity"
#include "drivers_api.h"
#include "validity-private.h"
#include "validity-feature-profile.h"
#include "validity-feature-match.h"

/* Isolated beta. All state belongs to one public action and OPEN. Enrollment
 * collects VALIDITY_BETA_VIEWS placements, rearming the acquisition after
 * each; as in Windows, a touch too similar to a retained view is refused until
 * VALIDITY_BETA_OVERLAP_LIMIT touches have been refused for overlap or low
 * quality. A
 * refused placement is reported as a retry and captured again, and the first view
 * anchors the print only once corroborated. As Windows does, every touch counts
 * as an attempt and enrollment completes with the views it holds once
 * VALIDITY_BETA_ATTEMPTS touches are spent, here only with at least
 * VALIDITY_BETA_MIN_VIEWS views. Verify and identify accept when any view of
 * a print supports the query (validity_beta_matches); a no-match touch that is
 * the same contact is a resting finger and is reported as remove-finger. The
 * policy string versions the view count and the support rule; change it
 * whenever either changes. Stored views do not depend on the rule, so earlier
 * prints are verified with the current one. */
#define VALIDITY_BETA_POLICY "isolated-views-aligned-v3"
/* Earlier prints: 4-12 views under the L >= 6 rule. Still verified. */
#define VALIDITY_BETA_POLICY_V2 "isolated-views-one-L6-v2"
/* Earlier prints: exactly four views. Still verified. */
#define VALIDITY_BETA_POLICY_V1 "isolated-four-view-one-L6-v1"
#define VALIDITY_BETA_V1_VIEWS 4
/* Windows' forced completion: after target + 6 = 18 attempts (study L7 §3.3,
 * §4.2). Windows completes with any retained sample; a print here keeps at
 * least the four views the previous policy required. */
#define VALIDITY_BETA_ATTEMPTS 18
#define VALIDITY_BETA_MIN_VIEWS VALIDITY_BETA_V1_VIEWS
/* Enrollment: a new view must share at least this many fitted points with a
 * retained view, so the print grows connected. */
#define VALIDITY_BETA_MIN_SUPPORT 6
/* A later touch that no retained view supports is held, up to this many (the
 * oldest dropped), and joins the print once a later admitted touch supports
 * it. Held touches never support each other, so a touch only ever joins
 * through the print, except when a provisional print restarts (below). Offline, three held touches reach twelve views in 94.7%
 * of enrollments against 80.0% without, and admit no wrong finger
 * (docs/protocol-findings.md, "Held enrollment touches"). */
#define VALIDITY_BETA_HELD 3
/* A print with fewer than VALIDITY_BETA_MIN_VIEWS views is provisional: an
 * unsupported touch that supports two held touches restarts it from those
 * three, so a print anchored on a wrong finger does not lock enrollment.
 * Offline, two wrong touches right after the first left 284 of 600
 * enrollments unable to complete, and none with the restart; no wrong finger
 * stayed in a finished print (docs/protocol-findings.md, "Provisional print
 * restart"). */
#define VALIDITY_BETA_RESTART_VIEWS 3
G_STATIC_ASSERT (VALIDITY_BETA_RESTART_VIEWS < VALIDITY_BETA_MIN_VIEWS);
/* Verification: a view supports the query when L >= VALIDITY_BETA_MATCH_L and
 * the descriptor median across the aligned overlap is at most
 * VALIDITY_BETA_MATCH_SLOPE * L + VALIDITY_BETA_MATCH_BASE. Counting fitted
 * points alone left a different finger one point below acceptance (6.3% of
 * wrong-finger probes reached L 5 against twelve-view prints). Windows weighs
 * agreement across the whole aligned overlap instead, and on our touches the
 * median carries that signal: wrong fingers at L 4-5 sit at 52 or more,
 * genuine L-5 pairs near 39. In combined form, L + (52 - median)/4 >= 10:
 * wrong fingers peak at 4.8. The line sits one point above the lowest that
 * keeps genuine acceptance, for margin; Windows' own margin comes mostly from
 * a stricter line (docs/protocol-findings.md, "Offline benchmark and Windows
 * scoring signals"). */
#define VALIDITY_BETA_MATCH_L 4
#define VALIDITY_BETA_MATCH_SLOPE 4
#define VALIDITY_BETA_MATCH_BASE 12
/* A touch this similar to another is the same contact or nearly so: a finger
 * still resting on the sensor, or a re-placement over an area already held.
 * Saved held pairs scored L 44-92 and real new touches of the same finger at
 * most 59, 2.7% at or above this (docs/protocol-findings.md, "Windows re-arm
 * and held contact"). It stands in for Windows' overlap threshold (150
 * reselected correspondences), which is defined on Windows' own matcher. */
#define VALIDITY_BETA_RESTING_L 36
/* Windows' shared rejection counter (study L7 §4.2): enrollment refuses
 * overlapping touches only while fewer than six touches have been refused for
 * overlap or low quality, then admits them, so an enrollment of similar
 * placements still completes. */
#define VALIDITY_BETA_OVERLAP_LIMIT 6
/* Why a touch needs a retry: the client's retry kind, whether Windows'
 * rejection counter counts it (overlap and low quality only), and whether it
 * is an enrollment attempt (every touch the matcher sees; an image refused
 * before matching is not). */
typedef struct
{
  const gchar *message;
  FpDeviceRetry retry;
  gboolean rejection, attempt;
} ValidityBetaRefusal;
static const ValidityBetaRefusal validity_beta_resting = { "finger still on the sensor", FP_DEVICE_RETRY_REMOVE_FINGER, TRUE, TRUE };
static const ValidityBetaRefusal validity_beta_low_quality = { "low-quality enrollment view", FP_DEVICE_RETRY_GENERAL, TRUE, TRUE };
static const ValidityBetaRefusal validity_beta_inconsistent = { "enrollment view inconsistent with the print", FP_DEVICE_RETRY_GENERAL, FALSE, TRUE };
/* A restart that leaves the view count unchanged is reported as a retry. */
static const ValidityBetaRefusal validity_beta_restarted = { "enrollment restarted from consistent touches", FP_DEVICE_RETRY_GENERAL, FALSE, TRUE };
static const ValidityBetaRefusal validity_beta_invalid = { "invalid enrollment view", FP_DEVICE_RETRY_GENERAL, FALSE, TRUE };
static const ValidityBetaRefusal validity_beta_invalid_capture = { "invalid captured view", FP_DEVICE_RETRY_GENERAL, FALSE, TRUE };
/* Images Windows refuses before matching: too little ridge activity (reject
 * reason 7) and the firmware's too-fast flag (reason 5). */
static const ValidityBetaRefusal validity_beta_unclear = { "finger image not clear enough", FP_DEVICE_RETRY_GENERAL, FALSE, FALSE };
static const ValidityBetaRefusal validity_beta_too_fast = { "finger moved too fast", FP_DEVICE_RETRY_TOO_SHORT, FALSE, FALSE };
static const ValidityBetaRefusal validity_beta_low_quality_capture = { "low-quality captured view", FP_DEVICE_RETRY_GENERAL, FALSE, TRUE };

static GError *
validity_beta_retry_new (const ValidityBetaRefusal *refused)
{
  return fpi_device_retry_new_msg (refused->retry, "%s", refused->message);
}
#define VALIDITY_BETA_MIN_RECORDS 6
/* Stored record: x, y, then the 16-byte descriptor. */
#define VALIDITY_BETA_RECORD_BYTES 18
/* Largest valid print: every view full, plus the two strings and framing. */
#define VALIDITY_BETA_MAX_PRINT_BYTES \
  (VALIDITY_BETA_VIEWS * VALIDITY_BETA_RECORD_BYTES * VALIDITY_FEATURE_MATCH_MAX_RECORDS + 1024)
/* Quality floors. Windows scores a sample as (points with diagnostic byte > 15)
 * * 100 / 250 and requires quality 30 to enroll and 10 to verify
 * (docs/protocol-findings.md, "Enrollment rejection codes" and "Sign-in threshold
 * and comparison mode"); on the shared 250-record scale that is 75 and 25
 * retained records. Our extractor exposes no per-point diagnostic byte, so these
 * are approximate translations onto the retained count. Saved genuine captures
 * retain 238-250 records, so the floors reject partial contacts only; they are
 * not a recognition lever. */
#define VALIDITY_BETA_MIN_QUALITY_RECORDS 75
#define VALIDITY_BETA_MIN_VERIFY_RECORDS 25

typedef struct {
  ValidityBetaSample views[VALIDITY_BETA_VIEWS];
  guint n_views;
  FpPrint *source; /* Borrowed identify gallery entry; NULL otherwise. */
} ValidityBetaPrint;

typedef struct {
  ValidityBetaPrint *prints; /* Enrollment builds prints[0]. */
  guint n_prints, n_slots;
  ValidityBetaSample query; /* The captured touch, for every action. */
  ValidityBetaSample previous; /* Verify/identify: the OPEN's last scored touch. */
  gboolean scored; /* The query was compared (verify/identify). */
  guint rejections; /* Enrollment touches refused for overlap or low quality. */
  guint view; /* Accepted enrollment views. */
  guint attempts; /* Enrollment touches scored or refused, as Windows counts them. */
  guint candidates; /* Uncorroborated first views held while view == 1. */
  ValidityBetaSample held[VALIDITY_BETA_HELD]; /* Unsupported later touches, oldest first. */
  guint n_held;
  guint admitted; /* Views the scored touch added: itself and any held touch it linked. */
  gboolean enrolling;
  const ValidityBetaRefusal *refused; /* Why the checked touch needs a retry. */
  gint match; /* First supporting print in gallery order, or -1. */
  GError *error;
} ValidityBetaWork;

typedef struct {
  ValidityNativeOpen *open;
  GCancellable *cancel;
  FpiDeviceAction action;
  ValidityFeatureExtractResult *features;
  ValidityAcquisitionOutcome outcome;
  ValidityBetaWork *work;
} ValidityBetaAction;

/* An unplugged reader first fails the running transfer; the hub reports it gone
 * a little later (0.27 s, live 2026-12-24). Only then is it known as
 * removed, so an action that failed that way waits this long before it ends. */
enum { VALIDITY_BETA_REMOVAL_MS = 1000 };
typedef struct ValidityBetaEnding {
  ValidityBetaAction *action;
  GError *error;
  GSource *timeout; /* Owned by the main context. */
} ValidityBetaEnding;
static void validity_beta_end (FpDevice *device, GError *error);

/* LIGHT is the cleanup state: it runs however the action ends. */
enum { BETA_SESSION, BETA_CAPTURE, BETA_ABSORB, BETA_SCORE, BETA_LIGHT, BETA_STATES };

static void
validity_beta_work_free (gpointer data)
{
  ValidityBetaWork *work = data;
  g_clear_error (&work->error);
  if (work->prints)
    OPENSSL_cleanse (work->prints, work->n_slots * sizeof (*work->prints));
  g_free (work->prints);
  OPENSSL_cleanse (work, sizeof (*work));
  g_free (work);
}

static gboolean
validity_beta_sample (ValidityFeatureExtractResult **features, ValidityBetaSample *sample)
{
  g_autoptr(ValidityFeatureExtractResult) result = g_steal_pointer (features);
  if (!result || result->count < VALIDITY_BETA_MIN_RECORDS || result->count > G_N_ELEMENTS (sample->records))
    return FALSE;
  sample->count = result->count;
  for (guint i = 0; i < sample->count; i++)
    {
      const ValidityExtractedFeature *record = &result->records[i];
      if (record->x < 0 || record->x >= 144 || record->y < 0 || record->y >= 56)
        return FALSE;
      sample->records[i].x = record->x;
      sample->records[i].y = record->y;
      memcpy (sample->records[i].descriptor, record->descriptor, 16);
    }
  return TRUE;
}

static GVariant *
validity_beta_encode (const ValidityBetaWork *work)
{
  GVariantBuilder views;
  g_variant_builder_init (&views, G_VARIANT_TYPE ("aay"));
  for (guint v = 0; v < work->view; v++)
    {
      guint8 bytes[VALIDITY_BETA_RECORD_BYTES * VALIDITY_FEATURE_MATCH_MAX_RECORDS];
      const ValidityBetaSample *sample = &work->prints[0].views[v];
      for (guint i = 0; i < sample->count; i++)
        {
          guint8 *out = bytes + VALIDITY_BETA_RECORD_BYTES * i;
          out[0] = sample->records[i].x;
          out[1] = sample->records[i].y;
          memcpy (out + 2, sample->records[i].descriptor, 16);
        }
      g_variant_builder_add_value (&views, g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
          bytes, VALIDITY_BETA_RECORD_BYTES * sample->count, 1));
      OPENSSL_cleanse (bytes, sizeof bytes);
    }
  return g_variant_ref_sink (g_variant_new ("(ss@aay)", VALIDITY_BETA_POLICY,
      validity_feature_profile_get_id (), g_variant_builder_end (&views)));
}

static gboolean
validity_beta_decode (FpPrint *print, ValidityBetaPrint *out)
{
  g_autoptr(GVariant) payload = NULL;
  g_object_get (print, "fpi-data", &payload, NULL);
  if (!payload || !g_variant_is_of_type (payload, G_VARIANT_TYPE ("(ssaay)")) ||
      g_variant_get_size (payload) > VALIDITY_BETA_MAX_PRINT_BYTES || !g_variant_is_normal_form (payload))
    return FALSE;
  const gchar *policy, *profile;
  g_autoptr(GVariant) views = NULL;
  g_variant_get (payload, "(&s&s@aay)", &policy, &profile, &views);
  gsize n = g_variant_n_children (views);
  gboolean valid = g_str_equal (profile, validity_feature_profile_get_id ()) &&
                   (g_str_equal (policy, VALIDITY_BETA_POLICY) || g_str_equal (policy, VALIDITY_BETA_POLICY_V2) ?
                      n >= VALIDITY_BETA_MIN_VIEWS && n <= VALIDITY_BETA_VIEWS :
                      g_str_equal (policy, VALIDITY_BETA_POLICY_V1) && n == VALIDITY_BETA_V1_VIEWS);
  out->n_views = valid ? n : 0;
  for (guint v = 0; valid && v < n; v++)
    {
      g_autoptr(GVariant) array = g_variant_get_child_value (views, v);
      gsize size;
      const guint8 *bytes = g_variant_get_fixed_array (array, &size, 1);
      ValidityBetaSample *sample = &out->views[v];
      if (size % VALIDITY_BETA_RECORD_BYTES || size < VALIDITY_BETA_RECORD_BYTES * VALIDITY_BETA_MIN_RECORDS ||
          size > VALIDITY_BETA_RECORD_BYTES * G_N_ELEMENTS (sample->records))
        {
          valid = FALSE;
          break;
        }
      sample->count = size / VALIDITY_BETA_RECORD_BYTES;
      for (guint i = 0; i < sample->count; i++)
        {
          const guint8 *in = bytes + VALIDITY_BETA_RECORD_BYTES * i;
          sample->records[i].x = in[0];
          sample->records[i].y = in[1];
          memcpy (sample->records[i].descriptor, in + 2, 16);
          valid &= sample->records[i].x < 144 && sample->records[i].y < 56;
        }
    }
  if (!valid)
    OPENSSL_cleanse (out, sizeof (*out));
  return valid;
}

/* Compare a query sample against one gallery sample; cancellation or a
 * failed comparison sets work->error. The work budget runs out only when the
 * two samples agree on more points than it can count, as a finger captured
 * twice without moving does (2026-12-15 hardware run). */
static ValidityFeatureMatchStatus
validity_beta_compare (ValidityBetaWork *work, const ValidityBetaSample *query,
                       const ValidityBetaSample *gallery, guint *L, guint *median, GCancellable *cancel)
{
  g_autoptr(ValidityFeatureMatchResult) result = NULL;
  *L = 0;
  if (median)
    *median = VALIDITY_FEATURE_MATCH_NO_MEDIAN;
  if (g_cancellable_set_error_if_cancelled (cancel, &work->error))
    return VALIDITY_FEATURE_MATCH_INVALID_INPUT;
  ValidityFeatureMatchStatus status = validity_feature_match_pair (query->records, query->count,
      gallery->records, gallery->count, NULL, &result, NULL);
  if (status == VALIDITY_FEATURE_MATCH_OK)
    {
      *L = result->L;
      if (median)
        *median = result->aligned_median;
    }
  else if (status != VALIDITY_FEATURE_MATCH_WORK_LIMIT)
    work->error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "bounded native comparison failed");
  return status;
}

/* How similar two touches are, for building a print and telling a resting
 * finger: an exhausted budget is the most similar there is (G_MAXUINT). */
static guint
validity_beta_similarity (ValidityBetaWork *work, const ValidityBetaSample *query,
                          const ValidityBetaSample *gallery, GCancellable *cancel)
{
  guint L;
  return validity_beta_compare (work, query, gallery, &L, NULL, cancel) == VALIDITY_FEATURE_MATCH_WORK_LIMIT ? G_MAXUINT : L;
}

/* The authentication decision fails closed: it accepts only a completed
 * comparison, and an exhausted one is an error. */
static gboolean
validity_beta_matches (ValidityBetaWork *work, const ValidityBetaSample *query,
                       const ValidityBetaSample *gallery, GCancellable *cancel)
{
  guint L, median;
  if (validity_beta_compare (work, query, gallery, &L, &median, cancel) == VALIDITY_FEATURE_MATCH_WORK_LIMIT)
    work->error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "bounded native comparison failed");
  return L >= VALIDITY_BETA_MATCH_L && median != VALIDITY_FEATURE_MATCH_NO_MEDIAN &&
         median <= VALIDITY_BETA_MATCH_SLOPE * L + VALIDITY_BETA_MATCH_BASE;
}

static void
validity_beta_score (GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
  ValidityBetaWork *work = data;
  (void) source;
  if (work->enrolling)
    {
      /* Admit the touch. While the overlap test is on, a touch must not be
       * the same contact as a retained view (a resting finger or a repeated
       * placement); every later view must be supported by a retained view. The
       * first view anchors the print
       * only once another touch corroborates it: until then, touches it does
       * not support are held as candidate first views (the oldest is dropped
       * when the slots are full), and the first candidate a new touch supports
       * becomes the anchor. A wrong or poorly placed first touch therefore
       * delays enrollment instead of locking it. A later touch no view
       * supports is held the same way, until a later view links it. */
      ValidityBetaSample *views = work->prints[0].views;
      const ValidityBetaSample *touch = &work->query;
      guint retained = work->view == 1 ? work->candidates : work->view;
      work->refused = NULL;
      work->admitted = 0;
      for (guint p = 0; work->rejections < VALIDITY_BETA_OVERLAP_LIMIT && !work->refused && !work->error && p < retained; p++)
        if (validity_beta_similarity (work, touch, &views[p], cancel) >= VALIDITY_BETA_RESTING_L)
          work->refused = &validity_beta_resting;
      if (work->refused || work->error)
        ;
      else if (work->view == 0)
        {
          views[0] = *touch;
          work->candidates = 1;
          work->admitted = 1;
        }
      else if (work->view == 1)
        {
          gint anchor = -1;
          for (guint c = 0; anchor < 0 && !work->error && c < work->candidates; c++)
            if (validity_beta_similarity (work, touch, &views[c], cancel) >= VALIDITY_BETA_MIN_SUPPORT)
              anchor = c;
          if (anchor >= 0)
            {
              if (anchor > 0)
                views[0] = views[anchor];
              views[1] = *touch;
              work->admitted = 1;
            }
          else if (!work->error)
            {
              if (work->candidates == VALIDITY_BETA_VIEWS)
                memmove (&views[0], &views[1], (--work->candidates) * sizeof (views[0]));
              views[work->candidates++] = *touch;
              work->refused = &validity_beta_inconsistent;
            }
        }
      else
        {
          /* Supported by any retained view: the print grows connected, so
           * coverage is not limited to the first view's area. */
          gboolean supported = FALSE;
          for (guint v = 0; !supported && !work->error && v < work->view; v++)
            supported = validity_beta_similarity (work, touch, &views[v], cancel) >= VALIDITY_BETA_MIN_SUPPORT;
          if (supported)
            {
              views[work->view] = *touch;
              work->admitted = 1;
              /* Held touches this one supports join the print, unless one is
               * now the same contact as a retained view, which is dropped
               * like a refused overlap but not counted as one. */
              for (guint h = 0; h < work->n_held && !work->error;)
                if (work->view + work->admitted < VALIDITY_BETA_VIEWS &&
                    validity_beta_similarity (work, touch, &work->held[h], cancel) >= VALIDITY_BETA_MIN_SUPPORT)
                  {
                    gboolean overlap = FALSE;
                    for (guint v = 0; work->rejections < VALIDITY_BETA_OVERLAP_LIMIT && !overlap && !work->error &&
                         v < work->view + work->admitted; v++)
                      overlap = validity_beta_similarity (work, &work->held[h], &views[v], cancel) >= VALIDITY_BETA_RESTING_L;
                    if (!overlap && !work->error)
                      views[work->view + work->admitted++] = work->held[h];
                    memmove (&work->held[h], &work->held[h + 1], (--work->n_held - h) * sizeof (work->held[0]));
                  }
                else
                  h++;
            }
          else if (!work->error)
            {
              /* The only place held touches count together: while the print
               * is provisional, a touch supporting two of them replaces it. */
              guint agree[VALIDITY_BETA_RESTART_VIEWS - 1], n_agree = 0;
              for (guint h = 0; work->view < VALIDITY_BETA_MIN_VIEWS && n_agree < G_N_ELEMENTS (agree) &&
                   !work->error && h < work->n_held; h++)
                if (validity_beta_similarity (work, touch, &work->held[h], cancel) >= VALIDITY_BETA_MIN_SUPPORT)
                  agree[n_agree++] = h;
              if (work->error)
                ;
              else if (n_agree == G_N_ELEMENTS (agree))
                {
                  views[0] = work->held[agree[0]];
                  views[1] = work->held[agree[1]];
                  views[2] = *touch;
                  for (guint a = n_agree; a-- > 0;)
                    memmove (&work->held[agree[a]], &work->held[agree[a] + 1],
                             (--work->n_held - agree[a]) * sizeof (work->held[0]));
                  work->admitted = VALIDITY_BETA_RESTART_VIEWS - work->view;
                  if (!work->admitted)
                    work->refused = &validity_beta_restarted;
                }
              else
                {
                  /* Held, but refused: it joins only if a later view links it. */
                  if (work->n_held == VALIDITY_BETA_HELD)
                    memmove (&work->held[0], &work->held[1], (--work->n_held) * sizeof (work->held[0]));
                  work->held[work->n_held++] = *touch;
                  work->refused = &validity_beta_inconsistent;
                }
            }
        }
    }
  else
    /* One-support rule per print: a print matches when any of its views supports
     * the query. Identify takes the first matching print in gallery order and
     * never compares scores across prints, as Windows does. */
    for (guint i = 0; work->match < 0 && !work->error && i < work->n_prints; i++)
      for (guint v = 0; work->match < 0 && !work->error && v < work->prints[i].n_views; v++)
        if (validity_beta_matches (work, &work->query, &work->prints[i].views[v], cancel))
          work->match = i;
  /* A no-match touch that is the same contact is a finger left resting (this
   * reader re-captures it; the finger-up wait does not prevent that): report
   * remove-finger, which fprintd retries without counting a failed attempt,
   * instead of another no-match. A match is never refused. */
  if (!work->enrolling && !work->error)
    {
      work->scored = TRUE;
      if (work->match < 0 && work->previous.count &&
          validity_beta_similarity (work, &work->query, &work->previous, cancel) >= VALIDITY_BETA_RESTING_L)
        work->refused = &validity_beta_resting;
    }
  g_task_return_boolean (task, TRUE);
}

/* The only re-arm path: hand the drained action a fresh acquisition. */
static void
validity_beta_rearm (FpiSsm *ssm)
{
  ValidityBetaAction *action = fpi_ssm_get_data (ssm);
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (fpi_ssm_get_device (ssm));
  g_assert (self->acquisition_ssm == NULL && self->native_open == action->open && action->features == NULL);
  action->open->acquisition_spent = FALSE;
  fpi_ssm_jump_to_state (ssm, BETA_SESSION);
}

/* Whether the action's client or its reader has gone, whatever came of it. */
static gboolean
validity_beta_over (FpDevice *device, const ValidityBetaAction *action, GError **error)
{
  gboolean removed;
  g_object_get (device, "removed", &removed, NULL);
  if (!removed)
    return g_cancellable_set_error_if_cancelled (action->cancel, error);
  g_propagate_error (error, fpi_device_error_new (FP_DEVICE_ERROR_REMOVED));
  return TRUE;
}

/* Before the machine sleeps, an action with nothing running on the reader
 * parks here, its light off. It keeps everything it has, such as accepted
 * enrollment views. Nothing can wake a parked action for a cancellation or a
 * removal that came before, so those end it here. */
static void
validity_beta_park (FpiSsm *ssm)
{
  ValidityBetaAction *action = fpi_ssm_get_data (ssm);
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  GError *error = NULL;
  if (validity_beta_over (device, action, &error))
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }
  self->suspend_pending = FALSE;
  self->parked = ssm;
  self->native_open->session_stale = TRUE;
  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  fpi_device_suspend_complete (device, NULL);
}

/* Let a parked action go on, or end it with `error`. */
static void
validity_beta_unpark (FpiDeviceValidity0088 *self, GError *error)
{
  FpiSsm *ssm = g_steal_pointer (&self->parked);
  if (error)
    fpi_ssm_mark_failed (ssm, error);
  else
    fpi_ssm_jump_to_state (ssm, BETA_SESSION);
}

/* libfprint calls this only while an action runs. */
void
validity_suspend (FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  if (self->action_ssm == NULL)
    {
      /* The action has ended and only its report is outstanding. */
      fpi_device_suspend_complete (device, NULL);
      return;
    }
  self->suspend_pending = TRUE;
  validity_acquisition_interrupt_wait (self);
}

void
validity_resume (FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  fpi_device_resume_complete (device, NULL);
  if (self->parked)
    validity_beta_unpark (self, NULL);
}

/* The acquisition ends itself on the action's cancellable, which libfprint
 * cancels first; a parked action has nothing running to notice it. */
void
validity_cancel (FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  if (self->parked)
    validity_beta_unpark (self, NULL);
}

/* libfprint never resumes a removed device, and reports the removal only once
 * the action ends. */
void
validity_removed (FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  if (self->parked)
    validity_beta_unpark (self, fpi_device_error_new (FP_DEVICE_ERROR_REMOVED));
  else if (self->ending)
    {
      g_source_destroy (self->ending->timeout);
      validity_beta_end (device, fpi_device_error_new (FP_DEVICE_ERROR_REMOVED));
    }
}

/* Accept the checked enrollment view, or report a retry for it, then rearm the
 * drained acquisition at once, as Windows does. A finger still resting on the
 * sensor is captured again and refused as a remove-finger retry; anything else
 * is a general retry. Windows never fails an enrollment for refused touches,
 * so neither does this: the client cancels. An accepted touch that links held
 * touches adds several views, and each is reported as its own stage. */
static void
validity_beta_enroll_step (FpiSsm *ssm, const ValidityBetaRefusal *refused)
{
  ValidityBetaAction *action = fpi_ssm_get_data (ssm);
  FpDevice *device = fpi_ssm_get_device (ssm);
  ValidityBetaWork *work = action->work;
  guint stage = work->view;
  if (!refused || refused->attempt)
    work->attempts++;
  if (refused && refused->rejection)
    work->rejections++;
  if (!refused)
    work->view += work->admitted;
  gboolean done = work->view == VALIDITY_BETA_VIEWS ||
                  (work->attempts >= VALIDITY_BETA_ATTEMPTS && work->view >= VALIDITY_BETA_MIN_VIEWS);
  /* The last view of a completed enrollment completes it instead. */
  while (++stage < work->view + !done)
    fpi_device_enroll_progress (device, stage, NULL, NULL);
  if (done)
    {
      fpi_ssm_mark_completed (ssm);
      return;
    }
  if (refused)
    fpi_device_enroll_progress (device, work->view, NULL, validity_beta_retry_new (refused));
  /* Windows does not signal an image it refused before matching. */
  if (refused && refused->attempt)
    validity_start_light (ssm, VALIDITY_LIGHT_REFUSED, validity_beta_rearm);
  else
    validity_beta_rearm (ssm);
}

/* The reader's light shows how the action ended. The scan light stays on after
 * a retry, as its client asks again at once, and after an identification with
 * nothing to compare against, which fprintd runs before a first enrollment.
 * After a failure the reader's state is unknown, so nothing more is sent. */
static void
validity_beta_light (FpiSsm *ssm)
{
  ValidityBetaAction *action = fpi_ssm_get_data (ssm);
  const ValidityBetaWork *work = action->work;
  GError *error = fpi_ssm_get_error (ssm);
  if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
    validity_start_light (ssm, VALIDITY_LIGHT_OFF, fpi_ssm_next_state);
  else if (error || (!work->enrolling && (work->refused || work->n_prints == 0)))
    fpi_ssm_next_state (ssm);
  else
    validity_start_light (ssm, work->enrolling || work->match >= 0 ? VALIDITY_LIGHT_ACCEPTED : VALIDITY_LIGHT_REFUSED,
                          fpi_ssm_next_state);
}

/* A verification or identification has its result. One that needs a retry
 * waits for the next touch itself while the machine is going to sleep, since
 * libfprint would refuse the client's new request until it wakes. */
static void
validity_beta_verified (FpiSsm *ssm)
{
  ValidityBetaAction *action = fpi_ssm_get_data (ssm);
  if (action->work->refused && FPI_DEVICE_VALIDITY_0088 (fpi_ssm_get_device (ssm))->suspend_pending)
    {
      action->work->refused = NULL;
      action->work->scored = FALSE;
      validity_beta_rearm (ssm);
    }
  else
    fpi_ssm_mark_completed (ssm);
}

static void
validity_beta_scored (GObject *source, GAsyncResult *result, gpointer data)
{
  FpiSsm *ssm = data;
  ValidityBetaAction *action = fpi_ssm_get_data (ssm);
  GError *error = NULL;
  (void) source;
  g_task_propagate_boolean (G_TASK (result), &error);
  if (!error && action->work->error)
    error = g_steal_pointer (&action->work->error);
  if (!error) g_cancellable_set_error_if_cancelled (action->cancel, &error);
  if (error) fpi_ssm_mark_failed (ssm, error);
  else if (action->work->enrolling) validity_beta_enroll_step (ssm, action->work->refused);
  else validity_beta_verified (ssm);
}

static void
validity_beta_state (FpiSsm *ssm, FpDevice *device)
{
  ValidityBetaAction *action = fpi_ssm_get_data (ssm);
  ValidityBetaWork *work = action->work;
  GError *error = NULL;
  int state = fpi_ssm_get_cur_state (ssm);
  if (state == BETA_LIGHT)
    {
      validity_beta_light (ssm);
      return;
    }
  if (g_cancellable_set_error_if_cancelled (action->cancel, &error))
    goto fail;
  if (state <= BETA_CAPTURE && FPI_DEVICE_VALIDITY_0088 (device)->suspend_pending)
    {
      validity_start_light (ssm, VALIDITY_LIGHT_OFF, validity_beta_park);
      return;
    }
  switch (state)
    {
    case BETA_SESSION:
      if (action->open->session_stale || validity_session_slept (action->open))
        validity_start_session_replacement (ssm);
      else
        fpi_ssm_next_state (ssm);
      return;
    case BETA_CAPTURE:
      if (validity_start_native_acquisition (ssm, &action->features, &action->outcome, &error)) return;
      break;
    case BETA_ABSORB:
      {
        const ValidityBetaRefusal *refused = NULL;
        if (action->outcome == VALIDITY_ACQUISITION_NO_IMAGE || action->outcome == VALIDITY_ACQUISITION_INTERRUPTED)
          {
            /* Nothing was captured and the reader's capture is finished: wait
             * for the next placement in the same action, after a sleep if one
             * interrupted this. */
            validity_beta_rearm (ssm);
            return;
          }
        if (action->outcome == VALIDITY_ACQUISITION_REFUSED_IMAGE)
          refused = &validity_beta_unclear;
        else if (action->outcome == VALIDITY_ACQUISITION_TOO_FAST_IMAGE)
          refused = &validity_beta_too_fast;
        else if (!validity_beta_sample (&action->features, &work->query))
          refused = work->enrolling ? &validity_beta_invalid : &validity_beta_invalid_capture;
        else if (work->query.count < (work->enrolling ? VALIDITY_BETA_MIN_QUALITY_RECORDS :
                                                        VALIDITY_BETA_MIN_VERIFY_RECORDS))
          refused = work->enrolling ? &validity_beta_low_quality : &validity_beta_low_quality_capture;
        if (!work->enrolling)
          {
            /* A refused capture ends verification or identification cleanly
             * with a retry report, as a refused enrollment touch is retried. */
            work->refused = refused;
            if (refused) validity_beta_verified (ssm);
            else fpi_ssm_next_state (ssm);
            return;
          }
        fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
        /* Admission compares the touch with retained views off the main context. */
        if (refused)
          validity_beta_enroll_step (ssm, refused);
        else
          fpi_ssm_next_state (ssm);
      }
      return;
    case BETA_SCORE:
      {
        g_autoptr(GTask) task = g_task_new (NULL, action->cancel, validity_beta_scored, ssm);
        g_task_set_return_on_cancel (task, FALSE);
        g_task_set_check_cancellable (task, FALSE);
        g_task_set_task_data (task, action->work, NULL);
        g_task_run_in_thread (task, validity_beta_score);
      }
      return;
    default: g_assert_not_reached ();
    }
fail:
  fpi_ssm_mark_failed (ssm, error);
}

/* The OPEN admits another action after a clean result or a cancellation:
 * the acquisition reports a cancellation only with nothing armed on the
 * reader (an armed capture is stopped first). Any other failure needs a
 * fresh OPEN. */
static gboolean
validity_beta_drained (const GError *error)
{
  return error == NULL || g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
}

/* Report the action's result; `action` ends here. */
static void
validity_beta_report (FpDevice *device, ValidityBetaAction *action, GError *error)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  if (g_error_matches (error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_NO_DEVICE))
    {
      g_clear_error (&error);
      error = fpi_device_error_new (FP_DEVICE_ERROR_REMOVED);
    }
  if (!error) validity_beta_over (device, action, &error);
  if (action->work->enrolling)
    {
      FpPrint *print = NULL;
      if (!error)
        {
          g_autoptr(GVariant) payload = validity_beta_encode (action->work);
          fpi_device_get_enroll_data (device, &print);
          g_object_ref (print);
          fpi_print_set_type (print, FPI_PRINT_RAW);
          g_object_set (print, "fpi-data", payload, NULL);
        }
      if (validity_beta_drained (error))
        action->open->beta_state = VALIDITY_BETA_READY;
      fpi_device_enroll_complete (device, print, error);
    }
  else
    {
      gboolean identify = action->action == FPI_DEVICE_ACTION_IDENTIFY;
      gint match = action->work->match;
      if (!error)
        {
          GError *retry = action->work->refused ? validity_beta_retry_new (action->work->refused) : NULL;
          if (action->work->scored)
            action->open->last_touch = action->work->query;
          if (identify)
            fpi_device_identify_report (device, match >= 0 ? action->work->prints[match].source : NULL, NULL, retry);
          else
            fpi_device_verify_report (device, retry ? FPI_MATCH_ERROR : match >= 0 ? FPI_MATCH_SUCCESS : FPI_MATCH_FAIL,
                                      NULL, retry);
          /* Emit the final status while libfprint still forwards cancellation
           * from synchronous client callbacks to the action cancellable. */
          fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
          g_cancellable_set_error_if_cancelled (action->cancel, &error);
        }
      if (validity_beta_drained (error))
        action->open->beta_state = VALIDITY_BETA_READY;
      if (identify) fpi_device_identify_complete (device, error);
      else fpi_device_verify_complete (device, error);
    }
  validity_feature_extract_result_free (action->features);
  validity_beta_work_free (action->work);
  g_object_unref (action->cancel);
  g_free (action);
  if (self->suspend_pending)
    {
      /* The action ended by itself before it could park. */
      self->suspend_pending = FALSE;
      fpi_device_suspend_complete (device, NULL);
    }
}

/* End the action that waited: with `error`, or with its own. */
static void
validity_beta_end (FpDevice *device, GError *error)
{
  g_autofree ValidityBetaEnding *ending = g_steal_pointer (&FPI_DEVICE_VALIDITY_0088 (device)->ending);
  if (error)
    g_error_free (ending->error);
  validity_beta_report (device, ending->action, error ? error : ending->error);
}

static void
validity_beta_not_removed (FpDevice *device, gpointer data)
{
  (void) data;
  validity_beta_end (device, NULL);
}

static void
validity_beta_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  ValidityBetaAction *action = fpi_ssm_get_data (ssm);
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  gboolean removed;
  g_assert (self->action_ssm == ssm && self->parked == NULL && self->native_open == action->open &&
            fpi_device_get_current_action (device) == action->action &&
            fpi_device_get_cancellable (device) == action->cancel);
  self->action_ssm = NULL;
  g_object_get (device, "removed", &removed, NULL);
  if (removed || !validity_transfer_failed (error))
    {
      validity_beta_report (device, action, error);
      return;
    }
  self->ending = g_new (ValidityBetaEnding, 1);
  *self->ending = (ValidityBetaEnding) { action, error,
    fpi_device_add_timeout (device, VALIDITY_BETA_REMOVAL_MS, validity_beta_not_removed, NULL, NULL) };
}

static void
validity_beta_start (FpDevice *device)
{
  FpiDeviceValidity0088 *self = FPI_DEVICE_VALIDITY_0088 (device);
  ValidityNativeOpen *open = self->native_open;
  FpiDeviceAction kind = fpi_device_get_current_action (device);
  gboolean enrolling = kind == FPI_DEVICE_ACTION_ENROLL;
  GError *error = NULL;
  ValidityBetaWork *work = g_new0 (ValidityBetaWork, 1);
  work->enrolling = enrolling;
  work->match = -1;

  if (!open || !self->beta_enabled || !open->prepared)
    error = fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED, "isolated beta needs explicitly prepared capture resources");
  else if (!(open->beta_state == VALIDITY_BETA_FRESH && !open->acquisition_spent) &&
           open->beta_state != VALIDITY_BETA_READY)
    error = fpi_device_error_new_msg (FP_DEVICE_ERROR_BUSY, "isolated beta requires a fresh OPEN");
  if (!error && enrolling)
    {
      work->prints = g_new0 (ValidityBetaPrint, 1);
      work->n_prints = work->n_slots = 1;
    }
  else if (!error)
    {
      /* Identify skips prints of another format or policy, and with none left
       * still captures and reports no match, as host-matching drivers do for an
       * empty gallery (fprintd identifies before every enrollment). Verify needs
       * its one print. */
      GPtrArray *gallery = NULL;
      FpPrint *single = NULL;
      if (kind == FPI_DEVICE_ACTION_IDENTIFY) fpi_device_get_identify_data (device, &gallery);
      else fpi_device_get_verify_data (device, &single);
      work->previous = open->last_touch;
      work->n_slots = gallery ? gallery->len : 1;
      work->prints = g_new0 (ValidityBetaPrint, MAX (work->n_slots, 1));
      for (guint i = 0; i < work->n_slots; i++)
        {
          FpPrint *print = gallery ? g_ptr_array_index (gallery, i) : single;
          if (validity_beta_decode (print, &work->prints[work->n_prints]))
            work->prints[work->n_prints++].source = print;
        }
      if (work->n_prints == 0 && !gallery)
        error = fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID, "incompatible isolated beta print");
    }
  if (error)
    {
      validity_beta_work_free (work);
      if (enrolling) fpi_device_enroll_complete (device, NULL, error);
      else if (kind == FPI_DEVICE_ACTION_IDENTIFY) fpi_device_identify_complete (device, error);
      else fpi_device_verify_complete (device, error);
      return;
    }
  if (open->beta_state == VALIDITY_BETA_READY)
    {
      g_assert (self->acquisition_ssm == NULL);
      open->acquisition_spent = FALSE;
    }
  open->beta_state = VALIDITY_BETA_SPENT;
  ValidityBetaAction *action = g_new0 (ValidityBetaAction, 1);
  action->open = open;
  action->action = kind;
  action->cancel = g_object_ref (fpi_device_get_cancellable (device));
  action->work = work;
  FpiSsm *parent = fpi_ssm_new_full (device, validity_beta_state, BETA_STATES, BETA_LIGHT, "biometric-action");
  fpi_ssm_set_data (parent, action, NULL);
  self->action_ssm = parent;
  fpi_ssm_start (parent, validity_beta_done);
}

void
validity_enroll (FpDevice *device)
{
  validity_beta_start (device);
}

void
validity_verify (FpDevice *device)
{
  validity_beta_start (device);
}

void
validity_identify (FpDevice *device)
{
  validity_beta_start (device);
}
