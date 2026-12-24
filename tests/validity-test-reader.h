/* Reader model for 06cb:0088 capture behaviour (test-only).
 *
 * A pure model of what the reader does with acquisition-time commands and
 * when it raises interrupt statuses, on a virtual millisecond clock. It has
 * no TLS or transfer plumbing: the fake in test-native-open.c decrypts each
 * command, passes the plaintext here, and encrypts the reply. Every rule
 * cites its evidence; rules not yet observed on hardware are assumptions a
 * test can switch (see docs/protocol-findings.md and the Windows study).
 */
#pragma once

#include <glib.h>
#include <string.h>

typedef enum {
  TEST_READER_IDLE,       /* no capture armed */
  TEST_READER_ARMED,      /* capture program accepted, waiting for a finger */
  TEST_READER_IMAGE,      /* image ready, not yet read */
  TEST_READER_UNFINISHED, /* capture ended without an image (07) */
  TEST_READER_GONE,       /* disconnected */
} TestReaderState;

typedef struct {
  /* A1 (gap G2): status of `51 00 00 00 00` after `07`. Live: 7, three of
   * three (2026-12-15). Windows reads on 0/7. */
  guint8 probe_status;
  /* A2: after that probe the reader holds a record the read returns and
   * that finishes the capture. Live: yes (status 0, 8082 B). When false, the
   * probe changes nothing. */
  gboolean probe_finishes;
  /* A3: does `04` + `52` finish it? */
  gboolean stop_finishes;
  /* A4: under control 0x23 the image waits for the lift (else fixed hold). */
  gboolean enroll_waits_for_lift;
  /* Status of the first image read after image-ready (Windows: 1, 2, 5, 6, 7
   * repeat the read; 4 stops; others are failures). Live: always 0. */
  guint8 first_read_status;
  /* Reason a quick lift ends a verify capture with. Live: 7. Windows also
   * handles 6 (stop the capture). */
  guint8 lift_reason;
  /* Status the reader answers a finger-up (control 0x13) program with; a
   * nonzero one refuses it, unarmed. Live: always 0. */
  guint8 finger_up_status;
} TestReaderAssumptions;

static const TestReaderAssumptions test_reader_windows = { 7, TRUE, TRUE, TRUE, 0, 7 };

typedef struct { gint64 down, up; } TestReaderTouch;

typedef struct {
  guint8 status[5];
  gint64 at; /* ms on the virtual clock */
} TestReaderEvent;

typedef struct {
  TestReaderAssumptions assume;
  const TestReaderTouch *touches;
  gsize n_touches;
  TestReaderState state;
  guint8 control;
  gint64 armed_at;
  TestReaderEvent queue[8];
  guint queued, delivered;
  gboolean stop_half; /* `04` seen, waiting for `52` */
  gboolean finger_up_mode; /* armed with control 0x13 */
  const TestReaderTouch *contact; /* the touch this capture is about; NULL: none seen yet */
  const TestReaderTouch *absorbed; /* the resting touch a finger-up program ended on */
  gboolean finger_up_blind; /* this finger-up program does not see that touch */
  guint finger_up_programs, state_polls, reboots, full_preparations;
  gint64 last_image_at; /* when the last capture (not finger-up) reported ready */
  gboolean read_refused; /* first_read_status already given */
  gint64 ended_at, handled_at; /* an image-less ending, and the first command after it */
  /* Fault record: why and when the reader went away. */
  gint64 gone_at;
  const gchar *gone_reason;
  guint captures, no_images, images;
} TestReader;

static void
test_reader_init (TestReader *r, const TestReaderTouch *touches, gsize n, const TestReaderAssumptions *assume)
{
  memset (r, 0, sizeof *r);
  r->assume = assume ? *assume : test_reader_windows;
  r->touches = touches;
  r->n_touches = n;
  r->gone_at = -1;
}

static void
test_reader_push (TestReader *r, gint64 at, guint8 a, guint8 b, guint8 c, guint8 d, guint8 e)
{
  g_assert_cmpuint (r->queued, <, G_N_ELEMENTS (r->queue));
  TestReaderEvent *ev = &r->queue[r->queued++];
  ev->at = at;
  ev->status[0] = a; ev->status[1] = b; ev->status[2] = c; ev->status[3] = d; ev->status[4] = e;
}

/* The touch in progress at or after `t`. */
static const TestReaderTouch *
test_reader_touch_after (TestReader *r, gint64 t)
{
  for (gsize i = 0; i < r->n_touches; i++)
    if (r->touches[i].up > t)
      return &r->touches[i];
  return NULL;
}

static void
test_reader_gone (TestReader *r, gint64 now, const gchar *reason)
{
  r->state = TEST_READER_GONE;
  /* Live: the reset follows the offending capture program by about 49 ms. */
  r->gone_at = now + 49;
  r->gone_reason = reason;
}

/* The control word: first dword of the tag-0x2e chunk (builder write_mode2;
 * Windows' saved program has it at offset 1749). */
static guint8
test_reader_control (const guint8 *p, gsize len)
{
  static const guint8 head[] = { 0x2e, 0, 28, 0, 2, 0, 24, 0 };
  for (gsize i = 1; i + 12 <= len; i++)
    if (memcmp (p + i, head, sizeof head) == 0)
      return p[i + 8];
  g_assert_not_reached ();
}

static gboolean
test_reader_finger_down (TestReader *r, gint64 t)
{
  for (gsize i = 0; i < r->n_touches; i++)
    if (r->touches[i].down <= t && t < r->touches[i].up)
      return TRUE;
  return FALSE;
}

/* The armed capture meets its touch: schedule what the reader raises for it.
 * A live emulation calls this again when a touch arrives after arming. */
static void
test_reader_contact (TestReader *r)
{
  if (r->state != TEST_READER_ARMED || r->finger_up_mode || r->contact)
    return;
  /* The first touch still down when the reader first looks: one that lifts
   * sooner is never seen. */
  const TestReaderTouch *touch = NULL;
  gint64 contact = 0;
  for (gsize i = 0; i < r->n_touches && !touch; i++)
    {
      contact = MAX (r->armed_at + 110, r->touches[i].down);
      if (contact < r->touches[i].up)
        touch = &r->touches[i];
    }
  if (!touch)
    return;
  r->contact = touch;
  test_reader_push (r, contact, 2, 0, 0x40, 0x10, 0);
  test_reader_push (r, contact + 32, 3, 0x40, 1, 0, 0);
  if (r->control == 0x23)
    {
      /* Live (15 captures): progress, then a hold of 0.6–2 s, then image. */
      test_reader_push (r, contact + 76, 3, 0x41, 3, 0, 0x40);
      gint64 end = contact + 1800;
      if (r->assume.enroll_waits_for_lift)
        end = MIN (end, MAX (touch->up, contact + 600));
      test_reader_push (r, end, 3, 0x43, 4, 0, 0x41);
    }
  else
    {
      /* Live: image ready ~20 ms after progress if the finger is still down;
       * a quicker lift ends the capture without an image. */
      gint64 ready = contact + 52;
      if (touch->up > ready)
        test_reader_push (r, ready, 3, 0x42, 4, 0, 0x40);
      else
        test_reader_push (r, touch->up, 3, 0x20, r->assume.lift_reason, 0, 0);
    }
}

/* Arm a capture: schedule every status it will raise (live traces). */
static void
test_reader_arm (TestReader *r, gint64 now, guint8 control)
{
  r->state = TEST_READER_ARMED;
  r->control = control;
  r->armed_at = now;
  r->contact = NULL;
  r->queued = r->delivered = 0;
  r->finger_up_mode = control == 0x13;
  test_reader_push (r, now + 1, 0, 0, 0, 0, 0);
  const TestReaderTouch *touch = test_reader_touch_after (r, now);
  if (r->finger_up_mode)
    {
      /* Live (2026-12-15, six passes with a resting finger): the reader
       * ends the finger-up program by itself while the finger stays down,
       * with reason 5 about 0.2 s after arming and reason 6 about 0.2 s
       * later. With no finger at arming it raises nothing. A later finger-up
       * program on the same resting touch no longer sees it: its polls read
       * 01 and it raises nothing (live, 19 of 19). How a program ends on a
       * lift is not observed (gap G9); the same ending is assumed. */
      r->finger_up_programs++;
      r->finger_up_blind = touch && touch == r->absorbed;
      if (touch && touch->down <= now && !r->finger_up_blind)
        {
          r->absorbed = touch;
          test_reader_push (r, now + 200, 3, 0x50, 5, 0, 0);
          test_reader_push (r, now + 400, 3, 0x58, 6, 0, 0x50);
        }
      return;
    }
  r->captures++;
  test_reader_contact (r);
}

/* Next status, if one is ready by `deadline`; advances the reader state. */
static gboolean
test_reader_interrupt (TestReader *r, gint64 deadline, TestReaderEvent *out)
{
  if (r->state == TEST_READER_GONE || r->delivered >= r->queued)
    return FALSE;
  TestReaderEvent *ev = &r->queue[r->delivered];
  if (ev->at > deadline)
    return FALSE;
  r->delivered++;
  *out = *ev;
  if (ev->status[0] == 3 && ev->status[2] == 4)
    {
      r->state = TEST_READER_IMAGE;
      if (!r->finger_up_mode) { r->images++; r->last_image_at = ev->at; }
    }
  if (ev->status[0] == 3 && ev->status[2] != 1 && ev->status[2] != 2 && ev->status[2] != 3 &&
      ev->status[2] != 4 && ev->status[2] != 5 && ev->status[2] != 9)
    {
      r->state = TEST_READER_UNFINISHED;
      if (!r->finger_up_mode) { r->no_images++; r->ended_at = ev->at; r->handled_at = -1; }
    }
  return TRUE;
}

/* One acquisition-time command. Writes the plaintext reply (status word
 * first) and returns its length; 0 means the reader is gone. */
static gsize
test_reader_command (TestReader *r, gint64 now, const guint8 *cmd, gsize len, guint8 *reply, gsize cap)
{
  g_assert_cmpuint (len, >, 0);
  g_assert_cmpuint (cap, >=, 8082);
  if (r->state == TEST_READER_GONE)
    return 0;
  memset (reply, 0, 6);
  if (r->state == TEST_READER_UNFINISHED && r->handled_at < 0)
    r->handled_at = now;
  switch (cmd[0])
    {
    case 0x02:
      /* The rule behind every live reset (no-image runs, C1): a capture
       * program over an unfinished capture takes the reader off the bus. */
      if (r->state == TEST_READER_UNFINISHED)
        {
          test_reader_gone (r, now, "capture program over an unfinished capture");
          return 0;
        }
      /* Assumed, not observed: the same over a capture still armed (Windows
       * always stops one, `04` `52`, before arming another). */
      if (r->state == TEST_READER_ARMED)
        {
          test_reader_gone (r, now, "capture program over an armed capture");
          return 0;
        }
      if (test_reader_control (cmd, len) == 0x13 && r->assume.finger_up_status)
        {
          reply[0] = r->assume.finger_up_status;
          return 2;
        }
      test_reader_arm (r, now, test_reader_control (cmd, len));
      return 2;
    case 0x51:
      {
        guint32 want = len >= 5 ? cmd[1] | (cmd[2] << 8) | (cmd[3] << 16) | ((guint32) cmd[4] << 24) : 0;
        if (r->state == TEST_READER_UNFINISHED && want == 0)
          {
            reply[0] = r->assume.probe_status;
            if (r->assume.probe_finishes) r->state = TEST_READER_IMAGE;
            return 6;
          }
        if (r->state == TEST_READER_IMAGE && want > 0 && r->assume.first_read_status && !r->read_refused)
          {
            r->read_refused = TRUE;
            reply[0] = r->assume.first_read_status;
            if (r->assume.first_read_status == 4) r->state = TEST_READER_UNFINISHED;
            return 6;
          }
        if (r->state == TEST_READER_IMAGE && want > 0)
          {
            /* Study §2.6: status, length, 12-byte header, 8064 pixels. */
            guint32 n = 12 + 8064;
            reply[2] = n & 0xff; reply[3] = (n >> 8) & 0xff;
            memset (reply + 6, 0, 12);
            memset (reply + 18, 0x80, n - 12);
            r->state = TEST_READER_IDLE;
            r->finger_up_mode = FALSE;
            return 6 + n;
          }
        if (want == 0)
          return 6; /* nothing pending: status 0, length 0 */
        reply[0] = 0x03; /* a read with nothing to read */
        return 2;
      }
    case 0x17:
      /* Live: 01 with no finger; with a finger down, 01 for the first
       * ~100 ms after arming, then 02. */
      r->state_polls++;
      reply[2] = test_reader_finger_down (r, now) && now - r->armed_at >= 150 &&
                 !(r->finger_up_mode && r->finger_up_blind) ? 2 : 1;
      return 7;
    case 0x05:
      /* `05 02 00`: the reader reboots (assumption, gap G3: it then
       * re-enumerates, which ends this session). */
      r->reboots++;
      test_reader_gone (r, now, "rebooted");
      return 2;
    case 0x04:
      r->stop_half = TRUE;
      /* Live: answered 0x0412 when nothing is left to stop. */
      if (r->state == TEST_READER_IDLE) { reply[0] = 0x12; reply[1] = 0x04; }
      return 2;
    case 0x52:
      if (r->stop_half && r->assume.stop_finishes && r->state != TEST_READER_IMAGE)
        r->state = TEST_READER_IDLE;
      r->stop_half = FALSE;
      r->queued = r->delivered = 0;
      return 2;
    default:
      /* Preparation, glow and the rest: accepted, no state change. `75`
       * marks a full preparation. */
      r->full_preparations += cmd[0] == 0x75;
      return 2;
    }
}
