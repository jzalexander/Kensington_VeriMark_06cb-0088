/* An emulated 06cb:0088 reader for the unmodified fprintd, libfprint, libgusb
 * and driver: this library replaces libusb-1.0 (LD_PRELOAD), so everything
 * above the USB calls is the product. No real USB device can be reached.
 *
 * The capture rules are validity-test-reader.h and the TLS side is
 * validity-test-peer.h, the models the unit tests use. This file adds what
 * needs a live process: real time, transfers, hotplug, touches that arrive on
 * request, ridge images, sleep, and faults.
 *
 * EMULATED_READER_DIR (required) holds the emulated pairing: the reader's
 * keys, the driver's store, the capture template, the control socket
 * ("control") and the event log ("log.jsonl", scalars only). Everything in it
 * is synthetic.
 *
 * Control commands, one per connection line, answered "ok" or a JSON object:
 *   touch FINGER HOLD_MS [X Y]  a finger (its number picks the ridges) lands
 *                               now, X/Y pixels from its centre
 *   sleep MODE MS   the machine slept for MS:
 *                   keep    the reader kept its power and session
 *                   reset   same USB device, but the reader lost its state
 *                   replug  the reader comes back as a new USB device
 *   unplug | plug   as seen on the real reader (2026-12-24): transfers fail
 *                   first, and the hub reports the reader gone a little later
 *   fail OP N       the Nth next command OP (hex) finds the reader gone
 *   cut OP N        the same, seen as an unplug
 *   break OP N      the Nth next command OP is lost to a failed transfer; the
 *                   reader stays
 *   refuse OP N     the Nth next command OP is answered with status 0x0404
 *   slow OP MS      the next command OP is answered after MS
 *   state           counters, light and capture state
 *
 * Assumptions not observed on hardware are marked "Assumed".
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <glib/gstdio.h>
#include <libusb.h>
#include <math.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "validity-calibration.h"
#include "validity-capture-builder.h"

static gboolean
validity_pairing_get_pubkey_xy (EVP_PKEY *key, guint8 x[32], guint8 y[32], GError **error)
{
  BIGNUM *bx = NULL, *by = NULL;
  gboolean ok = EVP_PKEY_get_bn_param (key, OSSL_PKEY_PARAM_EC_PUB_X, &bx) > 0 &&
                EVP_PKEY_get_bn_param (key, OSSL_PKEY_PARAM_EC_PUB_Y, &by) > 0 &&
                BN_bn2binpad (bx, x, 32) == 32 && BN_bn2binpad (by, y, 32) == 32;
  (void) error;
  BN_free (bx);
  BN_free (by);
  return ok;
}

#define TEST_TLS_PEER_ONLY
#include "validity-test-calibration.h"
#include "validity-test-peer.h"
#include "validity-test-reader.h"

enum { ROWS = 56, COLUMNS = 144, FIELD_W = 260, FIELD_H = 170, MAX_TOUCHES = 4096, UNPLUG_NOTICED_MS = 270 };

struct libusb_device { gint refs; gboolean hub; guint8 address; };
struct libusb_device_handle { libusb_device *device; };
struct libusb_context { gint unused; };

typedef struct {
  struct libusb_transfer *transfer;
  gint64 deadline; /* 0: none */
  gboolean cancelled, sent;
  gsize sent_length;
} Pending;

typedef enum { SESSION_PLAIN, SESSION_HELLO, SESSION_FINISHING, SESSION_APP } Session;

static struct {
  GMutex lock;
  GCond wake;
  gboolean started;
  gchar *dir;
  FILE *log;
  GPtrArray *pending;
  /* USB side */
  libusb_device *hub, *reader; /* reader: NULL while unplugged */
  guint8 next_address;
  gint64 return_at;            /* the reader comes back on the bus */
  gint64 leave_at;             /* unplugged, but the hub has not noticed yet */
  libusb_hotplug_callback_fn hotplug;
  void *hotplug_data;
  GQueue events;               /* HotplugEvent */
  gboolean claimed;
  /* Reader side */
  Session session;
  TestTlsPeer peer;
  TestReader model;
  TestReaderTouch touches[MAX_TOUCHES];
  struct { guint finger; gint x, y; } placed[MAX_TOUCHES];
  GByteArray *reply;           /* waiting on the bulk-in endpoint */
  guint calibration_frames, raw_frames_ready;
  /* Observations and faults */
  guint run;                   /* fresh sensor noise in every process */
  guint resets, opens, handshakes, stale_records;
  const gchar *light;          /* the last program sent */
  gint64 slept_ns;
  gint fail_op, fail_count, cut_op, cut_count, break_op, break_count, refuse_op, refuse_count, slow_op;
  gint64 slow_ms, reply_at;
} emu = { .light = "none", .fail_op = -1, .cut_op = -1, .break_op = -1, .refuse_op = -1, .slow_op = -1 };

typedef struct { libusb_device *device; libusb_hotplug_event event; } HotplugEvent;

/* --- Clock ---------------------------------------------------------------- */

/* CLOCK_BOOTTIME counts the emulated sleeps; everything else is real. */
int
clock_gettime (clockid_t id, struct timespec *ts)
{
  int result = syscall (SYS_clock_gettime, id, ts);
  if (result == 0 && id == CLOCK_BOOTTIME)
    {
      gint64 ns = ts->tv_nsec + emu.slept_ns;
      ts->tv_sec += ns / 1000000000;
      ts->tv_nsec = ns % 1000000000;
    }
  return result;
}

static gint64
now_ms (void)
{
  struct timespec ts;
  syscall (SYS_clock_gettime, CLOCK_MONOTONIC, &ts);
  return (gint64) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void G_GNUC_PRINTF (1, 2)
note (const gchar *format, ...)
{
  va_list args;
  fprintf (emu.log, "{\"ms\":%" G_GINT64_FORMAT ",", now_ms ());
  va_start (args, format);
  vfprintf (emu.log, format, args);
  va_end (args);
  fputs ("}\n", emu.log);
  fflush (emu.log);
}

/* --- The pinned capture template ------------------------------------------ */

/* The driver admits one capture template by its SHA-256. The emulated one is
 * synthetic, so its digest alone is answered with the pinned value; every
 * other checksum is GLib's. */
static gchar *template_sha256;

gchar *
g_compute_checksum_for_data (GChecksumType type, const guchar *data, gsize length)
{
  g_autoptr(GChecksum) checksum = g_checksum_new (type);
  if (checksum == NULL)
    return NULL;
  g_checksum_update (checksum, data, length);
  if (type == G_CHECKSUM_SHA256 && g_strcmp0 (g_checksum_get_string (checksum), template_sha256) == 0)
    return g_strdup ("75041968345339aebaaf6c5e067fe9062fb55f1f3c03ce70e7ef3bca870609d1");
  return g_strdup (g_checksum_get_string (checksum));
}

/* --- Ridges ---------------------------------------------------------------- */

/* A finger's ridges: noise driven to a stable ridge pattern by repeated
 * centre-surround filtering, so each finger number has its own minutiae and
 * the same finger the same ones. */
static const gfloat *
finger_field (guint finger)
{
  static GHashTable *fields;
  if (fields == NULL)
    fields = g_hash_table_new (NULL, NULL);
  gfloat *field = g_hash_table_lookup (fields, GUINT_TO_POINTER (finger));
  if (field != NULL)
    return field;
  enum { R = 7, SIDE = 2 * R + 1, N = FIELD_W * FIELD_H };
  gfloat kernel[SIDE], wide[SIDE], a = 0, b = 0;
  for (gint i = -R; i <= R; i++)
    {
      a += kernel[i + R] = expf (-i * i / (2 * 1.6f * 1.6f));
      b += wide[i + R] = expf (-i * i / (2 * 2.6f * 2.6f));
    }
  field = g_new (gfloat, N);
  g_autofree gfloat *across = g_new (gfloat, 2 * N);
  GRand *rand = g_rand_new_with_seed (finger + 1);
  for (gint i = 0; i < N; i++)
    field[i] = g_rand_double_range (rand, -1, 1);
  g_rand_free (rand);
  for (guint round = 0; round < 24; round++)
    {
      for (gint y = 0; y < FIELD_H; y++)
        for (gint x = 0; x < FIELD_W; x++)
          {
            gfloat n = 0, w = 0;
            for (gint k = -R; k <= R; k++)
              {
                gfloat v = field[y * FIELD_W + CLAMP (x + k, 0, FIELD_W - 1)];
                n += kernel[k + R] * v;
                w += wide[k + R] * v;
              }
            across[y * FIELD_W + x] = n / a;
            across[N + y * FIELD_W + x] = w / b;
          }
      for (gint y = 0; y < FIELD_H; y++)
        for (gint x = 0; x < FIELD_W; x++)
          {
            gfloat n = 0, w = 0;
            for (gint k = -R; k <= R; k++)
              {
                gint at = CLAMP (y + k, 0, FIELD_H - 1) * FIELD_W + x;
                n += kernel[k + R] * across[at];
                w += wide[k + R] * across[N + at];
              }
            field[y * FIELD_W + x] = tanhf (6 * (n / a - w / b));
          }
    }
  g_hash_table_insert (fields, GUINT_TO_POINTER (finger), field);
  return field;
}

static void
finger_image (guint touch, guint8 pixels[ROWS * COLUMNS])
{
  const gfloat *field = finger_field (emu.placed[touch].finger);
  gint left = CLAMP ((FIELD_W - COLUMNS) / 2 + emu.placed[touch].x, 0, FIELD_W - COLUMNS);
  gint top = CLAMP ((FIELD_H - ROWS) / 2 + emu.placed[touch].y, 0, FIELD_H - ROWS);
  GRand *rand = g_rand_new_with_seed (emu.run * MAX_TOUCHES + touch);
  for (gint y = 0; y < ROWS; y++)
    for (gint x = 0; x < COLUMNS; x++)
      {
        gdouble v = 128 + 80 * field[(top + y) * FIELD_W + left + x] + g_rand_double_range (rand, -6, 6);
        pixels[y * COLUMNS + x] = CLAMP (v, 0, 255);
      }
  g_rand_free (rand);
}

/* --- The reader ------------------------------------------------------------ */

static void
session_drop (void)
{
  emu.session = SESSION_PLAIN;
  emu.calibration_frames = emu.raw_frames_ready = 0;
  g_clear_pointer (&emu.reply, g_byte_array_unref);
  test_tls_reset (&emu.peer);
}

/* The reader's own state is gone (reset or power loss); touches go on. */
static void
reader_restart (void)
{
  session_drop ();
  test_reader_init (&emu.model, emu.touches, emu.model.n_touches, NULL);
}

static void
hotplug_push (libusb_device *device, libusb_hotplug_event event)
{
  HotplugEvent *e = g_new (HotplugEvent, 1);
  *e = (HotplugEvent) { device, event };
  libusb_ref_device (device);
  g_queue_push_tail (&emu.events, e);
}

static void
reader_leave (const gchar *why)
{
  emu.leave_at = 0;
  if (emu.reader == NULL)
    return;
  note ("\"event\":\"left\",\"why\":\"%s\"", why);
  hotplug_push (emu.reader, LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT);
  libusb_unref_device (emu.reader);
  emu.reader = NULL;
  emu.claimed = FALSE;
  emu.light = "none";
}

/* The cable is out: every transfer fails until the hub reports the reader gone. */
static void
reader_unplug (void)
{
  if (emu.reader != NULL && emu.leave_at == 0)
    emu.leave_at = now_ms () + UNPLUG_NOTICED_MS;
}

static void
reader_arrive (void)
{
  if (emu.reader != NULL)
    return;
  emu.reader = g_new0 (libusb_device, 1);
  emu.reader->refs = 1;
  emu.reader->address = ++emu.next_address;
  emu.return_at = 0;
  reader_restart ();
  note ("\"event\":\"arrived\",\"address\":%u", emu.reader->address);
  hotplug_push (emu.reader, LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED);
}

/* The name of a light program, if it is byte for byte one Windows sends
 * (written out from its disassembled builder, study GAPS-CLOSED G14). */
static const gchar *
light_name (const guint8 *p, gsize n)
{
  static const guint8 scan[] = { 0x39, 0x20, 0xbf, 2, 0, 0xff, 0xff, 0, 0, 1, 0xbf, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0xbf, 0xbf },
    accepted[] = { 0x39, 0xf4, 1, 0, 0, 0xf4, 1, 0, 0, 1, 0xbf, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0xbf, 0xbf },
    refused[] = { 0x39, 0xee, 2, 0, 0, 75, 0, 0, 0, 1, 0xbf, 0, 0x20, 0xbf, 0xbf }, off[] = { 0x39, 1 };
  static const struct { const gchar *name; const guint8 *head; gsize size; guint8 later[3][8]; } programs[] = {
    { "scan", scan, sizeof scan, { { 0, 0, 0, 0, 0, 0, 0, 0x20 }, { 0xff, 0xff, 0, 0, 0, 0xbf, 0, 0x20 }, { 0, 0, 0, 0, 0, 0, 0, 0x20 } } },
    { "accepted", accepted, sizeof accepted, { { 0, 0, 0, 0, 0, 0, 0, 0x20 }, { 0xf4, 1, 0, 0, 0, 0xbf, 0, 0x20 }, { 0, 0, 0, 0, 0, 0, 0, 0x20 } } },
    { "refused", refused, sizeof refused, { { 75, 0, 0, 0, 1, 0, 0, 0x20 }, { 75, 0, 0, 0, 1, 0xbf, 0, 0x20 }, { 75, 0, 0, 0, 1, 0, 0, 0x20 } } },
    { "off", off, sizeof off, { { 0 } } },
  };
  for (guint i = 0; i < G_N_ELEMENTS (programs); i++)
    {
      guint8 whole[125] = { 0 };
      memcpy (whole, programs[i].head, programs[i].size);
      for (guint step = 0; step < 3; step++)
        memcpy (whole + 25 + 20 * step, programs[i].later[step], 8);
      if (n == sizeof whole && memcmp (p, whole, n) == 0)
        return programs[i].name;
    }
  return "unknown";
}

static GByteArray *
plain_reply (const guint8 *bytes, gsize n)
{
  GByteArray *reply = g_byte_array_new ();
  append (reply, bytes, n);
  return reply;
}

/* One command; returns FALSE if its transfer fails. */
static gboolean
reader_command (const guint8 *command, gsize n, gboolean encrypted)
{
  static guint8 reply[24576];
  guint8 op = command[0];
  gsize size;

  note ("\"event\":\"command\",\"op\":\"%02x\",\"bytes\":%" G_GSIZE_FORMAT, op, n);
  if (op == emu.fail_op && --emu.fail_count == 0)
    {
      emu.fail_op = -1;
      emu.return_at = now_ms () + 600;
      reader_leave ("injected fault");
      return FALSE;
    }
  if (op == emu.cut_op && --emu.cut_count == 0)
    {
      emu.cut_op = -1;
      emu.return_at = now_ms () + 600;
      reader_unplug ();
      return FALSE;
    }
  if (op == emu.break_op && --emu.break_count == 0)
    {
      emu.break_op = -1;
      return FALSE;
    }
  if (op == emu.slow_op)
    {
      emu.slow_op = -1;
      emu.reply_at = now_ms () + emu.slow_ms;
    }
  if (op == emu.refuse_op && --emu.refuse_count == 0)
    {
      emu.refuse_op = -1;
      reply[0] = reply[1] = 4;
      size = 2;
    }
  else if (encrypted && op == 0x02 && emu.calibration_frames < 2)
    {
      /* The two calibration programs of an OPEN; each fills one raw frame. */
      emu.calibration_frames++;
      emu.raw_frames_ready++;
      size = test_calibration_response (op, reply);
    }
  else if (encrypted && (op == 0x02 || op == 0x04 || op == 0x05 || op == 0x17 || op == 0x51 || op == 0x52))
    {
      TestReaderState before = emu.model.state;
      size = test_reader_command (&emu.model, now_ms (), command, n, reply, sizeof reply);
      if (emu.model.state == TEST_READER_GONE && before != TEST_READER_GONE)
        {
          /* Live: it re-enumerates by itself after such a reset. */
          emu.return_at = now_ms () + 600;
          reader_leave (emu.model.gone_reason);
          return FALSE;
        }
      if (size == 8082)
        {
          put16 (reply + 2, 0x1f8c); put16 (reply + 6, ROWS); put16 (reply + 8, COLUMNS); put16 (reply + 12, 8);
          if (emu.model.contact)
            finger_image (emu.model.contact - emu.touches, reply + 18);
        }
    }
  else
    {
      if (op == 0x39)
        {
          emu.light = light_name (command, n);
          note ("\"event\":\"light\",\"name\":\"%s\"", emu.light);
        }
      size = test_calibration_response (op, reply);
      if (op == 0x1a && !encrypted)
        reply[0] = reply[1] = 0;
    }
  g_clear_pointer (&emu.reply, g_byte_array_unref);
  emu.reply = encrypted ? test_tls_record (&emu.peer, 0x17, reply, size) : plain_reply (reply, size);
  return TRUE;
}

/* One bulk-out transfer. */
static gboolean
reader_receive (const guint8 *bytes, gsize n)
{
  if (n > 5 && bytes[0] == 0x44 && bytes[4] == 0x16)
    {
      if (emu.session != SESSION_HELLO)
        {
          test_tls_reset (&emu.peer);
          test_tls_first (&emu.peer, bytes, n, 0);
          emu.reply = g_byte_array_ref (emu.peer.first);
          emu.session = SESSION_HELLO;
        }
      else
        {
          test_tls_second (&emu.peer, bytes, n, TEST_TLS_OK);
          emu.reply = g_byte_array_ref (emu.peer.final);
          emu.session = SESSION_APP;
          emu.handshakes++;
          note ("\"event\":\"session\"");
        }
      return TRUE;
    }
  if (n > 5 && bytes[0] == 0x17 && bytes[1] == 3 && bytes[2] == 3)
    {
      if (emu.session != SESSION_APP)
        {
          /* Assumed: a reader without that session says nothing, so the
           * driver's read times out. */
          emu.stale_records++;
          note ("\"event\":\"stale-record\"");
          return TRUE;
        }
      g_autoptr(GByteArray) plain = test_tls_read_record (&emu.peer, bytes, n, 0x17);
      return reader_command (plain->data, plain->len, TRUE);
    }
  return reader_command (bytes, n, FALSE);
}

/* --- Transfers ------------------------------------------------------------- */

/* The outcome of a pending transfer at `now`, if it has one. */
static gboolean
transfer_ready (Pending *p, gint64 now)
{
  struct libusb_transfer *t = p->transfer;
  t->actual_length = 0;
  if (emu.reader == NULL || t->dev_handle->device != emu.reader)
    {
      t->status = LIBUSB_TRANSFER_NO_DEVICE;
      return TRUE;
    }
  if (p->cancelled)
    {
      t->status = LIBUSB_TRANSFER_CANCELLED;
      return TRUE;
    }
  if (emu.leave_at != 0)
    {
      t->status = LIBUSB_TRANSFER_ERROR;
      return TRUE;
    }
  t->status = LIBUSB_TRANSFER_COMPLETED;
  switch (t->endpoint)
    {
    case 0x01:
      if (!reader_receive (t->buffer, t->length))
        t->status = emu.reader != NULL ? LIBUSB_TRANSFER_ERROR : LIBUSB_TRANSFER_NO_DEVICE;
      else
        t->actual_length = t->length;
      return TRUE;
    case 0x81:
      if (emu.reply != NULL && now_ms () >= emu.reply_at)
        {
          g_assert_cmpuint (emu.reply->len, <=, t->length);
          memcpy (t->buffer, emu.reply->data, emu.reply->len);
          t->actual_length = emu.reply->len;
          g_clear_pointer (&emu.reply, g_byte_array_unref);
          return TRUE;
        }
      break;
    case 0x82:
      if (emu.raw_frames_ready > 0)
        {
          emu.raw_frames_ready--;
          memset (t->buffer, emu.calibration_frames == 1 ? 128 : 73, t->length);
          t->actual_length = t->length;
          return TRUE;
        }
      break;
    case 0x83:
      {
        TestReaderEvent event;
        if (emu.session == SESSION_APP && test_reader_interrupt (&emu.model, now, &event))
          {
            memcpy (t->buffer, event.status, 5);
            t->actual_length = 5;
            note ("\"event\":\"interrupt\",\"status\":\"%02x%02x%02x\"", event.status[0], event.status[1], event.status[2]);
            return TRUE;
          }
      }
      break;
    default:
      t->status = LIBUSB_TRANSFER_STALL;
      return TRUE;
    }
  if (p->deadline != 0 && now >= p->deadline)
    {
      t->status = LIBUSB_TRANSFER_TIMED_OUT;
      return TRUE;
    }
  return FALSE;
}

/* When something may happen without a new call; caller holds the lock. */
static gint64
next_change (gint64 limit)
{
  if (emu.return_at != 0)
    limit = MIN (limit, emu.return_at);
  if (emu.leave_at != 0)
    limit = MIN (limit, emu.leave_at);
  if (emu.model.delivered < emu.model.queued)
    limit = MIN (limit, MAX (emu.model.queue[emu.model.delivered].at, now_ms () + 1));
  for (guint i = 0; i < emu.pending->len; i++)
    {
      Pending *p = g_ptr_array_index (emu.pending, i);
      if (p->deadline != 0)
        limit = MIN (limit, p->deadline);
    }
  return limit;
}

int LIBUSB_CALL
libusb_handle_events_timeout_completed (libusb_context *context, struct timeval *tv, int *completed)
{
  (void) context;
  g_mutex_lock (&emu.lock);
  gint64 until = now_ms () + tv->tv_sec * 1000 + tv->tv_usec / 1000;
  while (completed == NULL || !*completed)
    {
      gint64 now = now_ms ();
      if (emu.leave_at != 0 && now >= emu.leave_at)
        reader_leave ("unplugged");
      if (emu.return_at != 0 && now >= emu.return_at)
        reader_arrive ();
      HotplugEvent *event = emu.hotplug ? g_queue_pop_head (&emu.events) : NULL;
      if (event != NULL)
        {
          g_mutex_unlock (&emu.lock);
          emu.hotplug (NULL, event->device, event->event, emu.hotplug_data);
          libusb_unref_device (event->device);
          g_free (event);
          return 0;
        }
      for (guint i = 0; i < emu.pending->len; i++)
        {
          Pending *p = g_ptr_array_index (emu.pending, i);
          if (!transfer_ready (p, now))
            continue;
          struct libusb_transfer *t = p->transfer;
          g_free (g_ptr_array_steal_index (emu.pending, i));
          g_mutex_unlock (&emu.lock);
          t->callback (t);
          return 0;
        }
      if (now >= until)
        break;
      gint64 wait = next_change (until) - now;
      g_cond_wait_until (&emu.wake, &emu.lock, g_get_monotonic_time () + MAX (wait, 1) * 1000);
    }
  g_mutex_unlock (&emu.lock);
  return 0;
}

int LIBUSB_CALL
libusb_submit_transfer (struct libusb_transfer *t)
{
  g_mutex_lock (&emu.lock);
  int result = 0;
  if (emu.reader == NULL || t->dev_handle->device != emu.reader)
    result = LIBUSB_ERROR_NO_DEVICE;
  else
    {
      Pending *p = g_new0 (Pending, 1);
      p->transfer = t;
      p->deadline = t->timeout ? now_ms () + t->timeout : 0;
      g_ptr_array_add (emu.pending, p);
      g_cond_broadcast (&emu.wake);
    }
  g_mutex_unlock (&emu.lock);
  return result;
}

int LIBUSB_CALL
libusb_cancel_transfer (struct libusb_transfer *t)
{
  int result = LIBUSB_ERROR_NOT_FOUND;
  g_mutex_lock (&emu.lock);
  for (guint i = 0; i < emu.pending->len; i++)
    {
      Pending *p = g_ptr_array_index (emu.pending, i);
      if (p->transfer == t)
        {
          p->cancelled = TRUE;
          result = 0;
        }
    }
  g_cond_broadcast (&emu.wake);
  g_mutex_unlock (&emu.lock);
  return result;
}

struct libusb_transfer *LIBUSB_CALL
libusb_alloc_transfer (int packets)
{
  g_assert_cmpint (packets, ==, 0);
  return g_new0 (struct libusb_transfer, 1);
}

void LIBUSB_CALL libusb_free_transfer (struct libusb_transfer *t) { g_free (t); }

/* --- Control socket -------------------------------------------------------- */

static gchar *
control (const gchar *line)
{
  g_auto(GStrv) word = g_strsplit (line, " ", -1);
  guint words = g_strv_length (word);
  if (words == 0)
    return g_strdup ("empty");
  note ("\"event\":\"control\",\"line\":\"%s\"", line);
  if (g_str_equal (word[0], "touch") && (words == 3 || words == 5))
    {
      guint i = emu.model.n_touches;
      g_assert_cmpuint (i, <, MAX_TOUCHES);
      gint64 now = now_ms ();
      emu.placed[i].finger = atoi (word[1]);
      emu.placed[i].x = words == 5 ? atoi (word[3]) : 0;
      emu.placed[i].y = words == 5 ? atoi (word[4]) : 0;
      finger_field (emu.placed[i].finger); /* outside any transfer's time */
      emu.touches[i] = (TestReaderTouch) { now, now + atoi (word[2]) };
      emu.model.n_touches++;
      test_reader_contact (&emu.model);
      return g_strdup ("ok");
    }
  if (g_str_equal (word[0], "sleep") && words == 3)
    {
      emu.slept_ns += (gint64) atoi (word[2]) * 1000000;
      if (g_str_equal (word[1], "reset"))
        reader_restart ();
      else if (g_str_equal (word[1], "replug"))
        {
          reader_leave ("slept");
          emu.return_at = now_ms () + 50;
        }
      else if (!g_str_equal (word[1], "keep"))
        return g_strdup ("unknown sleep mode");
      return g_strdup ("ok");
    }
  if (g_str_equal (word[0], "unplug"))
    {
      emu.return_at = 0;
      reader_unplug ();
      return g_strdup ("ok");
    }
  if (g_str_equal (word[0], "plug"))
    {
      if (emu.leave_at != 0)
        reader_leave ("unplugged");
      reader_arrive ();
      return g_strdup ("ok");
    }
  if ((g_str_equal (word[0], "fail") || g_str_equal (word[0], "cut") ||
       g_str_equal (word[0], "break") || g_str_equal (word[0], "refuse")) && words == 3)
    {
      gint op = strtol (word[1], NULL, 16), count = atoi (word[2]);
      if (word[0][0] == 'f') { emu.fail_op = op; emu.fail_count = count; }
      else if (word[0][0] == 'c') { emu.cut_op = op; emu.cut_count = count; }
      else if (word[0][0] == 'b') { emu.break_op = op; emu.break_count = count; }
      else { emu.refuse_op = op; emu.refuse_count = count; }
      return g_strdup ("ok");
    }
  if (g_str_equal (word[0], "slow") && words == 3)
    {
      emu.slow_op = strtol (word[1], NULL, 16);
      emu.slow_ms = atoi (word[2]);
      return g_strdup ("ok");
    }
  if (g_str_equal (word[0], "state"))
    {
      static const gchar *const states[] = { "idle", "armed", "image", "unfinished", "gone" };
      return g_strdup_printf ("{\"present\":%s,\"claimed\":%s,\"capture\":\"%s\",\"contact\":%s,\"control\":%u,"
          "\"session\":%s,\"resets\":%u,\"handshakes\":%u,\"captures\":%u,\"images\":%u,\"stale_records\":%u,"
          "\"light\":\"%s\",\"pending\":%u}",
          emu.reader ? "true" : "false", emu.claimed ? "true" : "false", states[emu.model.state],
          emu.model.contact ? "true" : "false", emu.model.control, emu.session == SESSION_APP ? "true" : "false",
          emu.resets, emu.handshakes, emu.model.captures, emu.model.images, emu.stale_records, emu.light,
          emu.pending->len);
    }
  return g_strdup ("unknown command");
}

static gpointer
control_thread (gpointer data)
{
  int listener = GPOINTER_TO_INT (data);
  for (;;)
    {
      int client = accept4 (listener, NULL, NULL, SOCK_CLOEXEC);
      gchar line[256];
      if (client < 0)
        continue;
      gssize n = read (client, line, sizeof line - 1);
      if (n > 0)
        {
          line[n] = 0;
          g_mutex_lock (&emu.lock);
          g_autofree gchar *answer = control (g_strchomp (line));
          g_cond_broadcast (&emu.wake);
          g_mutex_unlock (&emu.lock);
          if (write (client, answer, strlen (answer)) < 0)
            g_warning ("emulated reader: control client left");
        }
      close (client);
    }
  return NULL;
}

/* --- Start ----------------------------------------------------------------- */

static EVP_PKEY *
stored_key (const gchar *name)
{
  g_autofree gchar *path = g_build_filename (emu.dir, name, NULL);
  FILE *file = fopen (path, "r");
  EVP_PKEY *key = NULL;
  if (file != NULL)
    key = PEM_read_PrivateKey (file, NULL, NULL, NULL);
  else
    {
      key = EVP_PKEY_Q_keygen (NULL, NULL, "EC", "prime256v1");
      file = fopen (path, "w");
      g_assert_nonnull (file);
      g_assert_cmpint (PEM_write_PrivateKey (file, key, NULL, NULL, 0, NULL, NULL), ==, 1);
    }
  fclose (file);
  g_assert_nonnull (key);
  return key;
}

int LIBUSB_CALL
libusb_init (libusb_context **context)
{
  static struct libusb_context the_context;
  if (context != NULL)
    *context = &the_context;
  if (emu.started)
    return 0;
  emu.started = TRUE;
  umask (077);
  emu.dir = g_strdup (g_getenv ("EMULATED_READER_DIR"));
  if (emu.dir == NULL)
    g_error ("EMULATED_READER_DIR is not set");
  g_autofree gchar *log = g_build_filename (emu.dir, "log.jsonl", NULL);
  g_autofree gchar *store = g_build_filename (emu.dir, "store", NULL);
  g_autofree gchar *template_path = g_build_filename (emu.dir, "capture-template", NULL);
  g_autofree gchar *socket_path = g_build_filename (emu.dir, "control", NULL);
  emu.log = fopen (log, "ae");
  g_assert_nonnull (emu.log);
  g_autofree gchar *run_path = g_build_filename (emu.dir, "run", NULL), *run = NULL;
  if (g_file_get_contents (run_path, &run, NULL, NULL))
    emu.run = atoi (run);
  g_autofree gchar *next = g_strdup_printf ("%u", ++emu.run);
  g_assert_true (g_file_set_contents (run_path, next, -1, NULL));

  test_tls_adopt (&emu.peer, stored_key ("host.pem"), stored_key ("reader.pem"));
  g_mkdir_with_parents (store, 0700);
  test_tls_write_store (&emu.peer, store);
  guint8 template[1688], static_data[56];
  ValidityCaptureResources resources;
  test_calibration_resources (template, static_data, &resources);
  g_assert_true (g_file_set_contents (template_path, (const gchar *) template, sizeof template, NULL));
  g_autoptr(GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  g_checksum_update (checksum, template, sizeof template);
  template_sha256 = g_strdup (g_checksum_get_string (checksum));

  emu.pending = g_ptr_array_new ();
  g_queue_init (&emu.events);
  emu.hub = g_new0 (libusb_device, 1);
  *emu.hub = (libusb_device) { 1, TRUE, 1 };
  emu.next_address = 1;
  test_reader_init (&emu.model, emu.touches, 0, NULL);
  reader_arrive ();
  while (!g_queue_is_empty (&emu.events)) /* present from the start, not hotplugged */
    {
      HotplugEvent *event = g_queue_pop_head (&emu.events);
      libusb_unref_device (event->device);
      g_free (event);
    }

  struct sockaddr_un address = { .sun_family = AF_UNIX };
  g_assert_cmpuint (strlen (socket_path), <, sizeof address.sun_path);
  strcpy (address.sun_path, socket_path);
  unlink (socket_path);
  int listener = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  g_assert_cmpint (bind (listener, (struct sockaddr *) &address, sizeof address), ==, 0);
  g_assert_cmpint (listen (listener, 8), ==, 0);
  g_thread_unref (g_thread_new ("reader-control", control_thread, GINT_TO_POINTER (listener)));
  return 0;
}

void LIBUSB_CALL libusb_exit (libusb_context *context) { (void) context; }

/* --- Descriptors and handles ----------------------------------------------- */

libusb_device *LIBUSB_CALL
libusb_ref_device (libusb_device *device)
{
  g_atomic_int_inc (&device->refs);
  return device;
}

void LIBUSB_CALL
libusb_unref_device (libusb_device *device)
{
  if (g_atomic_int_dec_and_test (&device->refs))
    g_free (device);
}

ssize_t LIBUSB_CALL
libusb_get_device_list (libusb_context *context, libusb_device ***list)
{
  (void) context;
  g_mutex_lock (&emu.lock);
  *list = g_new0 (libusb_device *, 3);
  ssize_t n = 0;
  (*list)[n++] = libusb_ref_device (emu.hub);
  if (emu.reader != NULL)
    (*list)[n++] = libusb_ref_device (emu.reader);
  g_mutex_unlock (&emu.lock);
  return n;
}

void LIBUSB_CALL
libusb_free_device_list (libusb_device **list, int unref)
{
  for (guint i = 0; unref && list[i] != NULL; i++)
    libusb_unref_device (list[i]);
  g_free (list);
}

int LIBUSB_CALL
libusb_get_device_descriptor (libusb_device *device, struct libusb_device_descriptor *d)
{
  *d = (struct libusb_device_descriptor) { .bLength = 18, .bDescriptorType = 1, .bcdUSB = 0x200,
    .bMaxPacketSize0 = 8, .bNumConfigurations = 1 };
  if (device->hub)
    {
      d->bDeviceClass = 9;
      d->idVendor = 0x1d6b;
      d->idProduct = 2;
    }
  else
    {
      d->bDeviceClass = 0xff;
      d->bDeviceSubClass = 0x10;
      d->bDeviceProtocol = 0xff;
      d->idVendor = 0x06cb;
      d->idProduct = 0x0088;
    }
  return 0;
}

int LIBUSB_CALL
libusb_get_active_config_descriptor (libusb_device *device, struct libusb_config_descriptor **out)
{
  static const struct libusb_endpoint_descriptor endpoints[] = {
    { .bLength = 7, .bDescriptorType = 5, .bEndpointAddress = 0x01, .bmAttributes = 2, .wMaxPacketSize = 64 },
    { .bLength = 7, .bDescriptorType = 5, .bEndpointAddress = 0x81, .bmAttributes = 2, .wMaxPacketSize = 64 },
    { .bLength = 7, .bDescriptorType = 5, .bEndpointAddress = 0x82, .bmAttributes = 2, .wMaxPacketSize = 64 },
    { .bLength = 7, .bDescriptorType = 5, .bEndpointAddress = 0x83, .bmAttributes = 3, .wMaxPacketSize = 8, .bInterval = 4 },
  };
  static const struct libusb_interface_descriptor setting = {
    .bLength = 9, .bDescriptorType = 4, .bNumEndpoints = G_N_ELEMENTS (endpoints), .bInterfaceClass = 0xff,
    .endpoint = endpoints };
  static const struct libusb_interface interface = { &setting, 1 };
  *out = g_new (struct libusb_config_descriptor, 1);
  **out = (struct libusb_config_descriptor) { .bLength = 9, .bDescriptorType = 2, .bConfigurationValue = 1,
    .bNumInterfaces = device->hub ? 0 : 1, .interface = &interface };
  return 0;
}

void LIBUSB_CALL libusb_free_config_descriptor (struct libusb_config_descriptor *c) { g_free (c); }
int LIBUSB_CALL libusb_get_bos_descriptor (libusb_device_handle *h, struct libusb_bos_descriptor **b)
{ (void) h; (void) b; return LIBUSB_ERROR_NOT_FOUND; }
void LIBUSB_CALL libusb_free_bos_descriptor (struct libusb_bos_descriptor *b) { (void) b; }
/* A bus number no machine has, so no sysfs path built from it exists. */
uint8_t LIBUSB_CALL libusb_get_bus_number (libusb_device *d) { (void) d; return 250; }
uint8_t LIBUSB_CALL libusb_get_device_address (libusb_device *d) { return d->address; }
uint8_t LIBUSB_CALL libusb_get_port_number (libusb_device *d) { return d->hub ? 0 : 1; }
libusb_device *LIBUSB_CALL libusb_get_parent (libusb_device *d) { return d->hub ? NULL : emu.hub; }
int LIBUSB_CALL libusb_get_string_descriptor_ascii (libusb_device_handle *h, uint8_t i, unsigned char *d, int n)
{ (void) h; (void) i; (void) d; (void) n; return LIBUSB_ERROR_NOT_FOUND; }
int LIBUSB_CALL libusb_get_configuration (libusb_device_handle *h, int *c) { (void) h; *c = 1; return 0; }
int LIBUSB_CALL libusb_set_configuration (libusb_device_handle *h, int c) { (void) h; (void) c; return 0; }
int LIBUSB_CALL libusb_set_interface_alt_setting (libusb_device_handle *h, int i, int a)
{ (void) h; (void) i; (void) a; return 0; }
int LIBUSB_CALL libusb_attach_kernel_driver (libusb_device_handle *h, int i)
{ (void) h; (void) i; return LIBUSB_ERROR_NOT_FOUND; }
int LIBUSB_CALL libusb_detach_kernel_driver (libusb_device_handle *h, int i)
{ (void) h; (void) i; return LIBUSB_ERROR_NOT_FOUND; }
int LIBUSB_CALL libusb_control_transfer (libusb_device_handle *h, uint8_t t, uint8_t r, uint16_t v, uint16_t i,
                                         unsigned char *d, uint16_t n, unsigned int timeout)
{ (void) h; (void) t; (void) r; (void) v; (void) i; (void) d; (void) n; (void) timeout; return LIBUSB_ERROR_PIPE; }
int LIBUSB_CALL libusb_has_capability (uint32_t c)
{ return c == LIBUSB_CAP_HAS_CAPABILITY || c == LIBUSB_CAP_HAS_HOTPLUG; }
int LIBUSB_CALL libusb_set_option (libusb_context *c, enum libusb_option option, ...) { (void) c; (void) option; return 0; }

const char *LIBUSB_CALL
libusb_strerror (int code)
{
  switch (code)
    {
    case 0: return "Success";
    case LIBUSB_ERROR_NO_DEVICE: return "No such device (it may have been disconnected)";
    case LIBUSB_ERROR_NOT_FOUND: return "Entity not found";
    case LIBUSB_ERROR_PIPE: return "Pipe error";
    default: return "Other error";
    }
}

static gboolean
device_present (libusb_device *device)
{
  return emu.reader != NULL && device == emu.reader;
}

int LIBUSB_CALL
libusb_open (libusb_device *device, libusb_device_handle **handle)
{
  g_mutex_lock (&emu.lock);
  int result = device->hub ? LIBUSB_ERROR_ACCESS : device_present (device) ? 0 : LIBUSB_ERROR_NO_DEVICE;
  if (result == 0)
    {
      *handle = g_new0 (libusb_device_handle, 1);
      (*handle)->device = libusb_ref_device (device);
      emu.opens++;
      note ("\"event\":\"open\"");
    }
  g_mutex_unlock (&emu.lock);
  return result;
}

void LIBUSB_CALL
libusb_close (libusb_device_handle *handle)
{
  g_mutex_lock (&emu.lock);
  if (device_present (handle->device))
    {
      emu.claimed = FALSE;
      note ("\"event\":\"close\",\"capture\":%d", emu.model.state);
    }
  g_mutex_unlock (&emu.lock);
  libusb_unref_device (handle->device);
  g_free (handle);
}

int LIBUSB_CALL
libusb_claim_interface (libusb_device_handle *handle, int interface)
{
  g_mutex_lock (&emu.lock);
  int result = !device_present (handle->device) ? LIBUSB_ERROR_NO_DEVICE :
               interface != 0 ? LIBUSB_ERROR_NOT_FOUND : emu.claimed ? LIBUSB_ERROR_BUSY : 0;
  if (result == 0)
    emu.claimed = TRUE;
  g_mutex_unlock (&emu.lock);
  return result;
}

int LIBUSB_CALL
libusb_release_interface (libusb_device_handle *handle, int interface)
{
  (void) interface;
  g_mutex_lock (&emu.lock);
  int result = !device_present (handle->device) ? LIBUSB_ERROR_NO_DEVICE : emu.claimed ? 0 : LIBUSB_ERROR_NOT_FOUND;
  emu.claimed = FALSE;
  g_mutex_unlock (&emu.lock);
  return result;
}

int LIBUSB_CALL
libusb_reset_device (libusb_device_handle *handle)
{
  g_mutex_lock (&emu.lock);
  /* As libusb on Linux reports a device that has left. */
  int result = device_present (handle->device) ? 0 : LIBUSB_ERROR_NOT_FOUND;
  if (result == 0)
    {
      emu.resets++;
      note ("\"event\":\"reset\",\"capture\":%d", emu.model.state);
      reader_restart ();
    }
  g_mutex_unlock (&emu.lock);
  return result;
}

int LIBUSB_CALL
libusb_hotplug_register_callback (libusb_context *context, int events, int flags, int vendor, int product,
                                  int class, libusb_hotplug_callback_fn callback, void *data,
                                  libusb_hotplug_callback_handle *handle)
{
  (void) events; (void) vendor; (void) product; (void) class;
  if (handle != NULL)
    *handle = 1;
  emu.hotplug_data = data;
  if (flags & LIBUSB_HOTPLUG_ENUMERATE)
    {
      libusb_device **list;
      ssize_t n = libusb_get_device_list (context, &list);
      for (ssize_t i = 0; i < n; i++)
        callback (context, list[i], LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED, data);
      libusb_free_device_list (list, TRUE);
    }
  emu.hotplug = callback;
  return 0;
}

void LIBUSB_CALL
libusb_hotplug_deregister_callback (libusb_context *context, libusb_hotplug_callback_handle handle)
{
  (void) context; (void) handle;
  emu.hotplug = NULL;
}
