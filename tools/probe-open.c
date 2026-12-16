/* Explicitly gated validity-0088 open/close probe. */

#include <glib.h>
#include <libfprint/fprint.h>

int
main (void)
{
  g_autoptr(FpContext) context = NULL;
  g_autoptr(GError) error = NULL;
  GPtrArray *devices;
  FpDevice *target = NULL;

  if (g_strcmp0 (g_getenv ("VALIDITY0088_LIVE_OPEN"), "1") != 0)
    {
      g_printerr ("open-probe: refusing to run without "
                  "VALIDITY0088_LIVE_OPEN=1\n");
      return 2;
    }

  context = fp_context_new ();
  devices = fp_context_get_devices (context);
  for (guint i = 0; i < devices->len; i++)
    {
      FpDevice *device = g_ptr_array_index (devices, i);
      if (g_strcmp0 (fp_device_get_driver (device), "validity-0088") == 0)
        {
          target = device;
          break;
        }
    }

  if (target == NULL)
    {
      g_printerr ("open-probe: validity-0088 device not found\n");
      return 1;
    }

  if (!fp_device_open_sync (target, NULL, &error))
    {
      g_printerr ("open-probe: OPEN FAILED: %s\n",
                  error != NULL ? error->message : "unknown error");
      return 3;
    }

  g_print ("open-probe: OPEN PASS\n");
  if (!fp_device_close_sync (target, NULL, &error))
    {
      g_printerr ("open-probe: CLOSE FAILED: %s\n",
                  error != NULL ? error->message : "unknown error");
      return 4;
    }

  g_print ("open-probe: CLOSE PASS\n");
  return 0;
}
