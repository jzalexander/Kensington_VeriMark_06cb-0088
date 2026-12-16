/* Bounded validity-0088 initialization probe. The driver must fail closed. */

#include <glib.h>
#include <libfprint/fprint.h>

int
main (void)
{
  g_autoptr(FpContext) context = fp_context_new ();
  GPtrArray *devices = fp_context_get_devices (context);
  FpDevice *target = NULL;
  g_autoptr(GError) error = NULL;

  if (g_strcmp0 (g_getenv ("VALIDITY0088_BOUNDED_INIT"), "1") != 0)
    {
      g_printerr ("bounded-init: refusing to run without "
                  "VALIDITY0088_BOUNDED_INIT=1\n");
      return 2;
    }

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
      g_printerr ("bounded-init: validity-0088 device not found\n");
      return 1;
    }

  if (fp_device_open_sync (target, NULL, &error))
    {
      g_printerr ("bounded-init: unsafe result: device unexpectedly opened\n");
      fp_device_close_sync (target, NULL, NULL);
      return 3;
    }

  g_print ("bounded-init: STOPPED: %s\n",
           error != NULL ? error->message : "open failed without an error");
  return error != NULL ? 0 : 4;
}
