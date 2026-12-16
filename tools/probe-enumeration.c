/* Descriptor-only libfprint discovery probe. Does not open FpDevice objects. */

#include <glib.h>
#include <libfprint/fprint.h>

int
main (void)
{
  g_autoptr(FpContext) context = fp_context_new ();
  GPtrArray *devices = fp_context_get_devices (context);

  for (guint i = 0; i < devices->len; i++)
    {
      FpDevice *device = g_ptr_array_index (devices, i);

      if (g_strcmp0 (fp_device_get_driver (device), "validity-0088") != 0)
        continue;

      g_print ("probe-enumeration: PASS driver=%s name=%s open=%s\n",
               fp_device_get_driver (device),
               fp_device_get_name (device),
               fp_device_is_open (device) ? "yes" : "no");
      return fp_device_is_open (device) ? 2 : 0;
    }

  g_printerr ("probe-enumeration: 06cb:0088 was not selected by validity-0088\n");
  return 1;
}
