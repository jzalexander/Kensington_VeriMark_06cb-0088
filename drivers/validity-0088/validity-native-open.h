/* Internal prepared admission through the registered session OPEN owner.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once
#include "validity.h"

/* Atomically copy structurally admitted resources and take *snapshot only on
 * success. Exact private-input provenance belongs to the isolated caller. */
gboolean validity_prepare_native_open (FpDevice *device,
                                        const ValidityCaptureResources *resources,
                                        ValidityPairingSnapshot **snapshot,
                                        GError **error);
