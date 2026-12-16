/*
 * validity-pubkeys.c — Client-direction TLS handshake prefix.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include "validity.h"

const guint8 validity_client_handshake_prefix[4] = { 0x44, 0x00, 0x00, 0x00 };
