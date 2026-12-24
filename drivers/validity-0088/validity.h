/*
 * validity.h — Kensington VeriMark (06CB:0088) libfprint driver.
 * Modified TLS-1.2 over USB bulk transfers.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#pragma once

#include "validity-capture-builder.h"
#include "fpi-device.h"
#include "fpi-ssm.h"
#include "validity-pairing-snapshot.h"
#include <openssl/evp.h>

G_DECLARE_FINAL_TYPE (FpiDeviceValidity0088, fpi_device_validity_0088, FPI, DEVICE_VALIDITY_0088, FpDevice)

/* ===========================================================================
 * USB transport
 * ========================================================================= */

/* USB endpoints (from device descriptor) */
#define VALIDITY_EP_CMD_OUT       (0x01 | FPI_USB_ENDPOINT_OUT)
#define VALIDITY_EP_CMD_IN        (0x81 | FPI_USB_ENDPOINT_IN)
#define VALIDITY_EP_BULK_IN_ALT   (0x82 | FPI_USB_ENDPOINT_IN)
#define VALIDITY_EP_INT_IN        (0x83 | FPI_USB_ENDPOINT_IN)
#define VALIDITY_EP_INT_IN_ALT    (0x84 | FPI_USB_ENDPOINT_IN)

#define VALIDITY_USB_SEND_TIMEOUT       5000
#define VALIDITY_USB_RECV_TIMEOUT       5000

#define VALIDITY_MAX_RECV_LEN          24576  /* > 18960 to fit per-attempt records */

/* ===========================================================================
 * Protocol constants
 * ========================================================================= */

#define VALIDITY_TLS_VERSION    0x0303u   /* TLS 1.2 */

/* Cipher suite offered + selected by the device */
#define VALIDITY_CIPHER_SUITE   0xC005u   /* TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA */

/* Modified-TLS-1.2 parameters: SHA-256 MAC (32 B) instead of SHA-1 (20 B) */
#define VALIDITY_MAC_KEY_LEN        32
#define VALIDITY_ENC_KEY_LEN        32    /* AES-256 */
#define VALIDITY_FIXED_IV_LEN        0    /* CBC explicit IV */
#define VALIDITY_MAC_OUTPUT_LEN     32    /* HMAC-SHA-256 */
#define VALIDITY_AES_BLOCK_SIZE     16
#define VALIDITY_MASTER_SECRET_LEN  48
#define VALIDITY_KEY_BLOCK_LEN     128    /* = 2*MAC + 2*ENC */
#define VALIDITY_VERIFY_DATA_LEN    12
#define VALIDITY_HANDSHAKE_HASH_LEN 32    /* SHA-256(handshake_messages) */

/* TLS content types */
#define VALIDITY_CT_CHANGE_CIPHER_SPEC  0x14
#define VALIDITY_CT_ALERT               0x15
#define VALIDITY_CT_HANDSHAKE           0x16
#define VALIDITY_CT_APPLICATION_DATA    0x17

/* TLS handshake types */
#define VALIDITY_HS_CLIENT_HELLO          0x01
#define VALIDITY_HS_SERVER_HELLO          0x02
#define VALIDITY_HS_CERTIFICATE           0x0B
#define VALIDITY_HS_CERTIFICATE_REQUEST   0x0D
#define VALIDITY_HS_SERVER_HELLO_DONE     0x0E
#define VALIDITY_HS_CERTIFICATE_VERIFY    0x0F
#define VALIDITY_HS_CLIENT_KEY_EXCHANGE   0x10
#define VALIDITY_HS_FINISHED              0x14

/* Wire opcodes — just the most-used here. */
#define VALIDITY_OP_INIT_MSG1          0x01  /* RomInfo.get */
#define VALIDITY_OP_INIT_MSG2          0x19
#define VALIDITY_OP_INIT_MSG4          0x06  /* big static identity blob */
#define VALIDITY_OP_ENROLL_SESSION     0x1A
#define VALIDITY_OP_UNKNOWN_5B         0x5B  /* later session-prep command; provenance TBD */
#define VALIDITY_OP_ENROLL_READ_IMAGE  0x51
/* Windows ends an unfinished capture with 0x04 then 0x52 (study
 * RECONCILED §2.8; on this reader 0x52 always follows). */
#define VALIDITY_OP_CAPTURE_STOP       0x04
#define VALIDITY_OP_CAPTURE_STOP_END   0x52
/* Finger state poll: reply = status, then state in byte 2 (2 or 3: present). */
#define VALIDITY_OP_FINGER_STATE       0x17
/* `05 02 00`: Windows' DeviceReset after a capture failure (RECONCILED §2.10). */
#define VALIDITY_OP_DEVICE_RESET       0x05
#define VALIDITY_OP_LIGHT              0x39
#define VALIDITY_OP_CAPTURE_PROGRAM    0x02
#define VALIDITY_OP_UNKNOWN_75         0x75
#define VALIDITY_OP_FLASH_ERASE        0x3F
#define VALIDITY_OP_FLASH_WRITE        0x41
#define VALIDITY_OP_FLASH_SIGN         0x42

/* Client-direction prefix on TLS handshake records (NOT on app_data) */
extern const guint8 validity_client_handshake_prefix[4];  /* = { 0x44, 0x00, 0x00, 0x00 } */

/* Low-level USB bulk transfer wrappers — defined in validity.c, used from
 * other driver source files including validity-pretls-pair.c. */
gboolean validity_usb_write (FpDevice     *dev,
                             const guint8 *data,
                             gsize         len,
                             GError      **error);
gboolean validity_usb_read  (FpDevice  *dev,
                             guint8    *buf,
                             gsize      max_len,
                             gsize     *out_len,
                             GError   **error);

/* INIT_MSG4 cached identity payload (660 B). See validity-init-data.c. */
#define VALIDITY_INIT_MSG4_PAYLOAD_LEN  660
extern const guint8 validity_init_msg4_payload[VALIDITY_INIT_MSG4_PAYLOAD_LEN];

/* Explicit fresh-store provisioning; caller owns an open/claimed device,
 * trusted existing parent, and exclusion of store writers/namespace changes.
 * Exact Class4 opt-in and verified clean capsule are required. No live caller.
 * Failure retains partial files, clears output and reports the failed phase.
 * Mutation uncertainty is set before the first OUT attempt and never cleared.
 * LOCAL_CACHE_READY proves only canonical local five-file admission. */
typedef enum {
  VALIDITY_PROVISION_ADMISSION, VALIDITY_PROVISION_CREATE_STORE,
  VALIDITY_PROVISION_RETAIN_IDENTITY, VALIDITY_PROVISION_PROTOCOL,
  VALIDITY_PROVISION_PUBLISH_FILES, VALIDITY_PROVISION_VALIDATE,
  VALIDITY_PROVISION_CLOSE, VALIDITY_PROVISION_LOCAL_CACHE_READY
} ValidityProvisionPhase;
typedef struct {
  ValidityProvisionPhase phase;
  gboolean device_may_have_changed;
} ValidityProvisionResult;
gboolean validity_pairing_provision_fresh_store (FpDevice *dev, const gchar *destination,
                                                 ValidityProvisionResult *result,
                                                 ValidityPairingSnapshot **out_snapshot,
                                                 GError **error);

/* Enroll-time HOSTPART payload (10500 B). See validity-enroll-data.c. */
#define VALIDITY_ENROLL_HOSTPART_BLOB_LEN  10500
extern const guint8 validity_enroll_hostpart_blob[VALIDITY_ENROLL_HOSTPART_BLOB_LEN];

#define VALIDITY_ECC_COORD_LEN  32

/* ===========================================================================
 * Session state
 * ========================================================================= */

typedef struct {
  /* Negotiated during handshake */
  guint8 client_random[32];      /* 4 B gmt_unix_time + 28 B random */
  guint8 server_random[32];      /* from ServerHello */
  guint8 master_secret[VALIDITY_MASTER_SECRET_LEN];
  guint8 client_write_mac_key[VALIDITY_MAC_KEY_LEN];
  guint8 server_write_mac_key[VALIDITY_MAC_KEY_LEN];
  guint8 client_write_key[VALIDITY_ENC_KEY_LEN];
  guint8 server_write_key[VALIDITY_ENC_KEY_LEN];


  /* Cipher activation flag: TRUE after ChangeCipherSpec */
  gboolean cipher_active;

  /* Per-session ephemeral keypair (for ECDH) */
  guint8 ephemeral_priv[32];   /* P-256 private scalar */
  guint8 ephemeral_pub_x[32];
  guint8 ephemeral_pub_y[32];

  /* Running SHA-256 over the handshake messages (for Finished's verify_data) */
  void *handshake_hash_ctx;    /* opaque EVP_MD_CTX* */

  /* Fresh-pair handshake material extracted from the device's Server
   * Certificate TLV envelope. On a paired device these stay NULL/0
   * and the driver falls back to the cached cert / cached host key.
   * On a never-paired (fresh) device the Server Certificate carries
   * the placeholder cert (tag 3, 292 B) and an RSA key blob (tag 4,
   * 1184 B) the host should use for the Client Certificate + the
   * RSA-SHA256 CertificateVerify signing. See , */
  guint8  *fresh_pair_cert_body;   /* 292-B blob, owned */
  gsize    fresh_pair_cert_body_len;
  guint8  *fresh_pair_rsa_blob;    /* 1184-B blob, owned */
  gsize    fresh_pair_rsa_blob_len;
  void    *fresh_pair_rsa_key;     /* opaque EVP_PKEY*, owned */
} ValiditySession;

/* ===========================================================================
 * Crypto API (validity-crypto.c)
 * Modelled on the Python reference at handoff/python/verimark_proto.py.
 * Defaults to OpenSSL EVP; swap for GnuTLS / libgcrypt if preferred.
 * ========================================================================= */

/* TLS-1.2 PRF over SHA-256. RFC 5246 §5. */
gboolean validity_tls12_prf (
    const guint8 *secret, gsize secret_len,
    const guint8 *label,  gsize label_len,
    const guint8 *seed,   gsize seed_len,
    guint8       *out,    gsize out_len);

/* Derive master_secret + key_block + split into 4 keys.
 * Stores the result into `session`. See for the deviation
 * from RFC 5246 §6.3 seed ordering. */
gboolean validity_derive_session_keys (
    ValiditySession *session,
    const guint8    *pre_master_secret,
    gsize            pre_master_secret_len);

/* Encrypt one outgoing TLS-1.2 record body. Returns malloc'd buffer
 * (caller frees) and its length via *out_len. */
guint8 *validity_encrypt_record (
    ValiditySession *session,
    guint8           content_type,
    const guint8    *plaintext, gsize plaintext_len,
    gsize           *out_len);

/* Decrypt one incoming TLS-1.2 record body. Returns malloc'd
 * plaintext buffer (caller frees) and its length via *out_len.
 * Returns NULL on MAC failure. */
guint8 *validity_decrypt_record (
    ValiditySession *session,
    guint8           content_type,
    const guint8    *record_body, gsize record_body_len,
    gsize           *out_len);

/* ECDH on NIST P-256. Returns malloc'd 32-byte shared secret. */
guint8 *validity_ecdh_p256 (
    const guint8 *our_priv,        /* 32 B */
    const guint8 *peer_pub_x,      /* 32 B */
    const guint8 *peer_pub_y,      /* 32 B */
    gsize        *out_len);

/* Generate a random P-256 keypair into the session struct. */
gboolean validity_generate_ephemeral_keypair (ValiditySession *session);

/* Import a big-endian P-256 private scalar as a complete EVP keypair. */
EVP_PKEY *validity_ec_keypair_from_scalar (
    const guint8 scalar_be[VALIDITY_ECC_COORD_LEN],
    GError **error);

/* Release every heap-owned member and erase session key material. */
void validity_session_clear (ValiditySession *session);

/* Free heap-owned fresh-pair material (cert body, RSA blob, EVP_PKEY)
 * attached to a session. Safe on sessions that never received the
 * tags. Call before zeroing the session struct. */
void validity_session_clear_fresh_pair (ValiditySession *session);

/* SHA-256 update: feed handshake_messages into the running hash for
 * later Finished verify_data computation. Failed init/update leaves no valid
 * transcript; finish snapshots without consuming or changing the running hash
 * and clears its output on failure. */
gboolean validity_handshake_hash_init   (ValiditySession *session);
gboolean validity_handshake_hash_update (ValiditySession *session, const guint8 *data, gsize len);
gboolean validity_handshake_hash_finish (ValiditySession *session, guint8 out[32]);

/* ===========================================================================
 * Command builders (validity-commands.c)
 * Modelled on handoff/python/verimark_proto.py.
 * ========================================================================= */

/* Wire-byte framer: prepend the 1-byte opcode to the payload.
 * Returns malloc'd buffer of size payload_len + 1. */
guint8 *validity_wrap_wire_frame (
    guint8        opcode,
    const guint8 *payload, gsize payload_len,
    gsize        *out_len);

/* Build a ClientHello, including the 4-byte client-direction prefix.
 * Returns malloc'd buffer. */
guint8 *validity_build_client_hello (
    ValiditySession *session,
    gsize           *out_len);

/* Single-byte enroll-session command [0x1A]; caller g_frees. */
guint8 *validity_build_enroll_session_command (gsize *out_len);
guint8 *validity_build_enroll_read_image_command (guint32 mode,
                                                  gsize  *out_len);
/* Offline tests opt in before including driver owners; ordinary builds omit this. */
#ifdef VALIDITY0088_RESEARCH
guint8 *validity_build_flash_erase_command (guint8 partition_id,
                                            gsize  *out_len);
guint8 *validity_build_flash_write_command (guint8        partition_id,
                                            guint32       offset,
                                            const guint8 *data,
                                            gsize         len,
                                            gsize        *out_len);
guint8 *validity_build_flash_sign_command  (guint8        partition_id,
                                            const guint8 *signature,
                                            gsize         signature_len,
                                            gsize        *out_len);

#endif /* VALIDITY0088_RESEARCH */

/* What the reader's light shows, with Windows' programs. ACCEPTED is a match
 * or a finished enrollment, REFUSED a no-match or a refused enrollment touch. */
typedef enum { VALIDITY_LIGHT_SCAN, VALIDITY_LIGHT_ACCEPTED, VALIDITY_LIGHT_REFUSED,
               VALIDITY_LIGHT_OFF } ValidityLight;
#define VALIDITY_LIGHT_REFUSED_MS 750
guint8 *validity_build_light_command (ValidityLight light, gsize *out_len);

/* Internal encrypted app-data exchange helpers (validity.c). These route
 * through validity_usb_write(), which enforces the 06cb:0088 defensive
 * write guard before any USB OUT transfer. */
gboolean validity_exchange_app_plaintext (FpDevice     *dev,
                                          const guint8 *plain,
                                          gsize         plain_len,
                                          guint8      **out_rsp,
                                          gsize        *out_rsp_len,
                                          GError      **error);
/* Internal preparation entry: active OPEN parent, trusted cached TLS and
 * selected claimed configuration are caller preconditions. Copies resources.
 * FALSE leaves parent/active child untouched; TRUE starts a child whose result
 * advances/fails parent. Keep OPEN and parent alive until child completion. */
gboolean validity_start_calibration_preparation (FpiSsm *parent,
                                                 const ValidityCaptureResources *resources,
                                                 GError **error);
/* ===========================================================================
 * Pairing / host identity (validity-pairing.c)
 * Storage directory: resolved by validity_pairing_get_storage_dir().
 * ========================================================================= */

#define VALIDITY_HOST_UUID_LEN          16
#define VALIDITY_CLIENT_CERT_LEN       192   /* Synaptics custom Certificate body */


/* Storage path management. Returned string is g_free'd by caller. */
gchar *  validity_pairing_get_storage_dir   (void);

/* Shared P-256 coordinate export also validates cached snapshots. */
struct evp_pkey_st;
typedef struct evp_pkey_st EVP_PKEY;

#ifdef VALIDITY0088_RESEARCH
/* Host UUID: 16 random bytes presented as the Machine-GUID equivalent. */
gboolean validity_pairing_generate_host_uuid (guint8 out[VALIDITY_HOST_UUID_LEN],
                                              GError **error);

/* Persistent host ECDSA P-256 keypair. EVP_PKEY * must be EVP_PKEY_free'd. */
EVP_PKEY *validity_pairing_generate_host_keypair (GError **error);
EVP_PKEY *validity_pairing_load_host_keypair     (GError **error);

#endif /* VALIDITY0088_RESEARCH */

gboolean  validity_pairing_get_pubkey_xy (EVP_PKEY *pkey,
                                          guint8    x_be[VALIDITY_ECC_COORD_LEN],
                                          guint8    y_be[VALIDITY_ECC_COORD_LEN],
                                          GError  **error);

#ifdef VALIDITY0088_RESEARCH
/* SPI flash write (gated on encrypted session; dry-run via
 * VALIDITY0088_FLASH_DRY_RUN=1). */
gboolean validity_pairing_flash_write (FpDevice        *dev,
                                       ValiditySession *session,
                                       guint8           partition_id,
                                       guint32          offset,
                                       const guint8    *data,
                                       gsize            len,
                                       GError         **error);

gboolean validity_pairing_load_cert_blob (guint8 out[0xb8], GError **error);

/* P2 — Shared-secret derivation (GWK / GWK_SIGN / OSB). */
gboolean validity_pairing_derive_shared_keys (const guint8  host_part[16],
                                                guint8        out_gwk[32],
                                                guint8        out_gwk_sign[32]);
gboolean validity_pairing_derive_osb   (const guint8  host_part[16],
                                         const guint8 *tag4_data,
                                         gsize         tag4_len,
                                         guint8       *out_osb);

#endif /* VALIDITY0088_RESEARCH */

/* ===========================================================================
 * TLS handshake (validity-handshake.c)
 * ========================================================================= */

/* Parent retains all borrowed inputs through child cleanup and keeps OPEN
 * pending. A non-NULL slot refuses overlap; cleanup clears it before the parent
 * advances or fails. Only authenticated success changes the inactive session.
 * Child completion may be synchronous, including before this call returns. */
gboolean validity_start_strict_tls_handshake (FpiSsm *parent,
                                             const ValidityPairingSnapshot *snapshot,
                                             ValiditySession *destination,
                                             FpiSsm **active_child,
                                             GError **error);

#ifdef VALIDITY0088_RESEARCH
/* Explicit synchronous research handshake, including fresh negotiation.
 * Never an OPEN fallback or a complete provisioning operation. Requires
 * completed plaintext initialization; success activates session keys. */
gboolean validity_run_tls_handshake (FpDevice        *dev,
                                     ValiditySession *session,
                                     GError         **error);

#endif /* VALIDITY0088_RESEARCH */

/* ===========================================================================
 * Driver state machine (validity.c)
 * ========================================================================= */

typedef enum {
  VALIDITY_PHASE_PLAINTEXT_INIT,  /* Send INIT_MSG4, 5b, 01, 19 */
  VALIDITY_PHASE_TLS_HANDSHAKE,   /* ClientHello → ... → Finished */
  VALIDITY_PHASE_APP_DATA,        /* Encrypted session active */
} ValidityPhase;

/* OPEN makes a session; a biometric action replaces one the machine slept
 * through. */
static inline gboolean
validity_action_makes_session (FpiDeviceAction action)
{
  return action == FPI_DEVICE_ACTION_OPEN || action == FPI_DEVICE_ACTION_ENROLL ||
         action == FPI_DEVICE_ACTION_VERIFY || action == FPI_DEVICE_ACTION_IDENTIFY;
}
