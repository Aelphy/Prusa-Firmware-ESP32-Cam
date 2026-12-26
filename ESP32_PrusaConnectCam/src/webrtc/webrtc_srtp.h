#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <psa/crypto.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

typedef bool (*WebRtcUdpSendFn)(const uint8_t *data, size_t len, void *ctx);

#define WEBRTC_SRTP_CACHE_SLOTS  64
#define WEBRTC_SRTP_MAX_PKT_LEN  (12 + 1160 + 16)

struct WebRtcSrtpCacheSlot {
  uint16_t seq;
  uint16_t len;
  bool     valid;
  uint8_t  pkt[WEBRTC_SRTP_MAX_PKT_LEN];
};

struct WebRtcSrtp {
  bool ready;
  uint8_t session_enc_key[16];
  uint8_t session_auth_key[20];
  uint8_t session_salt[14];
  psa_key_id_t enc_kid;
  psa_key_id_t auth_kid;
  uint32_t ssrc;
  uint16_t seq;
  uint32_t roc;
  uint8_t payload_type;

  // Inbound RFC 3711 compound SRTCP decryption + authentication keys (peer -> camera)
  bool rx_srtcp_ready;
  uint8_t rx_srtcp_enc_key[16];
  uint8_t rx_srtcp_auth_key[20];
  uint8_t rx_srtcp_salt[14];
  psa_key_id_t rx_enc_kid;
  psa_key_id_t rx_auth_kid;

  // 64-packet PSRAM ring buffer for RFC 4585 Generic NACK fast retransmission
  SemaphoreHandle_t tx_lock;
  WebRtcSrtpCacheSlot *tx_ring;
};

bool WebRtcSrtpInit(WebRtcSrtp *srtp, const uint8_t master_key[16], const uint8_t master_salt[14],
                    uint32_t ssrc, uint8_t payload_type);
bool WebRtcSrtpInitRx(WebRtcSrtp *srtp, const uint8_t peer_master_key[16], const uint8_t peer_master_salt[14]);
void WebRtcSrtpFree(WebRtcSrtp *srtp);

// Encrypts RTP packet in-place (buf must have at least rtp_len + 10 bytes capacity)
bool WebRtcSrtpProtectRtp(WebRtcSrtp *srtp, uint8_t *buf, size_t rtp_len, size_t *out_len);

// Authenticates & decrypts inbound RFC 3711 compound SRTCP, serves RFC 4585 NACKs from tx_ring,
// and flags PLI/FIR or unrecoverable NACK cache misses via *out_need_idr.
bool WebRtcSrtpHandleSrtcp(WebRtcSrtp *srtp, const uint8_t *pkt, size_t len,
                           WebRtcUdpSendFn send_fn, void *ctx,
                           bool *out_need_idr, uint16_t *out_nack_resent);

// Packetize an Annex-B H.264 access unit (one or more NALUs with 00 00 00 01 / 00 00 01 start codes)
// into SRTP-protected RTP packets (RFC 6184 single NAL + FU-A) and send via send_fn.
bool WebRtcSrtpSendH264Frame(WebRtcSrtp *srtp, const uint8_t *annexb, size_t len,
                             uint32_t timestamp_90khz, WebRtcUdpSendFn send_fn, void *ctx);
