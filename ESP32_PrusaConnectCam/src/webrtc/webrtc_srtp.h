#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <psa/crypto.h>

typedef bool (*WebRtcUdpSendFn)(const uint8_t *data, size_t len, void *ctx);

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
};

bool WebRtcSrtpInit(WebRtcSrtp *srtp, const uint8_t master_key[16], const uint8_t master_salt[14],
                    uint32_t ssrc, uint8_t payload_type);
void WebRtcSrtpFree(WebRtcSrtp *srtp);

// Encrypts RTP packet in-place (buf must have at least rtp_len + 10 bytes capacity)
bool WebRtcSrtpProtectRtp(WebRtcSrtp *srtp, uint8_t *buf, size_t rtp_len, size_t *out_len);

// Packetize an Annex-B H.264 access unit (one or more NALUs with 00 00 00 01 / 00 00 01 start codes)
// into SRTP-protected RTP packets (RFC 6184 single NAL + FU-A) and send via send_fn.
bool WebRtcSrtpSendH264Frame(WebRtcSrtp *srtp, const uint8_t *annexb, size_t len,
                             uint32_t timestamp_90khz, WebRtcUdpSendFn send_fn, void *ctx);
