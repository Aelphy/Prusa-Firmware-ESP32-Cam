#include "webrtc_srtp.h"
#include "webrtc_crypto.h"

#include <string.h>

#define RTP_MAX_PAYLOAD 1160  // Keep SRTP UDP packet comfortably < 1200 bytes MTU

static bool SrtpKdf(const uint8_t master_key[16], const uint8_t master_salt[14],
                    uint8_t label, uint8_t *out, size_t out_len) {
  uint8_t block_in[16];
  uint8_t block_out[16];
  size_t pos = 0;
  uint16_t ctr = 0;
  while (pos < out_len) {
    memset(block_in, 0, 16);
    memcpy(block_in, master_salt, 14);
    block_in[7] ^= label;  // RFC 3711 §4.3.1: label XORed at byte 7 (r=0)
    block_in[14] = (uint8_t)(ctr >> 8);
    block_in[15] = (uint8_t)(ctr & 0xFF);
    if (!WebRtcAes128Ecb(master_key, block_in, block_out)) {
      return false;
    }
    size_t n = (out_len - pos < 16) ? (out_len - pos) : 16;
    memcpy(out + pos, block_out, n);
    pos += n;
    ctr++;
  }
  return true;
}

void WebRtcSrtpFree(WebRtcSrtp *srtp) {
  if (!srtp) return;
  WebRtcDestroyKey(&srtp->enc_kid);
  WebRtcDestroyKey(&srtp->auth_kid);
  srtp->ready = false;
}

bool WebRtcSrtpInit(WebRtcSrtp *srtp, const uint8_t master_key[16], const uint8_t master_salt[14],
                    uint32_t ssrc, uint8_t payload_type) {
  WebRtcSrtpFree(srtp);
  memset(srtp, 0, sizeof(*srtp));
  srtp->ssrc = ssrc;
  srtp->payload_type = payload_type;
  srtp->seq = 1;
  srtp->roc = 0;

  if (!SrtpKdf(master_key, master_salt, 0x00, srtp->session_enc_key, 16) ||
      !SrtpKdf(master_key, master_salt, 0x01, srtp->session_auth_key, 20) ||
      !SrtpKdf(master_key, master_salt, 0x02, srtp->session_salt, 14)) {
    return false;
  }
  if (!WebRtcAes128CtrImportKey(srtp->session_enc_key, &srtp->enc_kid) ||
      !WebRtcHmacSha1ImportKey(srtp->session_auth_key, 20, &srtp->auth_kid)) {
    WebRtcSrtpFree(srtp);
    return false;
  }
  srtp->ready = true;
  return true;
}

bool WebRtcSrtpProtectRtp(WebRtcSrtp *srtp, uint8_t *buf, size_t rtp_len, size_t *out_len) {
  if (!srtp->ready || rtp_len < 12) return false;

  uint16_t seq = ((uint16_t)buf[2] << 8) | buf[3];
  uint32_t ssrc = ((uint32_t)buf[8] << 24) | ((uint32_t)buf[9] << 16) | ((uint32_t)buf[10] << 8) | buf[11];
  uint64_t pkt_idx = ((uint64_t)srtp->roc << 16) | seq;

  // Build RFC 3711 §4.1.1 IV: (k_s << 16) XOR (SSRC << 64) XOR (i << 16)
  uint8_t iv[16];
  memcpy(iv, srtp->session_salt, 14);
  iv[14] = 0; iv[15] = 0;
  iv[4]  ^= (uint8_t)(ssrc >> 24);
  iv[5]  ^= (uint8_t)(ssrc >> 16);
  iv[6]  ^= (uint8_t)(ssrc >> 8);
  iv[7]  ^= (uint8_t)(ssrc & 0xFF);
  iv[8]  ^= (uint8_t)(pkt_idx >> 40);
  iv[9]  ^= (uint8_t)(pkt_idx >> 32);
  iv[10] ^= (uint8_t)(pkt_idx >> 24);
  iv[11] ^= (uint8_t)(pkt_idx >> 16);
  iv[12] ^= (uint8_t)(pkt_idx >> 8);
  iv[13] ^= (uint8_t)(pkt_idx & 0xFF);

  // Encrypt RTP payload in-place using persistent PSA AES-128-CTR key handle
  size_t payload_len = rtp_len - 12;
  if (payload_len > 0) {
    bool enc_ok = (srtp->enc_kid != 0)
      ? WebRtcAes128CtrWithKey(srtp->enc_kid, iv, buf + 12, payload_len, buf + 12)
      : WebRtcAes128Ctr(srtp->session_enc_key, iv, buf + 12, payload_len, buf + 12);
    if (!enc_ok) return false;
  }

  // Append ROC temporarily to compute HMAC-SHA1 over (RTP_packet || ROC) using persistent PSA HMAC key
  buf[rtp_len + 0] = (uint8_t)(srtp->roc >> 24);
  buf[rtp_len + 1] = (uint8_t)(srtp->roc >> 16);
  buf[rtp_len + 2] = (uint8_t)(srtp->roc >> 8);
  buf[rtp_len + 3] = (uint8_t)(srtp->roc & 0xFF);

  uint8_t tag20[20];
  bool mac_ok = (srtp->auth_kid != 0)
    ? WebRtcHmacSha1WithKey(srtp->auth_kid, buf, rtp_len + 4, tag20)
    : WebRtcHmacSha1(srtp->session_auth_key, 20, buf, rtp_len + 4, tag20);
  if (!mac_ok) return false;

  memcpy(buf + rtp_len, tag20, 10);  // 80-bit auth tag
  *out_len = rtp_len + 10;

  if (seq == 0xFFFF) {
    srtp->roc++;
  }
  return true;
}

static inline void WriteRtpHeader(WebRtcSrtp *srtp, uint8_t *pkt, uint32_t ts, bool marker) {
  uint16_t seq = srtp->seq++;
  pkt[0] = 0x80;  // V=2
  pkt[1] = (marker ? 0x80 : 0x00) | (srtp->payload_type & 0x7F);
  pkt[2] = (uint8_t)(seq >> 8);
  pkt[3] = (uint8_t)(seq & 0xFF);
  pkt[4] = (uint8_t)(ts >> 24);
  pkt[5] = (uint8_t)(ts >> 16);
  pkt[6] = (uint8_t)(ts >> 8);
  pkt[7] = (uint8_t)(ts & 0xFF);
  pkt[8] = (uint8_t)(srtp->ssrc >> 24);
  pkt[9] = (uint8_t)(srtp->ssrc >> 16);
  pkt[10] = (uint8_t)(srtp->ssrc >> 8);
  pkt[11] = (uint8_t)(srtp->ssrc & 0xFF);
}

static bool SendNalu(WebRtcSrtp *srtp, const uint8_t *nalu, size_t nalu_len,
                     uint32_t ts, bool is_last_nalu, WebRtcUdpSendFn send_fn, void *ctx) {
  if (nalu_len == 0) return true;
  uint8_t pkt[12 + RTP_MAX_PAYLOAD + 16];

  if (nalu_len <= RTP_MAX_PAYLOAD) {
    WriteRtpHeader(srtp, pkt, ts, is_last_nalu);
    memcpy(pkt + 12, nalu, nalu_len);
    size_t srtp_len = 0;
    if (!WebRtcSrtpProtectRtp(srtp, pkt, 12 + nalu_len, &srtp_len)) return false;
    return send_fn(pkt, srtp_len, ctx);
  }

  // Zero-extra-copy RFC 6184 FU-A fragmentation directly into pkt buffer
  uint8_t nal_hdr = nalu[0];
  uint8_t fu_ind = (nal_hdr & 0xE0) | 28;  // NRI | FU-A (28)
  uint8_t nal_type = nal_hdr & 0x1F;
  const uint8_t *src = nalu + 1;
  size_t rem = nalu_len - 1;
  bool first = true;

  while (rem > 0) {
    size_t chunk = (rem > (RTP_MAX_PAYLOAD - 2)) ? (RTP_MAX_PAYLOAD - 2) : rem;
    bool last = (chunk == rem);
    WriteRtpHeader(srtp, pkt, ts, is_last_nalu && last);
    pkt[12] = fu_ind;
    pkt[13] = nal_type | (first ? 0x80 : 0x00) | (last ? 0x40 : 0x00);
    memcpy(pkt + 14, src, chunk);
    size_t srtp_len = 0;
    if (!WebRtcSrtpProtectRtp(srtp, pkt, 14 + chunk, &srtp_len)) return false;
    if (!send_fn(pkt, srtp_len, ctx)) return false;
    src += chunk;
    rem -= chunk;
    first = false;
  }
  return true;
}

bool WebRtcSrtpSendH264Frame(WebRtcSrtp *srtp, const uint8_t *annexb, size_t len,
                             uint32_t timestamp_90khz, WebRtcUdpSendFn send_fn, void *ctx) {
  if (!srtp->ready || !annexb || len < 4) return false;

  // Locate all Annex-B NALUs (00 00 00 01 or 00 00 01)
  size_t i = 0;
  while (i < len) {
    // Find start code
    while (i + 3 < len && !(annexb[i] == 0 && annexb[i + 1] == 0 &&
           (annexb[i + 2] == 1 || (i + 3 < len && annexb[i + 2] == 0 && annexb[i + 3] == 1)))) {
      i++;
    }
    if (i + 3 >= len) break;
    size_t sc_len = (annexb[i + 2] == 1) ? 3 : 4;
    size_t nalu_start = i + sc_len;

    // Find next start code
    size_t j = nalu_start;
    while (j + 3 < len && !(annexb[j] == 0 && annexb[j + 1] == 0 &&
           (annexb[j + 2] == 1 || (j + 3 < len && annexb[j + 2] == 0 && annexb[j + 3] == 1)))) {
      j++;
    }
    size_t nalu_end = (j + 3 < len) ? j : len;
    bool is_last = (nalu_end >= len);

    if (!SendNalu(srtp, annexb + nalu_start, nalu_end - nalu_start, timestamp_90khz, is_last, send_fn, ctx)) {
      return false;
    }
    i = nalu_end;
  }
  return true;
}
