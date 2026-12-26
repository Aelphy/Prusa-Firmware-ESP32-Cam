#include "webrtc_srtp.h"
#include "webrtc_crypto.h"

#include <string.h>
#include <stdlib.h>
#include <esp_heap_caps.h>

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
  WebRtcDestroyKey(&srtp->rx_enc_kid);
  WebRtcDestroyKey(&srtp->rx_auth_kid);
  if (srtp->tx_ring) {
    free(srtp->tx_ring);
    srtp->tx_ring = NULL;
  }
  if (srtp->tx_lock) {
    vSemaphoreDelete(srtp->tx_lock);
    srtp->tx_lock = NULL;
  }
  srtp->ready = false;
  srtp->rx_srtcp_ready = false;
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
  srtp->tx_lock = xSemaphoreCreateMutex();
  srtp->tx_ring = (WebRtcSrtpCacheSlot *)heap_caps_calloc(
      WEBRTC_SRTP_CACHE_SLOTS, sizeof(WebRtcSrtpCacheSlot), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  srtp->ready = true;
  return true;
}

bool WebRtcSrtpInitRx(WebRtcSrtp *srtp, const uint8_t peer_master_key[16], const uint8_t peer_master_salt[14]) {
  if (!srtp || !peer_master_key || !peer_master_salt) return false;
  WebRtcDestroyKey(&srtp->rx_enc_kid);
  WebRtcDestroyKey(&srtp->rx_auth_kid);
  srtp->rx_srtcp_ready = false;

  // RFC 3711 §4.3.2 SRTCP key derivation labels: 0x03 = encryption, 0x04 = auth, 0x05 = salting
  if (!SrtpKdf(peer_master_key, peer_master_salt, 0x03, srtp->rx_srtcp_enc_key, 16) ||
      !SrtpKdf(peer_master_key, peer_master_salt, 0x04, srtp->rx_srtcp_auth_key, 20) ||
      !SrtpKdf(peer_master_key, peer_master_salt, 0x05, srtp->rx_srtcp_salt, 14)) {
    return false;
  }
  if (!WebRtcAes128CtrImportKey(srtp->rx_srtcp_enc_key, &srtp->rx_enc_kid) ||
      !WebRtcHmacSha1ImportKey(srtp->rx_srtcp_auth_key, 20, &srtp->rx_auth_kid)) {
    WebRtcDestroyKey(&srtp->rx_enc_kid);
    WebRtcDestroyKey(&srtp->rx_auth_kid);
    return false;
  }
  srtp->rx_srtcp_ready = true;
  return true;
}

static inline void CacheOutgoingSrtp(WebRtcSrtp *srtp, const uint8_t *pkt, size_t srtp_len) {
  if (!srtp->tx_ring || !srtp->tx_lock || srtp_len < 22 || srtp_len > WEBRTC_SRTP_MAX_PKT_LEN) {
    return;
  }
  uint16_t seq = ((uint16_t)pkt[2] << 8) | pkt[3];
  xSemaphoreTake(srtp->tx_lock, portMAX_DELAY);
  WebRtcSrtpCacheSlot &slot = srtp->tx_ring[seq & (WEBRTC_SRTP_CACHE_SLOTS - 1)];
  slot.seq = seq;
  slot.len = (uint16_t)srtp_len;
  memcpy(slot.pkt, pkt, srtp_len);
  slot.valid = true;
  xSemaphoreGive(srtp->tx_lock);
}

bool WebRtcSrtpHandleSrtcp(WebRtcSrtp *srtp, const uint8_t *pkt, size_t len,
                           WebRtcUdpSendFn send_fn, void *ctx,
                           bool *out_need_idr, uint16_t *out_nack_resent) {
  if (out_need_idr) *out_need_idr = false;
  if (out_nack_resent) *out_nack_resent = 0;
  if (!srtp || !pkt || len < 8 || (pkt[0] >> 6) != 2) return false;

  if (!srtp->rx_srtcp_ready) {
    uint8_t pt = pkt[1];
    uint8_t fmt = pkt[0] & 0x1F;
    if (pt == 206 && (fmt == 1 || fmt == 4)) {
      if (out_need_idr) *out_need_idr = true;
      return true;
    }
    return false;
  }

  // RFC 3711 §3.4: [8B RTCP hdr] [payload] [4B E||SRTCP_index] [10B HMAC-SHA1-80 tag]
  if (len < 22 || len > 1038) return false;
  size_t plain_len = len - 14;

  uint8_t tag20[20];
  bool mac_ok = (srtp->rx_auth_kid != 0)
    ? WebRtcHmacSha1WithKey(srtp->rx_auth_kid, pkt, len - 10, tag20)
    : WebRtcHmacSha1(srtp->rx_srtcp_auth_key, 20, pkt, len - 10, tag20);
  if (!mac_ok) return false;

  uint8_t diff = 0;
  const uint8_t *rx_tag = pkt + (len - 10);
  for (int i = 0; i < 10; i++) diff |= (uint8_t)(tag20[i] ^ rx_tag[i]);
  if (diff != 0) return false;

  const uint8_t *idx_ptr = pkt + plain_len;
  uint32_t e_idx = ((uint32_t)idx_ptr[0] << 24) | ((uint32_t)idx_ptr[1] << 16) |
                   ((uint32_t)idx_ptr[2] << 8)  | (uint32_t)idx_ptr[3];
  bool encrypted = (e_idx & 0x80000000UL) != 0;
  uint32_t srtcp_idx = e_idx & 0x7FFFFFFFUL;

  uint8_t plain[1024];
  memcpy(plain, pkt, plain_len);

  if (encrypted && plain_len > 8) {
    // RFC 3711 §4.1.1 & §3.4: IV = (k_s << 16) XOR (SSRC << 64) XOR (srtcp_idx << 16)
    uint8_t iv[16];
    memcpy(iv, srtp->rx_srtcp_salt, 14);
    iv[14] = 0;
    iv[15] = 0;
    iv[4]  ^= pkt[4];
    iv[5]  ^= pkt[5];
    iv[6]  ^= pkt[6];
    iv[7]  ^= pkt[7];
    iv[10] ^= (uint8_t)(srtcp_idx >> 24);
    iv[11] ^= (uint8_t)(srtcp_idx >> 16);
    iv[12] ^= (uint8_t)(srtcp_idx >> 8);
    iv[13] ^= (uint8_t)(srtcp_idx & 0xFF);

    bool dec_ok = (srtp->rx_enc_kid != 0)
      ? WebRtcAes128CtrWithKey(srtp->rx_enc_kid, iv, plain + 8, plain_len - 8, plain + 8)
      : WebRtcAes128Ctr(srtp->rx_srtcp_enc_key, iv, plain + 8, plain_len - 8, plain + 8);
    if (!dec_ok) return false;
  }

  size_t off = 0;
  uint16_t resent_cnt = 0;
  uint8_t retransmit_pkt[WEBRTC_SRTP_MAX_PKT_LEN];

  while (off + 8 <= plain_len) {
    uint8_t b0 = plain[off];
    if ((b0 >> 6) != 2) break;
    uint8_t pt = plain[off + 1];
    uint8_t fmt = b0 & 0x1F;
    uint16_t words = ((uint16_t)plain[off + 2] << 8) | plain[off + 3];
    size_t sub_len = ((size_t)words + 1U) * 4U;
    if (off + sub_len > plain_len) break;

    if (pt == 206 && (fmt == 1 || fmt == 2 || fmt == 4)) {
      // PSFB: PLI (1), SLI (2), or FIR (4)
      if (out_need_idr) *out_need_idr = true;
    } else if (pt == 205 && fmt == 1 && sub_len >= 16) {
      // RTPFB: Generic NACK (RFC 4585 §6.2.1)
      for (size_t f = off + 12; f + 4 <= off + sub_len; f += 4) {
        uint16_t pid = ((uint16_t)plain[f + 0] << 8) | plain[f + 1];
        uint16_t blp = ((uint16_t)plain[f + 2] << 8) | plain[f + 3];
        for (int bit = -1; bit < 16; bit++) {
          if (bit >= 0 && ((blp & (1U << bit)) == 0)) continue;
          uint16_t lost_seq = (bit < 0) ? pid : (uint16_t)(pid + 1 + bit);
          uint16_t rlen = 0;
          if (srtp->tx_ring && srtp->tx_lock) {
            xSemaphoreTake(srtp->tx_lock, portMAX_DELAY);
            const WebRtcSrtpCacheSlot &slot = srtp->tx_ring[lost_seq & (WEBRTC_SRTP_CACHE_SLOTS - 1)];
            if (slot.valid && slot.seq == lost_seq && slot.len <= sizeof(retransmit_pkt)) {
              rlen = slot.len;
              memcpy(retransmit_pkt, slot.pkt, rlen);
            }
            xSemaphoreGive(srtp->tx_lock);
          }
          if (rlen > 0 && send_fn) {
            if (resent_cnt < 16) {
              send_fn(retransmit_pkt, rlen, ctx);
              resent_cnt++;
            } else if (out_need_idr) {
              *out_need_idr = true;
            }
          } else if (out_need_idr) {
            *out_need_idr = true;
          }
        }
      }
    }
    off += sub_len;
  }

  if (out_nack_resent) *out_nack_resent = resent_cnt;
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
    CacheOutgoingSrtp(srtp, pkt, srtp_len);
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
    CacheOutgoingSrtp(srtp, pkt, srtp_len);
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
