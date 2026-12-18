#include "webrtc_dtls.h"

#include <Arduino.h>
#include <string.h>
#include <esp_heap_caps.h>

#define DTLS_TRANSCRIPT_CAP   8192
#define DTLS_REASM_CAP        4096
#define DTLS_FLIGHT2_CAP      1500

#define DTLS_CT_CCS           20
#define DTLS_CT_ALERT         21
#define DTLS_CT_HANDSHAKE     22
#define DTLS_CT_APPDATA       23

#define DTLS_HS_CLIENT_HELLO  1
#define DTLS_HS_SERVER_HELLO  2
#define DTLS_HS_CERTIFICATE   11
#define DTLS_HS_SERVER_KE     12
#define DTLS_HS_CERT_REQ      13
#define DTLS_HS_SERVER_DONE   14
#define DTLS_HS_CERT_VERIFY   15
#define DTLS_HS_CLIENT_KE     16
#define DTLS_HS_FINISHED      20

static inline uint16_t rd16(const uint8_t *p) { return ((uint16_t)p[0] << 8) | p[1]; }
static inline uint32_t rd24(const uint8_t *p) { return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2]; }
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xFF); }
static inline void wr24(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 16); p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v & 0xFF); }
static inline void wr48(uint8_t *p, uint64_t v) {
  p[0] = (uint8_t)(v >> 40); p[1] = (uint8_t)(v >> 32); p[2] = (uint8_t)(v >> 24);
  p[3] = (uint8_t)(v >> 16); p[4] = (uint8_t)(v >> 8);  p[5] = (uint8_t)(v & 0xFF);
}

static bool TranscriptAppend(WebRtcDtls *dtls, const uint8_t *hs_msg, size_t len) {
  if (dtls->transcript_len + len > dtls->transcript_cap) {
    Serial.println(F("[DTLS] Transcript overflow"));
    return false;
  }
  memcpy(dtls->transcript + dtls->transcript_len, hs_msg, len);
  dtls->transcript_len += len;
  return true;
}

static size_t WriteRecordHeader(uint8_t *dst, uint8_t ct, uint16_t epoch, uint64_t seq, uint16_t len) {
  dst[0] = ct;
  dst[1] = 0xFE; dst[2] = 0xFD;  // DTLS 1.2
  wr16(dst + 3, epoch);
  wr48(dst + 5, seq);
  wr16(dst + 11, len);
  return 13;
}

static size_t AppendPlainHandshake(WebRtcDtls *dtls, uint8_t *out, size_t out_cap,
                                   uint8_t hs_type, const uint8_t *body, size_t body_len) {
  size_t hs_len = 12 + body_len;
  if (13 + hs_len > out_cap) {
    return 0;
  }
  WriteRecordHeader(out, DTLS_CT_HANDSHAKE, 0, dtls->send_seq_epoch0++, (uint16_t)hs_len);
  uint8_t *hs = out + 13;
  hs[0] = hs_type;
  wr24(hs + 1, (uint32_t)body_len);
  wr16(hs + 4, dtls->send_msg_seq++);
  wr24(hs + 6, 0);                    // fragment_offset = 0
  wr24(hs + 9, (uint32_t)body_len);   // fragment_length = body_len
  if (body_len > 0) {
    memcpy(hs + 12, body, body_len);
  }
  TranscriptAppend(dtls, hs, hs_len);
  return 13 + hs_len;
}

bool WebRtcDtlsInit(WebRtcDtls *dtls, const WebRtcIdentity *id, WebRtcDtlsSendFn send_fn, void *ctx) {
  memset(dtls, 0, sizeof(*dtls));
  dtls->identity = id;
  dtls->send_fn = send_fn;
  dtls->send_ctx = ctx;

  dtls->transcript = (uint8_t *)heap_caps_malloc(DTLS_TRANSCRIPT_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  dtls->reasm_buf  = (uint8_t *)heap_caps_malloc(DTLS_REASM_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  dtls->flight2_buf = (uint8_t *)heap_caps_malloc(DTLS_FLIGHT2_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!dtls->transcript || !dtls->reasm_buf || !dtls->flight2_buf) {
    WebRtcDtlsFree(dtls);
    return false;
  }
  dtls->transcript_cap = DTLS_TRANSCRIPT_CAP;
  dtls->state = DTLS_STATE_WAIT_CLIENT_HELLO;
  return true;
}

void WebRtcDtlsFree(WebRtcDtls *dtls) {
  if (dtls->ecdh_key != 0) {
    psa_destroy_key(dtls->ecdh_key);
    dtls->ecdh_key = 0;
  }
  if (dtls->transcript)  { free(dtls->transcript);  dtls->transcript = NULL; }
  if (dtls->reasm_buf)   { free(dtls->reasm_buf);   dtls->reasm_buf = NULL; }
  if (dtls->flight2_buf) { free(dtls->flight2_buf); dtls->flight2_buf = NULL; }
  dtls->state = DTLS_STATE_IDLE;
}

static bool SendFlight2(WebRtcDtls *dtls) {
  if (!WebRtcEcdhP256Keygen(&dtls->ecdh_key, dtls->server_ecdh_pub)) {
    Serial.println(F("[DTLS] ECDH keygen failed"));
    return false;
  }
  WebRtcCryptoRandom(dtls->server_random, 32);

  size_t pos = 0;
  uint8_t *buf = dtls->flight2_buf;

  // 1. ServerHello
  uint8_t sh[128];
  size_t p = 0;
  sh[p++] = 0xFE; sh[p++] = 0xFD;  // DTLS 1.2
  memcpy(sh + p, dtls->server_random, 32); p += 32;
  sh[p++] = 0;                     // session_id len = 0
  sh[p++] = 0xC0; sh[p++] = 0x2B;  // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  sh[p++] = 0x00;                  // compression = null

  uint8_t exts[32];
  size_t ep = 0;
  // renegotiation_info (0xFF01): empty
  exts[ep++] = 0xFF; exts[ep++] = 0x01; exts[ep++] = 0x00; exts[ep++] = 0x01; exts[ep++] = 0x00;
  // use_srtp (0x000E): SRTP_AES128_CM_HMAC_SHA1_80 (0x0001), empty MKI
  exts[ep++] = 0x00; exts[ep++] = 0x0E; exts[ep++] = 0x00; exts[ep++] = 0x05;
  exts[ep++] = 0x00; exts[ep++] = 0x02; exts[ep++] = 0x00; exts[ep++] = 0x01; exts[ep++] = 0x00;
  // ec_point_formats (0x000B): uncompressed
  exts[ep++] = 0x00; exts[ep++] = 0x0B; exts[ep++] = 0x00; exts[ep++] = 0x02; exts[ep++] = 0x01; exts[ep++] = 0x00;
  if (dtls->use_ems) {
    // extended_master_secret (0x0017)
    exts[ep++] = 0x00; exts[ep++] = 0x17; exts[ep++] = 0x00; exts[ep++] = 0x00;
  }
  wr16(sh + p, (uint16_t)ep); p += 2;
  memcpy(sh + p, exts, ep); p += ep;

  pos += AppendPlainHandshake(dtls, buf + pos, DTLS_FLIGHT2_CAP - pos, DTLS_HS_SERVER_HELLO, sh, p);

  // 2. Certificate
  uint8_t cert_msg[WEBRTC_CERT_MAX_LEN + 8];
  size_t c_len = dtls->identity->cert_der_len;
  wr24(cert_msg, (uint32_t)(c_len + 3));
  wr24(cert_msg + 3, (uint32_t)c_len);
  memcpy(cert_msg + 6, dtls->identity->cert_der, c_len);
  pos += AppendPlainHandshake(dtls, buf + pos, DTLS_FLIGHT2_CAP - pos, DTLS_HS_CERTIFICATE, cert_msg, c_len + 6);

  // 3. ServerKeyExchange (ECDHE secp256r1)
  uint8_t ecdh_params[4 + 65];
  ecdh_params[0] = 0x03;        // named_curve
  ecdh_params[1] = 0x00; ecdh_params[2] = 0x17; // secp256r1
  ecdh_params[3] = 65;
  memcpy(ecdh_params + 4, dtls->server_ecdh_pub, 65);

  uint8_t sign_input[32 + 32 + sizeof(ecdh_params)];
  memcpy(sign_input, dtls->client_random, 32);
  memcpy(sign_input + 32, dtls->server_random, 32);
  memcpy(sign_input + 64, ecdh_params, sizeof(ecdh_params));

  uint8_t sig_der[80];
  size_t sig_der_len = 0;
  if (!WebRtcEcdsaSignDer(dtls->identity->sign_key, sign_input, sizeof(sign_input), sig_der, &sig_der_len)) {
    Serial.println(F("[DTLS] ServerKeyExchange sign failed"));
    return false;
  }

  uint8_t ske[sizeof(ecdh_params) + 4 + 80];
  size_t sp = 0;
  memcpy(ske + sp, ecdh_params, sizeof(ecdh_params)); sp += sizeof(ecdh_params);
  ske[sp++] = 0x04; ske[sp++] = 0x03;  // SHA256 + ECDSA
  wr16(ske + sp, (uint16_t)sig_der_len); sp += 2;
  memcpy(ske + sp, sig_der, sig_der_len); sp += sig_der_len;
  pos += AppendPlainHandshake(dtls, buf + pos, DTLS_FLIGHT2_CAP - pos, DTLS_HS_SERVER_KE, ske, sp);

  // 4. CertificateRequest (required by WebRTC)
  const uint8_t cert_req[] = {
    0x02, 0x01, 0x40,                   // cert types: rsa_sign(1), ecdsa_sign(64)
    0x00, 0x04, 0x04, 0x03, 0x04, 0x01, // sig_algs: ecdsa_sha256, rsa_sha256
    0x00, 0x00                          // empty CA list
  };
  pos += AppendPlainHandshake(dtls, buf + pos, DTLS_FLIGHT2_CAP - pos, DTLS_HS_CERT_REQ, cert_req, sizeof(cert_req));

  // 5. ServerHelloDone
  pos += AppendPlainHandshake(dtls, buf + pos, DTLS_FLIGHT2_CAP - pos, DTLS_HS_SERVER_DONE, NULL, 0);

  dtls->flight2_len = pos;
  dtls->last_flight2_ms = millis();
  dtls->state = DTLS_STATE_WAIT_CLIENT_FLIGHT3;
  Serial.printf("[DTLS] Sending Flight 2 (%u bytes, EMS=%d)\n", (unsigned)pos, (int)dtls->use_ems);
  return dtls->send_fn(dtls->flight2_buf, dtls->flight2_len, dtls->send_ctx);
}

static bool DeriveKeys(WebRtcDtls *dtls) {
  uint8_t pre_master[32];
  if (!WebRtcEcdhP256Derive(dtls->ecdh_key, dtls->client_ecdh_pub, pre_master)) {
    Serial.println(F("[DTLS] ECDH derive failed"));
    return false;
  }

  if (dtls->use_ems) {
    uint8_t sess_hash[32];
    WebRtcSha256(dtls->transcript, dtls->transcript_len, sess_hash);
    if (!WebRtcTlsPrfSha256(pre_master, 32, "extended master secret", sess_hash, 32, dtls->master_secret, 48)) {
      return false;
    }
  } else {
    uint8_t rand_seed[64];
    memcpy(rand_seed, dtls->client_random, 32);
    memcpy(rand_seed + 32, dtls->server_random, 32);
    if (!WebRtcTlsPrfSha256(pre_master, 32, "master secret", rand_seed, 64, dtls->master_secret, 48)) {
      return false;
    }
  }

  // Key block: server_random || client_random
  uint8_t kb_seed[64];
  memcpy(kb_seed, dtls->server_random, 32);
  memcpy(kb_seed + 32, dtls->client_random, 32);
  uint8_t kb[40];
  if (!WebRtcTlsPrfSha256(dtls->master_secret, 48, "key expansion", kb_seed, 64, kb, sizeof(kb))) {
    return false;
  }
  memcpy(dtls->client_write_key, kb + 0, 16);
  memcpy(dtls->server_write_key, kb + 16, 16);
  memcpy(dtls->client_write_iv,  kb + 32, 4);
  memcpy(dtls->server_write_iv,  kb + 36, 4);

  // RFC 5764 SRTP keying material: client_random || server_random
  uint8_t srtp_seed[64];
  memcpy(srtp_seed, dtls->client_random, 32);
  memcpy(srtp_seed + 32, dtls->server_random, 32);
  uint8_t km[60];
  if (!WebRtcTlsPrfSha256(dtls->master_secret, 48, "EXTRACTOR-dtls_srtp", srtp_seed, 64, km, sizeof(km))) {
    return false;
  }
  memcpy(dtls->srtp_client_key,  km + 0,  16);
  memcpy(dtls->srtp_server_key,  km + 16, 16);
  memcpy(dtls->srtp_client_salt, km + 32, 14);
  memcpy(dtls->srtp_server_salt, km + 46, 14);
  return true;
}

static bool SendFlight4(WebRtcDtls *dtls) {
  // Compute server Finished verify_data
  uint8_t hash[32];
  WebRtcSha256(dtls->transcript, dtls->transcript_len, hash);
  uint8_t verify_data[12];
  if (!WebRtcTlsPrfSha256(dtls->master_secret, 48, "server finished", hash, 32, verify_data, 12)) {
    return false;
  }

  // Plaintext Finished handshake message (24 bytes)
  uint8_t fin_hs[24];
  fin_hs[0] = DTLS_HS_FINISHED;
  wr24(fin_hs + 1, 12);
  wr16(fin_hs + 4, dtls->send_msg_seq++);
  wr24(fin_hs + 6, 0);
  wr24(fin_hs + 9, 12);
  memcpy(fin_hs + 12, verify_data, 12);

  uint8_t pkt[128];
  size_t pos = 0;

  // 1. ChangeCipherSpec (epoch 0)
  WriteRecordHeader(pkt + pos, DTLS_CT_CCS, 0, dtls->send_seq_epoch0++, 1);
  pkt[pos + 13] = 0x01;
  pos += 14;

  // 2. Encrypted Finished (epoch 1)
  uint64_t seq = dtls->send_seq_epoch1++;
  uint16_t epoch = 1;
  uint8_t explicit_nonce[8];
  wr16(explicit_nonce, epoch);
  wr48(explicit_nonce + 2, seq);

  uint8_t nonce[12];
  memcpy(nonce, dtls->server_write_iv, 4);
  memcpy(nonce + 4, explicit_nonce, 8);

  uint8_t aad[13];
  memcpy(aad, explicit_nonce, 8);
  aad[8] = DTLS_CT_HANDSHAKE;
  aad[9] = 0xFE; aad[10] = 0xFD;
  wr16(aad + 11, sizeof(fin_hs));

  uint16_t enc_frag_len = 8 + sizeof(fin_hs) + 16;
  WriteRecordHeader(pkt + pos, DTLS_CT_HANDSHAKE, epoch, seq, enc_frag_len);
  memcpy(pkt + pos + 13, explicit_nonce, 8);
  if (!WebRtcAes128GcmEncrypt(dtls->server_write_key, nonce, aad, sizeof(aad),
                              fin_hs, sizeof(fin_hs), pkt + pos + 13 + 8)) {
    Serial.println(F("[DTLS] Finished encrypt failed"));
    return false;
  }
  pos += 13 + enc_frag_len;

  memcpy(dtls->flight4_buf, pkt, pos);
  dtls->flight4_len = pos;
  Serial.println(F("[DTLS] Sending Flight 4 (CCS + Finished) -> ESTABLISHED!"));
  dtls->state = DTLS_STATE_ESTABLISHED;
  return dtls->send_fn(pkt, pos, dtls->send_ctx);
}

static void HandleHandshakeMsg(WebRtcDtls *dtls, const uint8_t *hs, size_t hs_len) {
  if (hs_len < 12) return;
  uint8_t type = hs[0];
  uint32_t body_len = rd24(hs + 1);
  const uint8_t *body = hs + 12;
  if (12 + body_len > hs_len) return;

  if (type == DTLS_HS_CLIENT_HELLO) {
    if (dtls->got_client_hello) {
      // Retransmitted ClientHello: re-send Flight 2
      if (dtls->state == DTLS_STATE_WAIT_CLIENT_FLIGHT3 && dtls->flight2_len > 0) {
        Serial.println(F("[DTLS] Retransmitted ClientHello -> resending Flight 2"));
        dtls->send_fn(dtls->flight2_buf, dtls->flight2_len, dtls->send_ctx);
      }
      return;
    }
    if (body_len < 38) return;
    memcpy(dtls->client_random, body + 2, 32);
    size_t p = 34;
    uint8_t sid_len = body[p++]; p += sid_len;
    if (p >= body_len) return;
    uint8_t cookie_len = body[p++]; p += cookie_len;
    if (p + 2 > body_len) return;
    uint16_t cs_len = rd16(body + p); p += 2 + cs_len;
    if (p >= body_len) return;
    uint8_t comp_len = body[p++]; p += comp_len;

    dtls->use_ems = false;
    bool has_srtp = false;
    if (p + 2 <= body_len) {
      uint16_t ext_total = rd16(body + p); p += 2;
      size_t ext_end = p + ext_total;
      if (ext_end > body_len) ext_end = body_len;
      while (p + 4 <= ext_end) {
        uint16_t et = rd16(body + p);
        uint16_t el = rd16(body + p + 2);
        p += 4;
        if (p + el > ext_end) break;
        if (et == 0x0017) dtls->use_ems = true;
        if (et == 0x000E) has_srtp = true;
        p += el;
      }
    }
    Serial.printf("[DTLS] ClientHello received (EMS=%d, use_srtp=%d)\n", (int)dtls->use_ems, (int)has_srtp);
    dtls->got_client_hello = true;
    dtls->next_recv_msg_seq = 1;
    dtls->transcript_len = 0;
    TranscriptAppend(dtls, hs, 12 + body_len);
    SendFlight2(dtls);
  } else if (type == DTLS_HS_CERTIFICATE && dtls->state == DTLS_STATE_WAIT_CLIENT_FLIGHT3) {
    if (!dtls->got_client_cert) {
      dtls->got_client_cert = true;
      dtls->next_recv_msg_seq++;
      Serial.printf("[DTLS] Client Certificate (%u B)\n", (unsigned)body_len);
      TranscriptAppend(dtls, hs, 12 + body_len);
    }
  } else if (type == DTLS_HS_CLIENT_KE && dtls->state == DTLS_STATE_WAIT_CLIENT_FLIGHT3) {
    if (!dtls->got_client_cke && body_len >= 66 && body[0] == 65) {
      dtls->got_client_cke = true;
      dtls->next_recv_msg_seq++;
      memcpy(dtls->client_ecdh_pub, body + 1, 65);
      TranscriptAppend(dtls, hs, 12 + body_len);
      Serial.println(F("[DTLS] ClientKeyExchange received -> deriving keys"));
      if (!DeriveKeys(dtls)) {
        dtls->state = DTLS_STATE_FAILED;
      }
    }
  } else if (type == DTLS_HS_CERT_VERIFY && dtls->state == DTLS_STATE_WAIT_CLIENT_FLIGHT3) {
    if (!dtls->got_client_cv) {
      dtls->got_client_cv = true;
      dtls->next_recv_msg_seq++;
      Serial.printf("[DTLS] Client CertificateVerify (%u B)\n", (unsigned)body_len);
      TranscriptAppend(dtls, hs, 12 + body_len);
    }
  } else if (type == DTLS_HS_FINISHED) {
    if (dtls->state == DTLS_STATE_ESTABLISHED && dtls->flight4_len > 0) {
      Serial.println(F("[DTLS] Duplicate Client Finished -> resending Flight 4"));
      dtls->send_fn(dtls->flight4_buf, dtls->flight4_len, dtls->send_ctx);
      return;
    }
    if (dtls->state != DTLS_STATE_WAIT_CLIENT_FLIGHT3 || body_len != 12) return;
    uint8_t hash[32];
    WebRtcSha256(dtls->transcript, dtls->transcript_len, hash);
    uint8_t expected[12];
    WebRtcTlsPrfSha256(dtls->master_secret, 48, "client finished", hash, 32, expected, 12);
    if (memcmp(expected, body, 12) != 0) {
      Serial.println(F("[DTLS] Client Finished verify_data mismatch!"));
      dtls->state = DTLS_STATE_FAILED;
      return;
    }
    Serial.println(F("[DTLS] Client Finished VERIFIED!"));
    dtls->got_client_finished = true;
    dtls->next_recv_msg_seq++;
    TranscriptAppend(dtls, hs, 12 + body_len);
    SendFlight4(dtls);
  }
}

void WebRtcDtlsOnPacket(WebRtcDtls *dtls, const uint8_t *data, size_t len) {
  if (dtls->state == DTLS_STATE_IDLE || dtls->state == DTLS_STATE_FAILED) return;

  size_t off = 0;
  while (off + 13 <= len) {
    uint8_t ct = data[off];
    uint16_t epoch = rd16(data + off + 3);
    uint16_t flen = rd16(data + off + 11);
    if (off + 13 + flen > len) break;

    const uint8_t *frag = data + off + 13;
    if (ct == DTLS_CT_CCS) {
      dtls->got_client_ccs = true;
      Serial.println(F("[DTLS] Client ChangeCipherSpec"));
    } else if (ct == DTLS_CT_ALERT) {
      if (epoch == 0 && flen >= 2) {
        Serial.printf("[DTLS] Alert level=%u desc=%u (epoch=0)\n", frag[0], frag[1]);
        if (frag[0] == 2 || frag[1] == 0) dtls->peer_closed = true;
      } else if (epoch == 1 && flen >= 8 + 2 + 16) {
        // Encrypted close_notify or fatal alert from peer closing the stream
        uint8_t nonce[12];
        memcpy(nonce, dtls->client_write_iv, 4);
        memcpy(nonce + 4, frag, 8);
        size_t ct_len = flen - 8;
        size_t pt_len = ct_len - 16;
        uint8_t aad[13];
        memcpy(aad, data + off + 3, 8);
        aad[8] = ct;
        aad[9] = data[off + 1]; aad[10] = data[off + 2];
        wr16(aad + 11, (uint16_t)pt_len);
        uint8_t pt[32];
        if (pt_len >= 2 && pt_len <= sizeof(pt) &&
            WebRtcAes128GcmDecrypt(dtls->client_write_key, nonce, aad, sizeof(aad), frag + 8, ct_len, pt)) {
          Serial.printf("[DTLS] Encrypted Alert level=%u desc=%u -> closing session\n", pt[0], pt[1]);
          if (pt[0] == 2 || pt[1] == 0) dtls->peer_closed = true;
        }
      }
    } else if (ct == DTLS_CT_HANDSHAKE) {
      if (epoch == 0) {
        // Loop over ALL handshake fragments packed inside this DTLS record!
        size_t fpos = 0;
        while (fpos + 12 <= flen) {
          const uint8_t *hfrag = frag + fpos;
          uint8_t htype = hfrag[0];
          uint32_t mlen = rd24(hfrag + 1);
          uint16_t mseq = rd16(hfrag + 4);
          uint32_t foff = rd24(hfrag + 6);
          uint32_t sublen = rd24(hfrag + 9);
          if (fpos + 12 + sublen > flen) break;
          fpos += 12 + sublen;

          // Retransmitted ClientHello (mseq == 0) is always allowed so we can resend Flight 2
          if (htype == DTLS_HS_CLIENT_HELLO && mseq == 0 && foff == 0 && sublen == mlen) {
            HandleHandshakeMsg(dtls, hfrag, 12 + mlen);
            continue;
          }

          // Enforce strict handshake message_seq ordering so out-of-order packets never poison transcript!
          if (mseq != dtls->next_recv_msg_seq) {
            continue;
          }

          if (foff == 0 && sublen == mlen) {
            HandleHandshakeMsg(dtls, hfrag, 12 + mlen);
          } else if (mlen <= DTLS_REASM_CAP - 12 && foff + sublen <= mlen) {
            // Strictly contiguous fragment reassembly (prevents holes if frag 2 arrives before frag 1)
            if (dtls->reasm_seq != mseq || dtls->reasm_total_len != mlen) {
              dtls->reasm_seq = mseq;
              dtls->reasm_total_len = mlen;
              dtls->reasm_received = 0;
              dtls->reasm_type = htype;
              dtls->reasm_buf[0] = htype;
              wr24(dtls->reasm_buf + 1, mlen);
              wr16(dtls->reasm_buf + 4, mseq);
              wr24(dtls->reasm_buf + 6, 0);
              wr24(dtls->reasm_buf + 9, mlen);
            }
            if (foff <= dtls->reasm_received) {
              memcpy(dtls->reasm_buf + 12 + foff, hfrag + 12, sublen);
              if (foff + sublen > dtls->reasm_received) {
                dtls->reasm_received = foff + sublen;
              }
              if (dtls->reasm_received >= mlen) {
                dtls->reasm_total_len = 0;
                HandleHandshakeMsg(dtls, dtls->reasm_buf, 12 + mlen);
              }
            }
          }
        }
      } else if (epoch == 1 && dtls->got_client_ccs && dtls->got_client_cke && flen >= 8 + 16) {
        // Decrypt epoch 1 Finished
        uint8_t nonce[12];
        memcpy(nonce, dtls->client_write_iv, 4);
        memcpy(nonce + 4, frag, 8);  // explicit nonce
        size_t ct_len = flen - 8;
        size_t pt_len = ct_len - 16;
        uint8_t aad[13];
        memcpy(aad, data + off + 3, 8); // epoch(2) || seq(6)
        aad[8] = ct;
        aad[9] = data[off + 1]; aad[10] = data[off + 2];
        wr16(aad + 11, (uint16_t)pt_len);

        uint8_t pt[128];
        if (pt_len <= sizeof(pt) &&
            WebRtcAes128GcmDecrypt(dtls->client_write_key, nonce, aad, sizeof(aad), frag + 8, ct_len, pt)) {
          HandleHandshakeMsg(dtls, pt, pt_len);
        } else {
          Serial.println(F("[DTLS] Epoch 1 GCM decrypt failed"));
        }
      }
    }
    off += 13 + flen;
  }
}

void WebRtcDtlsTick(WebRtcDtls *dtls, uint32_t now_ms) {
  if (dtls->state == DTLS_STATE_WAIT_CLIENT_FLIGHT3 && dtls->flight2_len > 0) {
    if (now_ms - dtls->last_flight2_ms >= 800) {
      dtls->last_flight2_ms = now_ms;
      Serial.println(F("[DTLS] Retransmitting Flight 2"));
      dtls->send_fn(dtls->flight2_buf, dtls->flight2_len, dtls->send_ctx);
    }
  }
}
