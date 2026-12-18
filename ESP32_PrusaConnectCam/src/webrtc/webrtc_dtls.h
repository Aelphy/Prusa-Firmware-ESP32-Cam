#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "webrtc_crypto.h"

typedef bool (*WebRtcDtlsSendFn)(const uint8_t *data, size_t len, void *ctx);

enum WebRtcDtlsState {
  DTLS_STATE_IDLE = 0,
  DTLS_STATE_WAIT_CLIENT_HELLO,
  DTLS_STATE_WAIT_CLIENT_FLIGHT3,
  DTLS_STATE_ESTABLISHED,
  DTLS_STATE_FAILED
};

struct WebRtcDtls {
  WebRtcDtlsState state;
  const WebRtcIdentity *identity;
  WebRtcDtlsSendFn send_fn;
  void *send_ctx;

  uint8_t client_random[32];
  uint8_t server_random[32];
  bool use_ems;
  bool got_client_hello;
  bool got_client_cert;
  bool got_client_cke;
  bool got_client_cv;
  bool got_client_ccs;
  bool got_client_finished;

  psa_key_id_t ecdh_key;
  uint8_t server_ecdh_pub[65];
  uint8_t client_ecdh_pub[65];

  uint8_t master_secret[48];
  uint8_t client_write_key[16];
  uint8_t server_write_key[16];
  uint8_t client_write_iv[4];
  uint8_t server_write_iv[4];

  // Exported SRTP keys (SRTP_AES128_CM_HMAC_SHA1_80)
  uint8_t srtp_client_key[16];
  uint8_t srtp_server_key[16];
  uint8_t srtp_client_salt[14];
  uint8_t srtp_server_salt[14];

  // Running SHA-256 handshake transcript buffer (PSRAM-allocated)
  uint8_t *transcript;
  size_t transcript_len;
  size_t transcript_cap;

  // Fragment reassembly buffer for large client Certificate messages (PSRAM)
  uint8_t *reasm_buf;
  uint16_t reasm_seq;
  uint32_t reasm_total_len;
  uint32_t reasm_received;
  uint8_t reasm_type;

  // Cached Flight 2 & Flight 4 datagrams for retransmission
  uint8_t *flight2_buf;
  size_t flight2_len;
  uint32_t last_flight2_ms;
  uint8_t flight4_buf[128];
  size_t flight4_len;

  uint16_t send_msg_seq;
  uint16_t next_recv_msg_seq;
  uint64_t send_seq_epoch0;
  uint64_t send_seq_epoch1;
  bool peer_closed;
};

bool WebRtcDtlsInit(WebRtcDtls *dtls, const WebRtcIdentity *id, WebRtcDtlsSendFn send_fn, void *ctx);
void WebRtcDtlsFree(WebRtcDtls *dtls);
void WebRtcDtlsOnPacket(WebRtcDtls *dtls, const uint8_t *data, size_t len);
void WebRtcDtlsTick(WebRtcDtls *dtls, uint32_t now_ms);
