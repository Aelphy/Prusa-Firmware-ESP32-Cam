#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <psa/crypto.h>

#define WEBRTC_CERT_MAX_LEN         512
#define WEBRTC_FINGERPRINT_STR_LEN  96  // "AA:BB:..." (32*3 = 96 incl. NUL)

struct WebRtcIdentity {
  bool initialized;
  psa_key_id_t sign_key;
  uint8_t cert_der[WEBRTC_CERT_MAX_LEN];
  size_t cert_der_len;
  uint8_t cert_sha256[32];
  char fingerprint_str[WEBRTC_FINGERPRINT_STR_LEN];
};

bool WebRtcCryptoInit(WebRtcIdentity *id);
void WebRtcCryptoRandom(uint8_t *out, size_t len);

bool WebRtcSha256(const uint8_t *data, size_t len, uint8_t out32[32]);
void WebRtcMd5(const uint8_t *data, size_t len, uint8_t out16[16]);
bool WebRtcHmacSha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t out32[32]);
bool WebRtcHmacSha1(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t out20[20]);
bool WebRtcHmacSha1ImportKey(const uint8_t *key, size_t key_len, psa_key_id_t *out_kid);
bool WebRtcHmacSha1WithKey(psa_key_id_t kid, const uint8_t *data, size_t data_len, uint8_t out20[20]);
void WebRtcDestroyKey(psa_key_id_t *kid);

bool WebRtcTlsPrfSha256(const uint8_t *secret, size_t secret_len,
                        const char *label,
                        const uint8_t *seed, size_t seed_len,
                        uint8_t *out, size_t out_len);

bool WebRtcAes128GcmEncrypt(const uint8_t key[16], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *pt, size_t pt_len,
                            uint8_t *ct_and_tag);

bool WebRtcAes128GcmDecrypt(const uint8_t key[16], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *ct_and_tag, size_t ct_and_tag_len,
                            uint8_t *pt_out);

bool WebRtcAes128Ecb(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
bool WebRtcAes128Ctr(const uint8_t key[16], const uint8_t iv[16],
                     const uint8_t *in, size_t len, uint8_t *out);
bool WebRtcAes128CtrImportKey(const uint8_t key[16], psa_key_id_t *out_kid);
bool WebRtcAes128CtrWithKey(psa_key_id_t kid, const uint8_t iv[16],
                            const uint8_t *in, size_t len, uint8_t *out);

bool WebRtcEcdhP256Keygen(psa_key_id_t *key_id, uint8_t pub65[65]);
bool WebRtcEcdhP256Derive(psa_key_id_t priv_key, const uint8_t peer_pub65[65], uint8_t shared32[32]);
bool WebRtcEcdsaSignDer(psa_key_id_t sign_key, const uint8_t *msg, size_t msg_len,
                        uint8_t *der_sig, size_t *der_sig_len);

uint32_t WebRtcCrc32(const uint8_t *data, size_t len);
