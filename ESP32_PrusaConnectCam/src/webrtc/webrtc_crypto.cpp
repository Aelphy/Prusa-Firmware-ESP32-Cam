#include "webrtc_crypto.h"

#include <string.h>
#include <stdio.h>
#include <esp_random.h>
#include <esp_rom_md5.h>

void WebRtcCryptoRandom(uint8_t *out, size_t len) {
  esp_fill_random(out, len);
}

void WebRtcMd5(const uint8_t *data, size_t len, uint8_t out16[16]) {
  md5_context_t ctx;
  esp_rom_md5_init(&ctx);
  if (len > 0 && data) {
    esp_rom_md5_update(&ctx, data, (uint32_t)len);
  }
  esp_rom_md5_final(out16, &ctx);
}

bool WebRtcSha256(const uint8_t *data, size_t len, uint8_t out32[32]) {
  size_t out_len = 0;
  return psa_hash_compute(PSA_ALG_SHA_256, data, len, out32, 32, &out_len) == PSA_SUCCESS && out_len == 32;
}

static bool WebRtcHmacGeneric(psa_algorithm_t hash_alg,
                              const uint8_t *key, size_t key_len,
                              const uint8_t *data, size_t data_len,
                              uint8_t *out, size_t out_size) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&attr, PSA_ALG_HMAC(hash_alg));

  psa_key_id_t kid = 0;
  if (psa_import_key(&attr, key, key_len, &kid) != PSA_SUCCESS) {
    return false;
  }
  size_t mac_len = 0;
  psa_status_t st = psa_mac_compute(kid, PSA_ALG_HMAC(hash_alg), data, data_len, out, out_size, &mac_len);
  psa_destroy_key(kid);
  return st == PSA_SUCCESS && mac_len == out_size;
}

bool WebRtcHmacSha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t out32[32]) {
  return WebRtcHmacGeneric(PSA_ALG_SHA_256, key, key_len, data, data_len, out32, 32);
}

bool WebRtcHmacSha1(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t out20[20]) {
  return WebRtcHmacGeneric(PSA_ALG_SHA_1, key, key_len, data, data_len, out20, 20);
}

bool WebRtcHmacSha1ImportKey(const uint8_t *key, size_t key_len, psa_key_id_t *out_kid) {
  if (!out_kid) return false;
  *out_kid = 0;
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_1));
  return psa_import_key(&attr, key, key_len, out_kid) == PSA_SUCCESS;
}

bool WebRtcHmacSha1WithKey(psa_key_id_t kid, const uint8_t *data, size_t data_len, uint8_t out20[20]) {
  if (kid == 0) return false;
  size_t mac_len = 0;
  return psa_mac_compute(kid, PSA_ALG_HMAC(PSA_ALG_SHA_1), data, data_len, out20, 20, &mac_len) == PSA_SUCCESS && mac_len == 20;
}

void WebRtcDestroyKey(psa_key_id_t *kid) {
  if (kid && *kid != 0) {
    psa_destroy_key(*kid);
    *kid = 0;
  }
}

bool WebRtcTlsPrfSha256(const uint8_t *secret, size_t secret_len,
                        const char *label,
                        const uint8_t *seed, size_t seed_len,
                        uint8_t *out, size_t out_len) {
  size_t label_len = strlen(label);
  size_t lseed_len = label_len + seed_len;
  if (lseed_len > 256) {
    return false;
  }
  uint8_t lseed[256];
  memcpy(lseed, label, label_len);
  memcpy(lseed + label_len, seed, seed_len);

  uint8_t a[32];
  if (!WebRtcHmacSha256(secret, secret_len, lseed, lseed_len, a)) {
    return false;
  }

  uint8_t buf[32 + 256];
  size_t pos = 0;
  while (pos < out_len) {
    memcpy(buf, a, 32);
    memcpy(buf + 32, lseed, lseed_len);
    uint8_t block[32];
    if (!WebRtcHmacSha256(secret, secret_len, buf, 32 + lseed_len, block)) {
      return false;
    }
    size_t copy = (out_len - pos < 32) ? (out_len - pos) : 32;
    memcpy(out + pos, block, copy);
    pos += copy;

    if (pos < out_len) {
      uint8_t next_a[32];
      if (!WebRtcHmacSha256(secret, secret_len, a, 32, next_a)) {
        return false;
      }
      memcpy(a, next_a, 32);
    }
  }
  return true;
}

bool WebRtcAes128GcmEncrypt(const uint8_t key[16], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *pt, size_t pt_len,
                            uint8_t *ct_and_tag) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, 128);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
  psa_set_key_algorithm(&attr, PSA_ALG_GCM);

  psa_key_id_t kid = 0;
  if (psa_import_key(&attr, key, 16, &kid) != PSA_SUCCESS) {
    return false;
  }
  size_t out_len = 0;
  psa_status_t st = psa_aead_encrypt(kid, PSA_ALG_GCM, nonce, 12,
                                     aad, aad_len, pt, pt_len,
                                     ct_and_tag, pt_len + 16, &out_len);
  psa_destroy_key(kid);
  return st == PSA_SUCCESS && out_len == pt_len + 16;
}

bool WebRtcAes128GcmDecrypt(const uint8_t key[16], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *ct_and_tag, size_t ct_and_tag_len,
                            uint8_t *pt_out) {
  if (ct_and_tag_len < 16) {
    return false;
  }
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, 128);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
  psa_set_key_algorithm(&attr, PSA_ALG_GCM);

  psa_key_id_t kid = 0;
  if (psa_import_key(&attr, key, 16, &kid) != PSA_SUCCESS) {
    return false;
  }
  size_t out_len = 0;
  psa_status_t st = psa_aead_decrypt(kid, PSA_ALG_GCM, nonce, 12,
                                     aad, aad_len, ct_and_tag, ct_and_tag_len,
                                     pt_out, ct_and_tag_len - 16, &out_len);
  psa_destroy_key(kid);
  return st == PSA_SUCCESS && out_len == ct_and_tag_len - 16;
}

bool WebRtcAes128Ecb(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, 128);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
  psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);

  psa_key_id_t kid = 0;
  if (psa_import_key(&attr, key, 16, &kid) != PSA_SUCCESS) {
    return false;
  }
  psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
  size_t len1 = 0, len2 = 0;
  bool ok = (psa_cipher_encrypt_setup(&op, kid, PSA_ALG_ECB_NO_PADDING) == PSA_SUCCESS) &&
            (psa_cipher_update(&op, in, 16, out, 16, &len1) == PSA_SUCCESS) &&
            (psa_cipher_finish(&op, out + len1, 16 - len1, &len2) == PSA_SUCCESS) &&
            (len1 + len2 == 16);
  psa_cipher_abort(&op);
  psa_destroy_key(kid);
  return ok;
}

bool WebRtcAes128CtrImportKey(const uint8_t key[16], psa_key_id_t *out_kid) {
  if (!out_kid) return false;
  *out_kid = 0;
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, 128);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
  psa_set_key_algorithm(&attr, PSA_ALG_CTR);
  return psa_import_key(&attr, key, 16, out_kid) == PSA_SUCCESS;
}

bool WebRtcAes128CtrWithKey(psa_key_id_t kid, const uint8_t iv[16],
                            const uint8_t *in, size_t len, uint8_t *out) {
  if (len == 0) return true;
  if (kid == 0) return false;
  psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
  size_t len1 = 0, len2 = 0;
  bool ok = (psa_cipher_encrypt_setup(&op, kid, PSA_ALG_CTR) == PSA_SUCCESS) &&
            (psa_cipher_set_iv(&op, iv, 16) == PSA_SUCCESS) &&
            (psa_cipher_update(&op, in, len, out, len, &len1) == PSA_SUCCESS) &&
            (psa_cipher_finish(&op, out + len1, len - len1, &len2) == PSA_SUCCESS) &&
            (len1 + len2 == len);
  psa_cipher_abort(&op);
  return ok;
}

bool WebRtcAes128Ctr(const uint8_t key[16], const uint8_t iv[16],
                     const uint8_t *in, size_t len, uint8_t *out) {
  if (len == 0) return true;
  psa_key_id_t kid = 0;
  if (!WebRtcAes128CtrImportKey(key, &kid)) return false;
  bool ok = WebRtcAes128CtrWithKey(kid, iv, in, len, out);
  WebRtcDestroyKey(&kid);
  return ok;
}

bool WebRtcEcdhP256Keygen(psa_key_id_t *key_id, uint8_t pub65[65]) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attr, 256);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
  psa_set_key_algorithm(&attr, PSA_ALG_ECDH);

  if (psa_generate_key(&attr, key_id) != PSA_SUCCESS) {
    return false;
  }
  size_t pub_len = 0;
  if (psa_export_public_key(*key_id, pub65, 65, &pub_len) != PSA_SUCCESS || pub_len != 65) {
    psa_destroy_key(*key_id);
    *key_id = 0;
    return false;
  }
  return true;
}

bool WebRtcEcdhP256Derive(psa_key_id_t priv_key, const uint8_t peer_pub65[65], uint8_t shared32[32]) {
  size_t out_len = 0;
  return psa_raw_key_agreement(PSA_ALG_ECDH, priv_key, peer_pub65, 65, shared32, 32, &out_len) == PSA_SUCCESS && out_len == 32;
}

// Convert 64-byte raw (r || s) P-256 ECDSA signature to ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }
static size_t EcdsaRawToDer(const uint8_t raw64[64], uint8_t *der) {
  const uint8_t *r = raw64;
  size_t r_len = 32;
  while (r_len > 1 && r[0] == 0) { r++; r_len--; }
  bool r_pad = (r[0] & 0x80) != 0;

  const uint8_t *s = raw64 + 32;
  size_t s_len = 32;
  while (s_len > 1 && s[0] == 0) { s++; s_len--; }
  bool s_pad = (s[0] & 0x80) != 0;

  size_t r_total = r_len + (r_pad ? 1 : 0);
  size_t s_total = s_len + (s_pad ? 1 : 0);
  size_t seq_len = 2 + r_total + 2 + s_total;

  size_t p = 0;
  der[p++] = 0x30;
  der[p++] = (uint8_t)seq_len;
  der[p++] = 0x02;
  der[p++] = (uint8_t)r_total;
  if (r_pad) der[p++] = 0x00;
  memcpy(der + p, r, r_len);
  p += r_len;
  der[p++] = 0x02;
  der[p++] = (uint8_t)s_total;
  if (s_pad) der[p++] = 0x00;
  memcpy(der + p, s, s_len);
  p += s_len;
  return p;
}

bool WebRtcEcdsaSignDer(psa_key_id_t sign_key, const uint8_t *msg, size_t msg_len,
                        uint8_t *der_sig, size_t *der_sig_len) {
  uint8_t raw64[64];
  size_t raw_len = 0;
  if (psa_sign_message(sign_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), msg, msg_len,
                       raw64, sizeof(raw64), &raw_len) != PSA_SUCCESS || raw_len != 64) {
    return false;
  }
  *der_sig_len = EcdsaRawToDer(raw64, der_sig);
  return true;
}

// Helper to write ASN.1 DER tag + length
static size_t DerWriteTagLen(uint8_t *dst, uint8_t tag, size_t len) {
  size_t p = 0;
  dst[p++] = tag;
  if (len < 128) {
    dst[p++] = (uint8_t)len;
  } else if (len < 256) {
    dst[p++] = 0x81;
    dst[p++] = (uint8_t)len;
  } else {
    dst[p++] = 0x82;
    dst[p++] = (uint8_t)(len >> 8);
    dst[p++] = (uint8_t)(len & 0xFF);
  }
  return p;
}

bool WebRtcCryptoInit(WebRtcIdentity *id) {
  if (id->initialized) {
    return true;
  }
  memset(id, 0, sizeof(*id));
  if (psa_crypto_init() != PSA_SUCCESS) {
    return false;
  }

  // Generate ECDSA P-256 signing keypair
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attr, 256);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE);
  psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

  if (psa_generate_key(&attr, &id->sign_key) != PSA_SUCCESS) {
    return false;
  }

  uint8_t pub65[65];
  size_t pub_len = 0;
  if (psa_export_public_key(id->sign_key, pub65, sizeof(pub65), &pub_len) != PSA_SUCCESS || pub_len != 65) {
    return false;
  }

  // Build TBSCertificate content
  uint8_t tbs_body[320];
  size_t p = 0;

  // [0] EXPLICIT Version v3 (2)
  const uint8_t ver_v3[] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
  memcpy(tbs_body + p, ver_v3, sizeof(ver_v3)); p += sizeof(ver_v3);

  // SerialNumber: positive 8-byte integer
  uint8_t serial[8];
  WebRtcCryptoRandom(serial, 8);
  serial[0] = (serial[0] & 0x7F) | 0x01;
  tbs_body[p++] = 0x02;
  tbs_body[p++] = 8;
  memcpy(tbs_body + p, serial, 8); p += 8;

  // Signature AlgorithmIdentifier: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
  const uint8_t alg_ecdsa_sha256[] = {
    0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02
  };
  memcpy(tbs_body + p, alg_ecdsa_sha256, sizeof(alg_ecdsa_sha256)); p += sizeof(alg_ecdsa_sha256);

  // Issuer & Subject: CN=PrusaESP32Cam (13 chars)
  const uint8_t name_cn[] = {
    0x30, 0x18,
      0x31, 0x16,
        0x30, 0x14,
          0x06, 0x03, 0x55, 0x04, 0x03,
          0x0C, 0x0D, 'P','r','u','s','a','E','S','P','3','2','C','a','m'
  };
  memcpy(tbs_body + p, name_cn, sizeof(name_cn)); p += sizeof(name_cn);

  // Validity: 2025-01-01 to 2035-01-01 UTC
  const uint8_t validity[] = {
    0x30, 0x1E,
      0x17, 0x0D, '2','5','0','1','0','1','0','0','0','0','0','0','Z',
      0x17, 0x0D, '3','5','0','1','0','1','0','0','0','0','0','0','Z'
  };
  memcpy(tbs_body + p, validity, sizeof(validity)); p += sizeof(validity);

  // Subject = Issuer
  memcpy(tbs_body + p, name_cn, sizeof(name_cn)); p += sizeof(name_cn);

  // SubjectPublicKeyInfo: id-ecPublicKey + prime256v1 + BIT STRING (0x00 || pub65)
  const uint8_t spki_hdr[] = {
    0x30, 0x59,
      0x30, 0x13,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
      0x03, 0x42, 0x00
  };
  memcpy(tbs_body + p, spki_hdr, sizeof(spki_hdr)); p += sizeof(spki_hdr);
  memcpy(tbs_body + p, pub65, 65); p += 65;

  // Wrap TBSCertificate in SEQUENCE
  uint8_t tbs_der[340];
  size_t tbs_hdr_len = DerWriteTagLen(tbs_der, 0x30, p);
  memcpy(tbs_der + tbs_hdr_len, tbs_body, p);
  size_t tbs_total = tbs_hdr_len + p;

  // Sign TBSCertificate
  uint8_t sig_der[80];
  size_t sig_der_len = 0;
  if (!WebRtcEcdsaSignDer(id->sign_key, tbs_der, tbs_total, sig_der, &sig_der_len)) {
    return false;
  }

  // Wrap full Certificate: SEQUENCE { tbs, alg, BIT STRING(0x00 || sig_der) }
  size_t bitstr_len = 1 + sig_der_len;
  uint8_t bitstr_hdr[4];
  size_t bitstr_hdr_len = DerWriteTagLen(bitstr_hdr, 0x03, bitstr_len);

  size_t cert_body_len = tbs_total + sizeof(alg_ecdsa_sha256) + bitstr_hdr_len + bitstr_len;
  size_t cert_hdr_len = DerWriteTagLen(id->cert_der, 0x30, cert_body_len);
  if (cert_hdr_len + cert_body_len > WEBRTC_CERT_MAX_LEN) {
    return false;
  }

  size_t q = cert_hdr_len;
  memcpy(id->cert_der + q, tbs_der, tbs_total); q += tbs_total;
  memcpy(id->cert_der + q, alg_ecdsa_sha256, sizeof(alg_ecdsa_sha256)); q += sizeof(alg_ecdsa_sha256);
  memcpy(id->cert_der + q, bitstr_hdr, bitstr_hdr_len); q += bitstr_hdr_len;
  id->cert_der[q++] = 0x00;
  memcpy(id->cert_der + q, sig_der, sig_der_len); q += sig_der_len;
  id->cert_der_len = q;

  // Compute SHA-256 fingerprint
  if (!WebRtcSha256(id->cert_der, id->cert_der_len, id->cert_sha256)) {
    return false;
  }
  for (int i = 0; i < 32; i++) {
    snprintf(id->fingerprint_str + i * 3, 4, (i < 31) ? "%02X:" : "%02X", id->cert_sha256[i]);
  }

  id->initialized = true;
  return true;
}

uint32_t WebRtcCrc32(const uint8_t *data, size_t len) {
  uint32_t crc = 0xFFFFFFFFUL;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int b = 0; b < 8; b++) {
      crc = (crc & 1) ? ((crc >> 1) ^ 0xEDB88320UL) : (crc >> 1);
    }
  }
  return crc ^ 0xFFFFFFFFUL;
}
