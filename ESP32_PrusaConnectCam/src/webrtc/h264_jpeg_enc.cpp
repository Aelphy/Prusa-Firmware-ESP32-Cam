#include "h264_jpeg_enc.h"

#include <string.h>
#include <stdlib.h>
#include <esp_heap_caps.h>

// ============================================================================
// JPEG Standard Tables & Fast 9-Bit LUT Huffman Bitstream Parser
// ============================================================================

static const uint8_t kJpegZigZag[64] = {
   0,  1,  8, 16,  9,  2,  3, 10,
  17, 24, 32, 25, 18, 11,  4,  5,
  12, 19, 26, 33, 40, 48, 41, 34,
  27, 20, 13,  6,  7, 14, 21, 28,
  35, 42, 49, 56, 57, 50, 43, 36,
  29, 22, 15, 23, 30, 37, 44, 51,
  58, 59, 52, 45, 38, 31, 39, 46,
  53, 60, 61, 54, 47, 55, 62, 63
};

// ITU-T T.81 Annex K fallback standard Huffman tables (if sensor omits DHT)
static const uint8_t kStdDcLumaBits[17] = { 0,0,1,5,1,1,1,1,1,0,0,0,0,0,0,0,0 };
static const uint8_t kStdDcLumaVal[12]  = { 0,1,2,3,4,5,6,7,8,9,10,11 };
static const uint8_t kStdDcChromaBits[17] = { 0,0,3,1,1,1,1,1,1,1,1,0,0,0,0,0,0 };
static const uint8_t kStdDcChromaVal[12]  = { 0,1,2,3,4,5,6,7,8,9,10,11 };
static const uint8_t kStdAcLumaBits[17] = { 0,0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,0x7d };
static const uint8_t kStdAcLumaVal[162] = {
  0x01,0x02,0x03,0x00,0x04,0x11,0x05,0x12,0x21,0x31,0x41,0x06,0x13,0x51,0x61,0x07,
  0x22,0x71,0x14,0x32,0x81,0x91,0xa1,0x08,0x23,0x42,0xb1,0xc1,0x15,0x52,0xd1,0xf0,
  0x24,0x33,0x62,0x72,0x82,0x09,0x0a,0x16,0x17,0x18,0x19,0x1a,0x25,0x26,0x27,0x28,
  0x29,0x2a,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,0x49,
  0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,0x69,
  0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x83,0x84,0x85,0x86,0x87,0x88,0x89,
  0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
  0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,0xc4,0xc5,
  0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xe1,0xe2,
  0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
  0xf9,0xfa
};
static const uint8_t kStdAcChromaBits[17] = { 0,0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,0x77 };
static const uint8_t kStdAcChromaVal[162] = {
  0x00,0x01,0x02,0x03,0x11,0x04,0x05,0x21,0x31,0x06,0x12,0x41,0x51,0x07,0x61,0x71,
  0x13,0x22,0x32,0x81,0x08,0x14,0x42,0x91,0xa1,0xb1,0xc1,0x09,0x23,0x33,0x52,0xf0,
  0x15,0x62,0x72,0xd1,0x0a,0x16,0x24,0x34,0xe1,0x25,0xf1,0x17,0x18,0x19,0x1a,0x26,
  0x27,0x28,0x29,0x2a,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,
  0x49,0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,
  0x69,0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x82,0x83,0x84,0x85,0x86,0x87,
  0x88,0x89,0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,
  0xa6,0xa7,0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,
  0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,
  0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
  0xf9,0xfa
};

struct JpegHuffLut {
  uint16_t lut9[512];       // (len << 8) | sym for len <= 9
  uint16_t skip_lut9[512];  // AC fast-skip LUT: ((len + sz) << 8) | delta_k (64 on EOB, 16 on ZRL)
  int32_t  maxcode[18];
  int32_t  valoffset[18];
  uint8_t  huffval[256];
};

struct JpegParseCtx {
  uint16_t    qtab[4][64];
  JpegHuffLut huff[4];    // 0: DC0, 1: DC1, 2: AC0, 3: AC1
  bool        has_huff[4];
  uint16_t    width;
  uint16_t    height;
  uint16_t    restart_interval;
  bool        is_420;     // false = YUV422 (2x1), true = YUV420 (2x2)
  uint8_t     comp_id[3];
  uint8_t     comp_qt[3];
  uint8_t     comp_dc[3];
  uint8_t     comp_ac[3];
  const uint8_t *scan_ptr;
  const uint8_t *scan_end;
};

struct JpegBitReader {
  const uint8_t *ptr;
  const uint8_t *end;
  uint64_t       bit_buf;
  int            bit_cnt;
  bool           marker_hit;
};

static void BuildHuffLut(JpegHuffLut *h, const uint8_t bits1_16[17], const uint8_t *vals, int total_vals) {
  memset(h->lut9, 0, sizeof(h->lut9));
  memset(h->skip_lut9, 0, sizeof(h->skip_lut9));
  if (total_vals > 256) total_vals = 256;
  memcpy(h->huffval, vals, total_vals);

  int p = 0;
  uint32_t code = 0;
  for (int l = 1; l <= 16; l++) {
    int cnt = bits1_16[l];
    if (cnt == 0) {
      h->maxcode[l] = -1;
      h->valoffset[l] = 0;
    } else {
      h->valoffset[l] = p - (int32_t)code;
      for (int i = 0; i < cnt && p < total_vals; i++) {
        uint8_t sym = h->huffval[p++];
        if (l <= 9) {
          uint32_t prefix = code << (9 - l);
          uint32_t fill = 1U << (9 - l);
          uint16_t entry = (uint16_t)((l << 8) | sym);
          int r = sym >> 4;
          int sz = sym & 0x0F;
          uint16_t sk_entry = 0;
          if (sz == 0) {
            sk_entry = (uint16_t)((l << 8) | ((r == 15) ? 16U : 64U));
          } else if (l + sz <= 24) {
            sk_entry = (uint16_t)(((l + sz) << 8) | (uint16_t)(r + 1));
          }
          for (uint32_t f = 0; f < fill; f++) {
            h->lut9[prefix | f] = entry;
            h->skip_lut9[prefix | f] = sk_entry;
          }
        }
        code++;
      }
      h->maxcode[l] = (int32_t)(code - 1);
    }
    code <<= 1;
  }
  h->maxcode[17] = 0x7FFFFFFF;
}

static bool ParseJpegHeaders(const uint8_t *buf, size_t len, JpegParseCtx *ctx) {
  if (!buf || len < 64) return false;
  memset(ctx, 0, sizeof(*ctx));

  // Locate SOI (0xFF 0xD8)
  size_t pos = 0;
  bool found_soi = false;
  while (pos + 1 < len) {
    if (buf[pos] == 0xFF && buf[pos + 1] == 0xD8) {
      pos += 2;
      found_soi = true;
      break;
    }
    pos++;
  }
  if (!found_soi) return false;

  bool got_sof = false, got_sos = false;
  while (pos + 1 < len) {
    if (buf[pos] != 0xFF) { pos++; continue; }
    while (pos + 1 < len && buf[pos + 1] == 0xFF) pos++;
    if (pos + 1 >= len) break;
    uint8_t m = buf[pos + 1];
    pos += 2;
    if (m == 0xD8 || m == 0x00 || (m >= 0xD0 && m <= 0xD7)) continue;
    if (m == 0xD9) break;
    if (pos + 2 > len) return false;
    uint16_t seg_len = ((uint16_t)buf[pos] << 8) | buf[pos + 1];
    if (seg_len < 2 || pos + seg_len > len) return false;
    const uint8_t *seg = buf + pos + 2;
    size_t pay_len = seg_len - 2;

    if (m == 0xDB) {  // DQT
      size_t off = 0;
      while (off < pay_len) {
        uint8_t pq_tq = seg[off++];
        uint8_t pq = pq_tq >> 4;
        uint8_t tq = pq_tq & 0x0F;
        if (tq >= 4) return false;
        if (pq == 0) {
          if (off + 64 > pay_len) return false;
          for (int k = 0; k < 64; k++) ctx->qtab[tq][k] = seg[off + k];
          off += 64;
        } else {
          if (off + 128 > pay_len) return false;
          for (int k = 0; k < 64; k++) ctx->qtab[tq][k] = ((uint16_t)seg[off + 2*k] << 8) | seg[off + 2*k + 1];
          off += 128;
        }
      }
    } else if (m == 0xC4) {  // DHT
      size_t off = 0;
      while (off + 17 <= pay_len) {
        uint8_t tc_th = seg[off++];
        uint8_t tc = (tc_th >> 4) & 1;
        uint8_t th = tc_th & 1;
        uint8_t bits[17];
        bits[0] = 0;
        int total = 0;
        for (int l = 1; l <= 16; l++) {
          bits[l] = seg[off++];
          total += bits[l];
        }
        if (off + (size_t)total > pay_len || total > 256) return false;
        int hidx = tc * 2 + th;
        BuildHuffLut(&ctx->huff[hidx], bits, seg + off, total);
        ctx->has_huff[hidx] = true;
        off += (size_t)total;
      }
    } else if (m == 0xDD) {  // DRI
      if (pay_len >= 2) {
        ctx->restart_interval = ((uint16_t)seg[0] << 8) | seg[1];
      }
    } else if (m == 0xC0) {  // SOF0 (Baseline DCT)
      if (pay_len < 15 || seg[0] != 8 || seg[5] != 3) return false;
      ctx->height = ((uint16_t)seg[1] << 8) | seg[2];
      ctx->width  = ((uint16_t)seg[3] << 8) | seg[4];
      uint8_t hv0 = seg[7], hv1 = seg[10], hv2 = seg[13];
      if (hv1 != 0x11 || hv2 != 0x11) return false;
      if (hv0 == 0x21) {
        ctx->is_420 = false;  // YUV422 (2x1)
      } else if (hv0 == 0x22) {
        ctx->is_420 = true;   // YUV420 (2x2)
      } else {
        return false;
      }
      for (int c = 0; c < 3; c++) {
        ctx->comp_id[c] = seg[6 + c * 3];
        ctx->comp_qt[c] = seg[8 + c * 3] & 3;
      }
      got_sof = true;
    } else if (m == 0xDA) {  // SOS
      if (pay_len < 8 || seg[0] != 3) return false;
      for (int s = 0; s < 3; s++) {
        uint8_t cid = seg[1 + s * 2];
        uint8_t td_ta = seg[2 + s * 2];
        for (int c = 0; c < 3; c++) {
          if (ctx->comp_id[c] == cid) {
            ctx->comp_dc[c] = ((td_ta >> 4) & 1);
            ctx->comp_ac[c] = 2 + (td_ta & 1);
          }
        }
      }
      ctx->scan_ptr = buf + pos + seg_len;
      ctx->scan_end = buf + len;
      got_sos = true;
      break;
    }
    pos += seg_len;
  }

  if (!got_sof || !got_sos) return false;

  // Populate standard Annex-K tables if omitted by sensor
  if (!ctx->has_huff[0]) BuildHuffLut(&ctx->huff[0], kStdDcLumaBits,   kStdDcLumaVal,   12);
  if (!ctx->has_huff[1]) BuildHuffLut(&ctx->huff[1], kStdDcChromaBits, kStdDcChromaVal, 12);
  if (!ctx->has_huff[2]) BuildHuffLut(&ctx->huff[2], kStdAcLumaBits,   kStdAcLumaVal,   162);
  if (!ctx->has_huff[3]) BuildHuffLut(&ctx->huff[3], kStdAcChromaBits, kStdAcChromaVal, 162);
  return true;
}

static void IRAM_ATTR __attribute__((noinline, optimize("O2")))
JpegFillBits(JpegBitReader &br) {
  // Fast branchless SWAR 32-bit burst load when next 4 bytes contain no 0xFF marker/stuffing byte
  while (__builtin_expect(!br.marker_hit && br.bit_cnt <= 31 && (br.end - br.ptr) >= 4, 1)) {
    uint32_t u;
    memcpy(&u, br.ptr, 4);
    if (__builtin_expect((((~u) - 0x01010101U) & u & 0x80808080U) != 0, 0)) break;
    br.ptr += 4;
    br.bit_buf = (br.bit_buf << 32) | (uint64_t)__builtin_bswap32(u);
    br.bit_cnt += 32;
    if (br.bit_cnt >= 48) return;
  }

  while (br.bit_cnt <= 48) {
    if (__builtin_expect(!br.marker_hit && br.ptr < br.end, 1)) {
      uint8_t b = *br.ptr++;
      if (__builtin_expect(b != 0xFF, 1)) {
        br.bit_buf = (br.bit_buf << 8) | b;
        br.bit_cnt += 8;
        continue;
      }
      while (br.ptr < br.end && *br.ptr == 0xFF) br.ptr++;
      if (br.ptr >= br.end) {
        br.marker_hit = true;
      } else if (*br.ptr == 0x00) {
        br.ptr++;
        br.bit_buf = (br.bit_buf << 8) | 0xFFULL;
        br.bit_cnt += 8;
        continue;
      } else {
        br.ptr--;  // Point back to 0xFF marker byte
        br.marker_hit = true;
      }
    }
    br.bit_buf <<= 8;
    br.bit_cnt += 8;
  }
}

static inline uint8_t __attribute__((always_inline))
JpegDecodeHuff(JpegBitReader &br, const JpegHuffLut *h) {
  if (__builtin_expect(br.bit_cnt < 32, 0)) JpegFillBits(br);
  uint32_t peek9 = (uint32_t)(br.bit_buf >> (br.bit_cnt - 9)) & 0x1FFU;
  uint16_t e = h->lut9[peek9];
  if (__builtin_expect(e != 0, 1)) {
    br.bit_cnt -= (e >> 8);
    return (uint8_t)(e & 0xFF);
  }
  int l = 10;
  int32_t code = (int32_t)((br.bit_buf >> (br.bit_cnt - 10)) & 0x3FFU);
  while (l < 16 && code > h->maxcode[l]) {
    l++;
    code = (code << 1) | (int32_t)((br.bit_buf >> (br.bit_cnt - l)) & 1U);
  }
  br.bit_cnt -= l;
  int idx = code + h->valoffset[l];
  return h->huffval[(uint32_t)idx & 0xFFU];
}

// Always called immediately after JpegDecodeHuff (which leaves >= 16 bits in bit_buf, and s <= 15)
static inline int32_t __attribute__((always_inline))
JpegReceiveExtend(JpegBitReader &br, int s) {
  int32_t v = (int32_t)((br.bit_buf >> (br.bit_cnt - s)) & ((1U << s) - 1U));
  br.bit_cnt -= s;
  if (v < (1 << (s - 1))) {
    v -= (1 << s) - 1;
  }
  return v;
}

static uint16_t IRAM_ATTR __attribute__((optimize("O2")))
DecodeLumaBlock8x8(JpegBitReader &br, const JpegHuffLut *dc_h, const JpegHuffLut *ac_h,
                   const uint16_t qtab[64], int32_t &dc_pred,
                   int16_t coef[64], int16_t sig8[8]) {
  memset(coef, 0, 16);
  memset(sig8, 0, 16);

  uint8_t s = JpegDecodeHuff(br, dc_h) & 0x0F;
  int32_t diff = (s > 0) ? JpegReceiveExtend(br, s) : 0;
  dc_pred += diff;
  int16_t dq0 = (int16_t)(dc_pred * (int32_t)qtab[0]);
  coef[0] = dq0;
  sig8[0] = dq0;
  uint8_t init_mask = 0x01U;
  uint16_t nz_rcmask = (dq0 != 0) ? 0x0101U : 0x0000U;

  for (int k = 1; k < 64; k++) {
    uint8_t rs = JpegDecodeHuff(br, ac_h);
    int r = rs >> 4;
    int sz = rs & 0x0F;
    if (sz == 0) {
      if (r == 15) { k += 15; continue; }
      break;
    }
    k += r;
    if (k >= 64) break;
    int32_t v = JpegReceiveExtend(br, sz);
    int16_t dq = (int16_t)(v * (int32_t)qtab[k]);
    uint8_t pos = kJpegZigZag[k];
    uint8_t rbit = (uint8_t)(1U << (pos >> 3));
    if (!(init_mask & rbit)) {
      memset(coef + (pos & 0x38U), 0, 16);
      init_mask |= rbit;
    }
    coef[pos] = dq;
    if (dq != 0) {
      nz_rcmask |= (uint16_t)rbit | (uint16_t)(0x0100U << (pos & 7U));
    }
    if (k < 8) {
      sig8[k] = dq;
    }
  }
  return nz_rcmask;
}

static inline void SaveMcuCkpt(const JpegBitReader &br, const int32_t dc_pred[3], JpegMcuCkpt &ck) {
  ck.ptr        = br.ptr;
  ck.bit_buf    = br.bit_buf;
  ck.dc0        = (int16_t)dc_pred[0];
  ck.dc1        = (int16_t)dc_pred[1];
  ck.dc2        = (int16_t)dc_pred[2];
  ck.bit_cnt    = (int8_t)br.bit_cnt;
  ck.marker_hit = br.marker_hit ? 1U : 0U;
}

static inline void RestoreMcuCkpt(const JpegMcuCkpt &ck, JpegBitReader &br, int32_t dc_pred[3]) {
  br.ptr        = ck.ptr;
  br.bit_buf    = ck.bit_buf;
  br.bit_cnt    = (int)ck.bit_cnt;
  br.marker_hit = (ck.marker_hit != 0);
  dc_pred[0]    = (int32_t)ck.dc0;
  dc_pred[1]    = (int32_t)ck.dc1;
  dc_pred[2]    = (int32_t)ck.dc2;
}

// Fast signature-only 8x8 luma scan: extracts k=0..7 Parseval DCT signature (DC + 1st/2nd harmonics)
// and skips k=8..63 via single-lookup fused (code_len + sz) skip_lut9!
static void IRAM_ATTR __attribute__((optimize("O2")))
DecodeLumaSigOnly8x8(JpegBitReader &br, const JpegHuffLut *dc_h, const JpegHuffLut *ac_h,
                     const uint16_t qtab[64], int32_t &dc_pred, int16_t sig8[8]) {
  memset(sig8, 0, 16);
  uint8_t s = JpegDecodeHuff(br, dc_h) & 0x0F;
  if (s > 0) dc_pred += JpegReceiveExtend(br, s);
  sig8[0] = (int16_t)(dc_pred * (int32_t)qtab[0]);

  int k = 1;
  while (k < 8) {
    uint8_t rs = JpegDecodeHuff(br, ac_h);
    int sz = rs & 0x0F;
    if (sz == 0) {
      if ((rs >> 4) == 15) { k += 16; continue; }
      return;
    }
    k += (rs >> 4);
    if (k >= 64) return;
    if (k < 8) {
      int32_t v = JpegReceiveExtend(br, sz);
      sig8[k] = (int16_t)(v * (int32_t)qtab[k]);
    } else {
      br.bit_cnt -= sz;
    }
    k++;
  }
  while (k < 64) {
    if (__builtin_expect(br.bit_cnt < 32, 0)) JpegFillBits(br);
    uint16_t sk = ac_h->skip_lut9[(uint32_t)(br.bit_buf >> (br.bit_cnt - 9)) & 0x1FFU];
    if (__builtin_expect(sk != 0, 1)) {
      br.bit_cnt -= (sk >> 8);
      k += (int)(sk & 0xFFU);
      continue;
    }
    uint8_t rs = JpegDecodeHuff(br, ac_h);
    int sz = rs & 0x0F;
    if (sz == 0) {
      if ((rs >> 4) == 15) { k += 16; continue; }
      break;
    }
    k += (rs >> 4) + 1;
    br.bit_cnt -= sz;
  }
}

// Fast signature-only 8x8 chroma scan: extracts k=0..3 Parseval DCT signature and skips k=4..63 via skip_lut9!
static void IRAM_ATTR __attribute__((optimize("O2")))
DecodeChromaSigOnly8x8(JpegBitReader &br, const JpegHuffLut *dc_h, const JpegHuffLut *ac_h,
                       const uint16_t qtab[64], int32_t &dc_pred, int16_t sig4[4]) {
  memset(sig4, 0, 8);
  uint8_t s = JpegDecodeHuff(br, dc_h) & 0x0F;
  if (s > 0) dc_pred += JpegReceiveExtend(br, s);
  sig4[0] = (int16_t)(dc_pred * (int32_t)qtab[0]);

  int k = 1;
  while (k < 4) {
    uint8_t rs = JpegDecodeHuff(br, ac_h);
    int sz = rs & 0x0F;
    if (sz == 0) {
      if ((rs >> 4) == 15) { k += 16; continue; }
      return;
    }
    k += (rs >> 4);
    if (k >= 64) return;
    if (k < 4) {
      int32_t v = JpegReceiveExtend(br, sz);
      sig4[k] = (int16_t)(v * (int32_t)qtab[k]);
    } else {
      br.bit_cnt -= sz;
    }
    k++;
  }
  while (k < 64) {
    if (__builtin_expect(br.bit_cnt < 32, 0)) JpegFillBits(br);
    uint16_t sk = ac_h->skip_lut9[(uint32_t)(br.bit_buf >> (br.bit_cnt - 9)) & 0x1FFU];
    if (__builtin_expect(sk != 0, 1)) {
      br.bit_cnt -= (sk >> 8);
      k += (int)(sk & 0xFFU);
      continue;
    }
    uint8_t rs = JpegDecodeHuff(br, ac_h);
    int sz = rs & 0x0F;
    if (sz == 0) {
      if ((rs >> 4) == 15) { k += 16; continue; }
      break;
    }
    k += (rs >> 4) + 1;
    br.bit_cnt -= sz;
  }
}

static uint16_t IRAM_ATTR __attribute__((optimize("O2")))
DecodeChromaBlock8x8(JpegBitReader &br, const JpegHuffLut *dc_h, const JpegHuffLut *ac_h,
                     const uint16_t qtab[64], int32_t &dc_pred,
                     int16_t coef[64], int16_t sig4[4]) {
  memset(coef, 0, 16);
  memset(sig4, 0, 8);

  uint8_t s = JpegDecodeHuff(br, dc_h) & 0x0F;
  int32_t diff = (s > 0) ? JpegReceiveExtend(br, s) : 0;
  dc_pred += diff;
  int16_t dq0 = (int16_t)(dc_pred * (int32_t)qtab[0]);
  coef[0] = dq0;
  sig4[0] = dq0;
  uint8_t init_mask = 0x01U;
  uint16_t nz_rcmask = (dq0 != 0) ? 0x0101U : 0x0000U;

  for (int k = 1; k < 64; k++) {
    uint8_t rs = JpegDecodeHuff(br, ac_h);
    int r = rs >> 4;
    int sz = rs & 0x0F;
    if (sz == 0) {
      if (r == 15) { k += 15; continue; }
      break;
    }
    k += r;
    if (k >= 64) break;
    int32_t v = JpegReceiveExtend(br, sz);
    int16_t dq = (int16_t)(v * (int32_t)qtab[k]);
    uint8_t pos = kJpegZigZag[k];
    uint8_t rbit = (uint8_t)(1U << (pos >> 3));
    if (!(init_mask & rbit)) {
      memset(coef + (pos & 0x38U), 0, 16);
      init_mask |= rbit;
    }
    coef[pos] = dq;
    if (dq != 0) {
      nz_rcmask |= (uint16_t)rbit | (uint16_t)(0x0100U << (pos & 7U));
    }
    if (k < 4) {
      sig4[k] = dq;
    }
  }
  return nz_rcmask;
}

static inline void JpegHandleRestart(JpegBitReader &br, int32_t dc_pred[3]) {
  br.bit_buf = 0;
  br.bit_cnt = 0;
  br.marker_hit = false;
  while (br.ptr < br.end && *br.ptr != 0xFF) br.ptr++;
  while (br.ptr < br.end && *br.ptr == 0xFF) br.ptr++;
  if (br.ptr < br.end && *br.ptr >= 0xD0 && *br.ptr <= 0xD7) {
    br.ptr++;
  }
  dc_pred[0] = dc_pred[1] = dc_pred[2] = 0;
}

// ============================================================================
// Compressed-Domain Q12 Fused 8x8 JPEG DCT -> Four 4x4 H.264 Blocks
// ============================================================================

static void __attribute__((optimize("O2")))
FusedLuma8x8To4x4x4(const int16_t coef[64], uint16_t rcmask, int32_t out4[2][2][16]) {
  if (rcmask == 0) {
    memset(out4, 0, 2 * 2 * 16 * sizeof(int32_t));
    return;
  }
  // Fast DC-only shortcut (rcmask == 0x0101): 2 multiplies instead of 128!
  if (rcmask == 0x0101U) {
    memset(out4, 0, 2 * 2 * 16 * sizeof(int32_t));
    int32_t t0 = (5793 * (int32_t)coef[0] + 128) >> 8;
    int32_t w0 = (5793 * t0 + 32768) >> 16;
    out4[0][0][0] = w0; out4[0][1][0] = w0;
    out4[1][0][0] = w0; out4[1][1][0] = w0;
    return;
  }

  uint8_t rmask = (uint8_t)(rcmask & 0xFFU);
  uint8_t cmask = (uint8_t)(rcmask >> 8);

  // Fast vertical-only shortcut (cmask == 0x01): only column 0 of coef is non-zero -> 1 vertical column butterfly!
  if (cmask == 0x01U) {
    memset(out4, 0, 2 * 2 * 16 * sizeof(int32_t));
    int32_t t[8];
    for (int u = 0; u < 8; u++) {
      t[u] = (rmask & (1U << u)) ? ((5793 * (int32_t)coef[u * 8] + 128) >> 8) : 0;
    }
    int32_t e0 = 5793 * t[0];
    int32_t o0 = 5249 * t[1] - 1843 * t[3] + 1232 * t[5] - 1044 * t[7];
    int32_t e1 = 9136 * t[2] -  649 * t[6];
    int32_t o1 = 3783 * t[1] + 7290 * t[3] - 3538 * t[5] + 1976 * t[7];
    int32_t e2 = 5793 * t[4];
    int32_t o2 = -432 * t[1] + 2973 * t[3] + 4450 * t[5] - 2174 * t[7];
    int32_t e3 =  649 * t[2] + 9136 * t[6];
    int32_t o3 =  479 * t[1] -  378 * t[3] + 4251 * t[5] + 8090 * t[7];

    int32_t r0t = (e0 + o0 + 32768) >> 16, r0b = (e0 - o0 + 32768) >> 16;
    int32_t r1t = (o1 + e1 + 32768) >> 16, r1b = (o1 - e1 + 32768) >> 16;
    int32_t r2t = (e2 + o2 + 32768) >> 16, r2b = (e2 - o2 + 32768) >> 16;
    int32_t r3t = (o3 + e3 + 32768) >> 16, r3b = (o3 - e3 + 32768) >> 16;
    out4[0][0][0]  = r0t; out4[0][1][0]  = r0t;
    out4[1][0][0]  = r0b; out4[1][1][0]  = r0b;
    out4[0][0][4]  = r1t; out4[0][1][4]  = r1t;
    out4[1][0][4]  = r1b; out4[1][1][4]  = r1b;
    out4[0][0][8]  = r2t; out4[0][1][8]  = r2t;
    out4[1][0][8]  = r2b; out4[1][1][8]  = r2b;
    out4[0][0][12] = r3t; out4[0][1][12] = r3t;
    out4[1][0][12] = r3b; out4[1][1][12] = r3b;
    return;
  }

  int32_t T[8][8];
  if ((cmask & 0xFCU) == 0) {
    // Low-frequency horizontal Pass 1 (only v0, v1 active -> 5 multiplies/row instead of 16)
    for (int u = 0; u < 8; u++) {
      if (!(rmask & (1U << u))) continue;
      const int16_t *v = coef + u * 8;
      int32_t v0 = v[0], v1 = v[1];
      int32_t e0 = 5793 * v0;
      int32_t o0 = 5249 * v1;
      int32_t o1 = 3783 * v1;
      int32_t o2 = -432 * v1;
      int32_t o3 =  479 * v1;
      T[u][0] = (e0 + o0 + 128) >> 8; T[u][4] = (e0 - o0 + 128) >> 8;
      T[u][1] = T[u][5] = (o1 + 128) >> 8;
      T[u][2] = (o2 + 128) >> 8;      T[u][6] = (-o2 + 128) >> 8;
      T[u][3] = T[u][7] = (o3 + 128) >> 8;
    }
  } else {
    for (int u = 0; u < 8; u++) {
      if (!(rmask & (1U << u))) continue;
      const int16_t *v = coef + u * 8;
      int32_t v0 = v[0], v1 = v[1], v2 = v[2], v3 = v[3];
      int32_t v4 = v[4], v5 = v[5], v6 = v[6], v7 = v[7];

      int32_t e0 = 5793 * v0;
      int32_t o0 = 5249 * v1 - 1843 * v3 + 1232 * v5 - 1044 * v7;
      int32_t e1 = 9136 * v2 -  649 * v6;
      int32_t o1 = 3783 * v1 + 7290 * v3 - 3538 * v5 + 1976 * v7;
      int32_t e2 = 5793 * v4;
      int32_t o2 = -432 * v1 + 2973 * v3 + 4450 * v5 - 2174 * v7;
      int32_t e3 =  649 * v2 + 9136 * v6;
      int32_t o3 =  479 * v1 -  378 * v3 + 4251 * v5 + 8090 * v7;

      T[u][0] = (e0 + o0 + 128) >> 8;  T[u][4] = (e0 - o0 + 128) >> 8;
      T[u][1] = (o1 + e1 + 128) >> 8;  T[u][5] = (o1 - e1 + 128) >> 8;
      T[u][2] = (e2 + o2 + 128) >> 8;  T[u][6] = (e2 - o2 + 128) >> 8;
      T[u][3] = (o3 + e3 + 128) >> 8;  T[u][7] = (o3 - e3 + 128) >> 8;
    }
  }

  // Fast row-0-only vertical shortcut
  if (rmask == 0x01U) {
    memset(out4, 0, 2 * 2 * 16 * sizeof(int32_t));
    for (int col = 0; col < 8; col++) {
      int sx = col >> 2, cx = col & 3;
      int32_t w = (5793 * T[0][col] + 32768) >> 16;
      out4[0][sx][cx] = w;
      out4[1][sx][cx] = w;
    }
    return;
  }

  // Fast rows 0..1 vertical shortcut (5 multiplies/col instead of 16, zero T[2..7] memset!)
  if ((rmask & 0xFCU) == 0) {
    if (!(rmask & 0x01U)) memset(T[0], 0, sizeof(T[0]));
    for (int col = 0; col < 8; col++) {
      int sx = col >> 2, cx = col & 3;
      int32_t t0 = T[0][col], t1 = T[1][col];
      int32_t e0 = 5793 * t0;
      int32_t o0 = 5249 * t1;
      int32_t o1 = 3783 * t1;
      int32_t o2 = -432 * t1;
      int32_t o3 =  479 * t1;
      out4[0][sx][0 * 4 + cx] = (e0 + o0 + 32768) >> 16;
      out4[1][sx][0 * 4 + cx] = (e0 - o0 + 32768) >> 16;
      out4[0][sx][1 * 4 + cx] = out4[1][sx][1 * 4 + cx] = (o1 + 32768) >> 16;
      out4[0][sx][2 * 4 + cx] = ( o2 + 32768) >> 16;
      out4[1][sx][2 * 4 + cx] = (-o2 + 32768) >> 16;
      out4[0][sx][3 * 4 + cx] = out4[1][sx][3 * 4 + cx] = (o3 + 32768) >> 16;
    }
    return;
  }

  for (int u = 0; u < 8; u++) {
    if (!(rmask & (1U << u))) memset(T[u], 0, sizeof(T[u]));
  }

  for (int col = 0; col < 8; col++) {
    int sx = col >> 2, cx = col & 3;
    int32_t t0 = T[0][col], t1 = T[1][col], t2 = T[2][col], t3 = T[3][col];
    int32_t t4 = T[4][col], t5 = T[5][col], t6 = T[6][col], t7 = T[7][col];

    int32_t e0 = 5793 * t0;
    int32_t o0 = 5249 * t1 - 1843 * t3 + 1232 * t5 - 1044 * t7;
    int32_t e1 = 9136 * t2 -  649 * t6;
    int32_t o1 = 3783 * t1 + 7290 * t3 - 3538 * t5 + 1976 * t7;
    int32_t e2 = 5793 * t4;
    int32_t o2 = -432 * t1 + 2973 * t3 + 4450 * t5 - 2174 * t7;
    int32_t e3 =  649 * t2 + 9136 * t6;
    int32_t o3 =  479 * t1 -  378 * t3 + 4251 * t5 + 8090 * t7;

    out4[0][sx][0 * 4 + cx] = (e0 + o0 + 32768) >> 16;
    out4[1][sx][0 * 4 + cx] = (e0 - o0 + 32768) >> 16;
    out4[0][sx][1 * 4 + cx] = (o1 + e1 + 32768) >> 16;
    out4[1][sx][1 * 4 + cx] = (o1 - e1 + 32768) >> 16;
    out4[0][sx][2 * 4 + cx] = (e2 + o2 + 32768) >> 16;
    out4[1][sx][2 * 4 + cx] = (e2 - o2 + 32768) >> 16;
    out4[0][sx][3 * 4 + cx] = (o3 + e3 + 32768) >> 16;
    out4[1][sx][3 * 4 + cx] = (o3 - e3 + 32768) >> 16;
  }
}

// Fused 8x8 YUV422 Chroma DCT -> Two 4x4 YUV420 H.264 Blocks (2:1 vertical fold + H4)
static void __attribute__((optimize("O2")))
FusedChroma422To2x4x4(const int16_t coef[64], uint16_t rcmask, int32_t out2[2][16]) {
  if (rcmask == 0) {
    memset(out2, 0, 2 * 16 * sizeof(int32_t));
    return;
  }
  if (rcmask == 0x0101U) {
    memset(out2, 0, 2 * 16 * sizeof(int32_t));
    int32_t t0 = (5793 * (int32_t)coef[0] + 128) >> 8;
    int32_t w0 = (5793 * t0 + 32768) >> 16;
    out2[0][0] = w0;
    out2[1][0] = w0;
    return;
  }

  uint8_t rmask = (uint8_t)(rcmask & 0xFFU);
  uint8_t cmask = (uint8_t)(rcmask >> 8);

  if (cmask == 0x01U) {
    memset(out2, 0, 2 * 16 * sizeof(int32_t));
    int32_t t[8];
    for (int u = 0; u < 8; u++) {
      t[u] = (rmask & (1U << u)) ? ((5793 * (int32_t)coef[u * 8] + 128) >> 8) : 0;
    }
    int32_t r0 = (5793 * t[0] + 32768) >> 16;
    int32_t r1 = (8960 * t[1] - 540 * t[3] + 361 * t[5] - 1782 * t[7] + 32768) >> 16;
    int32_t r2 = (5352 * t[2] - 2217 * t[6] + 32768) >> 16;
    int32_t r3 = ( 637 * t[1] + 7596 * t[3] - 5076 * t[5] - 127 * t[7] + 32768) >> 16;
    out2[0][0]  = r0; out2[1][0]  = r0;
    out2[0][4]  = r1; out2[1][4]  = r1;
    out2[0][8]  = r2; out2[1][8]  = r2;
    out2[0][12] = r3; out2[1][12] = r3;
    return;
  }

  int32_t T[8][8];
  if ((cmask & 0xFCU) == 0) {
    for (int u = 0; u < 8; u++) {
      if (!(rmask & (1U << u))) continue;
      const int16_t *v = coef + u * 8;
      int32_t v0 = v[0], v1 = v[1];
      int32_t e0 = 5793 * v0;
      int32_t o0 = 5249 * v1;
      int32_t o1 = 3783 * v1;
      int32_t o2 = -432 * v1;
      int32_t o3 =  479 * v1;
      T[u][0] = (e0 + o0 + 128) >> 8; T[u][4] = (e0 - o0 + 128) >> 8;
      T[u][1] = T[u][5] = (o1 + 128) >> 8;
      T[u][2] = (o2 + 128) >> 8;      T[u][6] = (-o2 + 128) >> 8;
      T[u][3] = T[u][7] = (o3 + 128) >> 8;
    }
  } else {
    for (int u = 0; u < 8; u++) {
      if (!(rmask & (1U << u))) continue;
      const int16_t *v = coef + u * 8;
      int32_t v0 = v[0], v1 = v[1], v2 = v[2], v3 = v[3];
      int32_t v4 = v[4], v5 = v[5], v6 = v[6], v7 = v[7];

      int32_t e0 = 5793 * v0;
      int32_t o0 = 5249 * v1 - 1843 * v3 + 1232 * v5 - 1044 * v7;
      int32_t e1 = 9136 * v2 -  649 * v6;
      int32_t o1 = 3783 * v1 + 7290 * v3 - 3538 * v5 + 1976 * v7;
      int32_t e2 = 5793 * v4;
      int32_t o2 = -432 * v1 + 2973 * v3 + 4450 * v5 - 2174 * v7;
      int32_t e3 =  649 * v2 + 9136 * v6;
      int32_t o3 =  479 * v1 -  378 * v3 + 4251 * v5 + 8090 * v7;

      T[u][0] = (e0 + o0 + 128) >> 8;  T[u][4] = (e0 - o0 + 128) >> 8;
      T[u][1] = (o1 + e1 + 128) >> 8;  T[u][5] = (o1 - e1 + 128) >> 8;
      T[u][2] = (e2 + o2 + 128) >> 8;  T[u][6] = (e2 - o2 + 128) >> 8;
      T[u][3] = (o3 + e3 + 128) >> 8;  T[u][7] = (o3 - e3 + 128) >> 8;
    }
  }

  if (rmask == 0x01U) {
    memset(out2, 0, 2 * 16 * sizeof(int32_t));
    for (int col = 0; col < 8; col++) {
      out2[col >> 2][col & 3] = (5793 * T[0][col] + 32768) >> 16;
    }
    return;
  }

  if ((rmask & 0xFCU) == 0) {
    if (!(rmask & 0x01U)) memset(T[0], 0, sizeof(T[0]));
    for (int col = 0; col < 8; col++) {
      int sx = col >> 2, cx = col & 3;
      out2[sx][0 * 4 + cx] = (5793 * T[0][col] + 32768) >> 16;
      out2[sx][1 * 4 + cx] = (8960 * T[1][col] + 32768) >> 16;
      out2[sx][2 * 4 + cx] = 0;
      out2[sx][3 * 4 + cx] = ( 637 * T[1][col] + 32768) >> 16;
    }
    return;
  }

  for (int u = 0; u < 8; u++) {
    if (!(rmask & (1U << u))) memset(T[u], 0, sizeof(T[u]));
  }

  for (int col = 0; col < 8; col++) {
    int sx = col >> 2, cx = col & 3;
    out2[sx][0 * 4 + cx] = (5793 * T[0][col] + 32768) >> 16;
    out2[sx][1 * 4 + cx] = (8960 * T[1][col] - 540 * T[3][col] + 361 * T[5][col] - 1782 * T[7][col] + 32768) >> 16;
    out2[sx][2 * 4 + cx] = (5352 * T[2][col] - 2217 * T[6][col] + 32768) >> 16;
    out2[sx][3 * 4 + cx] = ( 637 * T[1][col] + 7596 * T[3][col] - 5076 * T[5][col] - 127 * T[7][col] + 32768) >> 16;
  }
}

// ============================================================================
// H.264 Quantization, Hadamard, Border-Only IDCT & DCT-Domain P_SKIP
// ============================================================================

static const uint8_t kZigZag4x4[16] = {
  0,  1,  4,  8,
  5,  2,  3,  6,
  9, 12, 13, 10,
  7, 11, 14, 15
};
static const uint8_t kZOrderBlk[4][4] = {
  {  0,  1,  4,  5 },
  {  2,  3,  6,  7 },
  {  8,  9, 12, 13 },
  { 10, 11, 14, 15 }
};
static const uint8_t kLumaBlkX[16] = { 0,1,0,1, 2,3,2,3, 0,1,0,1, 2,3,2,3 };
static const uint8_t kLumaBlkY[16] = { 0,0,1,1, 0,0,1,1, 2,2,3,3, 2,2,3,3 };
static const uint16_t kMf[6][3] = {
  {13107, 5243, 8066}, {11916, 4660, 7490}, {10082, 4194, 6554},
  { 9362, 3647, 5825}, { 8192, 3355, 5243}, { 7282, 2893, 4559}
};
static const uint8_t kLevelScale[6][3] = {
  {10, 16, 13}, {11, 18, 14}, {13, 20, 16},
  {14, 23, 18}, {16, 25, 20}, {18, 29, 23}
};
static const uint8_t kPosType[16] = {
  0, 2, 0, 2,  2, 1, 2, 1,  0, 2, 0, 2,  2, 1, 2, 1
};
static const uint8_t kChromaQp[52] = {
   0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15,16,17,18,19,
  20,21,22,23,24,25,26,27,28,29,29,30,31,32,32,33,34,34,35,35,
  36,36,37,37,37,38,38,38,39,39,39,39
};

// ITU-T H.264 Table 9-4 inverse mapping: Intra_4x4 coded_block_pattern (0..47) -> Exp-Golomb codeNum
static const uint8_t kIntra4x4CbpToCodeNum[48] = {
   3, 29, 30, 17, 31, 18, 37,  8,
  32, 38, 19,  9, 20, 10, 11,  2,
  16, 33, 34, 21, 35, 22, 39,  4,
  36, 40, 23,  5, 24,  6,  7,  1,
  41, 42, 43, 25, 44, 26, 46, 12,
  45, 47, 27, 13, 28, 14, 15,  0
};

static inline uint8_t ClampU8(int32_t v) {
  return (v < 0) ? 0 : ((v > 255) ? 255 : (uint8_t)v);
}

static inline int16_t Quant32(int32_t c, uint32_t mf, int qbits, uint32_t f) {
  uint32_t ac = (c < 0) ? (uint32_t)(-c) : (uint32_t)c;
  uint32_t lv = (ac * mf + f) >> qbits;
  if (lv > 2047U) lv = 2047U;
  return (int16_t)((c < 0) ? -(int32_t)lv : (int32_t)lv);
}

static inline int CalcNc(bool has_left, uint8_t nA, bool has_top, uint8_t nB) {
  if (has_left && has_top) return (nA + nB + 1) >> 1;
  if (has_left) return nA;
  if (has_top) return nB;
  return 0;
}

static void __attribute__((optimize("O2")))
Hadamard4x4(const int32_t in[16], int32_t out[16], bool forward_div2) {
  int32_t tmp[16];
  for (int i = 0; i < 4; i++) {
    int32_t s0 = in[i*4+0] + in[i*4+3], s3 = in[i*4+0] - in[i*4+3];
    int32_t s1 = in[i*4+1] + in[i*4+2], s2 = in[i*4+1] - in[i*4+2];
    tmp[i*4+0] = s0 + s1; tmp[i*4+1] = s3 + s2;
    tmp[i*4+2] = s0 - s1; tmp[i*4+3] = s3 - s2;
  }
  for (int j = 0; j < 4; j++) {
    int32_t s0 = tmp[0+j] + tmp[12+j], s3 = tmp[0+j] - tmp[12+j];
    int32_t s1 = tmp[4+j] + tmp[8+j],  s2 = tmp[4+j] - tmp[8+j];
    int32_t v0 = s0 + s1, v1 = s3 + s2, v2 = s0 - s1, v3 = s3 - s2;
    if (forward_div2) {
      out[0+j]  = (v0 >= 0) ? ((v0 + 1) >> 1) : -((-v0 + 1) >> 1);
      out[4+j]  = (v1 >= 0) ? ((v1 + 1) >> 1) : -((-v1 + 1) >> 1);
      out[8+j]  = (v2 >= 0) ? ((v2 + 1) >> 1) : -((-v2 + 1) >> 1);
      out[12+j] = (v3 >= 0) ? ((v3 + 1) >> 1) : -((-v3 + 1) >> 1);
    } else {
      out[0+j] = v0; out[4+j] = v1; out[8+j] = v2; out[12+j] = v3;
    }
  }
}

static void __attribute__((noinline, optimize("O2")))
InverseDct4x4ScalarPred(const int32_t in[16], uint8_t pred_dc, uint8_t rec[16]) {
  int32_t tmp[16];
  for (int i = 0; i < 4; i++) {
    int32_t x0 = in[i*4+0], x1 = in[i*4+1], x2 = in[i*4+2], x3 = in[i*4+3];
    int32_t e0 = x0 + x2, e1 = x0 - x2;
    int32_t e2 = (x1 >> 1) - x3, e3 = x1 + (x3 >> 1);
    tmp[i*4+0] = e0 + e3; tmp[i*4+1] = e1 + e2;
    tmp[i*4+2] = e1 - e2; tmp[i*4+3] = e0 - e3;
  }
  int32_t p = (int32_t)pred_dc;
  for (int j = 0; j < 4; j++) {
    int32_t x0 = tmp[0+j], x1 = tmp[4+j], x2 = tmp[8+j], x3 = tmp[12+j];
    int32_t e0 = x0 + x2, e1 = x0 - x2;
    int32_t e2 = (x1 >> 1) - x3, e3 = x1 + (x3 >> 1);
    rec[0*4+j] = ClampU8(p + ((e0 + e3 + 32) >> 6));
    rec[1*4+j] = ClampU8(p + ((e1 + e2 + 32) >> 6));
    rec[2*4+j] = ClampU8(p + ((e1 - e2 + 32) >> 6));
    rec[3*4+j] = ClampU8(p + ((e0 - e3 + 32) >> 6));
  }
}

static void __attribute__((noinline, optimize("O2")))
InverseDct4x4BlockPred(const int32_t in[16], const uint8_t pred[16], uint8_t rec[16]) {
  int32_t tmp[16];
  for (int i = 0; i < 4; i++) {
    int32_t x0 = in[i*4+0], x1 = in[i*4+1], x2 = in[i*4+2], x3 = in[i*4+3];
    int32_t e0 = x0 + x2, e1 = x0 - x2;
    int32_t e2 = (x1 >> 1) - x3, e3 = x1 + (x3 >> 1);
    tmp[i*4+0] = e0 + e3; tmp[i*4+1] = e1 + e2;
    tmp[i*4+2] = e1 - e2; tmp[i*4+3] = e0 - e3;
  }
  for (int j = 0; j < 4; j++) {
    int32_t x0 = tmp[0+j], x1 = tmp[4+j], x2 = tmp[8+j], x3 = tmp[12+j];
    int32_t e0 = x0 + x2, e1 = x0 - x2;
    int32_t e2 = (x1 >> 1) - x3, e3 = x1 + (x3 >> 1);
    rec[0*4+j] = ClampU8((int32_t)pred[0*4+j] + ((e0 + e3 + 32) >> 6));
    rec[1*4+j] = ClampU8((int32_t)pred[1*4+j] + ((e1 + e2 + 32) >> 6));
    rec[2*4+j] = ClampU8((int32_t)pred[2*4+j] + ((e1 - e2 + 32) >> 6));
    rec[3*4+j] = ClampU8((int32_t)pred[3*4+j] + ((e0 - e3 + 32) >> 6));
  }
}

static inline uint32_t Abs32(int32_t v) {
  return (v < 0) ? (uint32_t)(-v) : (uint32_t)v;
}

#if defined(CONFIG_IDF_TARGET_ESP32S3)
// Per-8x8-subblock 16-bit PIE SIMD Parseval DCT-signature SSD:
// Tests each 8x8 luma corner individually (early-exiting in 5 cycles on the first moving 8x8 sub-block!)
// so moving edges that clip only 1 corner of a 16x16 macroblock never leave 16x16 stair-step squares.
static inline bool PieTopHalfSigMatches(const H264MbDctSig *cur, const H264MbDctSig *prv,
                                        uint32_t blk_y_thresh, uint32_t c_thresh) {
  const int16_t *cy = &cur->y_sig[0][0];
  const int16_t *py = &prv->y_sig[0][0];
  for (int b = 0; b < 2; b++) {
    uint32_t b_ssd = 0;
    asm volatile (
      "ee.zero.accx\n"
      "ee.vld.128.ip      q0, %[c], 16\n"
      "ee.vld.128.ip      q1, %[p], 16\n"
      "ee.vsubs.s16       q2, q0, q1\n"
      "ee.vmulas.s16.accx q2, q2\n"
      "rur.accx_0         %[out]\n"
      : [c] "+r"(cy), [p] "+r"(py), [out] "=r"(b_ssd)
      :
      : "memory"
    );
    if (b_ssd >= blk_y_thresh) return false;
  }
  uint32_t c_top_ssd = 0;
  for (int i = 0; i < 4; i++) {
    int32_t d0 = (int32_t)cur->c_sig[0][i] - (int32_t)prv->c_sig[0][i];
    int32_t d2 = (int32_t)cur->c_sig[2][i] - (int32_t)prv->c_sig[2][i];
    c_top_ssd += (uint32_t)(d0 * d0) + (uint32_t)(d2 * d2);
  }
  return c_top_ssd < c_thresh;
}

static inline bool PieBotHalfSigMatches(const H264MbDctSig *cur, const H264MbDctSig *prv,
                                        uint32_t blk_y_thresh, uint32_t c_thresh) {
  const int16_t *cy = &cur->y_sig[2][0];
  const int16_t *py = &prv->y_sig[2][0];
  for (int b = 2; b < 4; b++) {
    uint32_t b_ssd = 0;
    asm volatile (
      "ee.zero.accx\n"
      "ee.vld.128.ip      q0, %[c], 16\n"
      "ee.vld.128.ip      q1, %[p], 16\n"
      "ee.vsubs.s16       q2, q0, q1\n"
      "ee.vmulas.s16.accx q2, q2\n"
      "rur.accx_0         %[out]\n"
      : [c] "+r"(cy), [p] "+r"(py), [out] "=r"(b_ssd)
      :
      : "memory"
    );
    if (b_ssd >= blk_y_thresh) return false;
  }

  uint32_t c_ssd = 0;
  const int16_t *cc = &cur->c_sig[0][0];
  const int16_t *pc = &prv->c_sig[0][0];
  asm volatile (
    "ee.zero.accx\n"
    "ee.vld.128.ip      q0, %[c], 16\n"
    "ee.vld.128.ip      q1, %[p], 16\n"
    "ee.vsubs.s16       q2, q0, q1\n"
    "ee.vmulas.s16.accx q2, q2\n"
    "ee.vld.128.ip      q0, %[c], 16\n"
    "ee.vld.128.ip      q1, %[p], 16\n"
    "ee.vsubs.s16       q2, q0, q1\n"
    "ee.vmulas.s16.accx q2, q2\n"
    "rur.accx_0         %[out]\n"
    : [c] "+r"(cc), [p] "+r"(pc), [out] "=r"(c_ssd)
    :
    : "memory"
  );
  return c_ssd < c_thresh;
}

static inline bool PieDctSigMatches(const H264MbDctSig *cur, const H264MbDctSig *prv,
                                    uint32_t blk_y_thresh, uint32_t c_thresh) {
  return PieTopHalfSigMatches(cur, prv, blk_y_thresh, c_thresh) &&
         PieBotHalfSigMatches(cur, prv, blk_y_thresh, c_thresh);
}
#else
static inline bool PieTopHalfSigMatches(const H264MbDctSig *cur, const H264MbDctSig *prv,
                                        uint32_t blk_y_thresh, uint32_t c_thresh) {
  for (int b = 0; b < 2; b++) {
    uint32_t b_ssd = 0;
    for (int i = 0; i < 8; i++) {
      int32_t d = (int32_t)cur->y_sig[b][i] - (int32_t)prv->y_sig[b][i];
      b_ssd += (uint32_t)(d * d);
    }
    if (b_ssd >= blk_y_thresh) return false;
  }
  uint32_t c_top_ssd = 0;
  for (int i = 0; i < 4; i++) {
    int32_t d0 = (int32_t)cur->c_sig[0][i] - (int32_t)prv->c_sig[0][i];
    int32_t d2 = (int32_t)cur->c_sig[2][i] - (int32_t)prv->c_sig[2][i];
    c_top_ssd += (uint32_t)(d0 * d0) + (uint32_t)(d2 * d2);
  }
  return c_top_ssd < c_thresh;
}

static inline bool PieBotHalfSigMatches(const H264MbDctSig *cur, const H264MbDctSig *prv,
                                        uint32_t blk_y_thresh, uint32_t c_thresh) {
  for (int b = 2; b < 4; b++) {
    uint32_t b_ssd = 0;
    for (int i = 0; i < 8; i++) {
      int32_t d = (int32_t)cur->y_sig[b][i] - (int32_t)prv->y_sig[b][i];
      b_ssd += (uint32_t)(d * d);
    }
    if (b_ssd >= blk_y_thresh) return false;
  }
  uint32_t c_ssd = 0;
  for (int b = 0; b < 4; b++) {
    for (int i = 0; i < 4; i++) {
      int32_t d = (int32_t)cur->c_sig[b][i] - (int32_t)prv->c_sig[b][i];
      c_ssd += (uint32_t)(d * d);
    }
  }
  return c_ssd < c_thresh;
}

static inline bool PieDctSigMatches(const H264MbDctSig *cur, const H264MbDctSig *prv,
                                    uint32_t blk_y_thresh, uint32_t c_thresh) {
  return PieTopHalfSigMatches(cur, prv, blk_y_thresh, c_thresh) &&
         PieBotHalfSigMatches(cur, prv, blk_y_thresh, c_thresh);
}
#endif

// ============================================================================
// H264JpegDctEncoder Implementation (Dual-Core Slice-0/Slice-1 Pipelined)
// ============================================================================

static constexpr uint16_t kS0RingRows = 32U;

static void *AllocPreferInternalSram(size_t sz) {
  void *p = heap_caps_malloc(sz, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if (!p) p = heap_caps_malloc(sz, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  return p;
}

static void *AllocPreferInternalSramAligned16(size_t sz) {
  void *p = heap_caps_aligned_alloc(16, sz, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if (!p) p = heap_caps_aligned_alloc(16, sz, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  return p;
}

static void H264JpegCore0Entry(void *arg) {
  ((H264JpegDctEncoder *)arg)->WorkerLoop();
  vTaskDelete(NULL);
}

H264JpegDctEncoder::H264JpegDctEncoder() {
  Width = Height = CodedHeight = CropBottom = MbW = MbH = MidMbY = 0;
  LevelIdc = 31;
  FrameNum = IdrPicId = 0;
  Qp = 28;
  SensorGainX16 = 16;
  LastRestartInterval = 0;
  Initialized = false;
  AllSram = false;
  Borders = NULL;
  DctSigs = NULL;
  TopY0 = TopY1 = TopCb = TopCr = NULL;
  TopMeta = NULL;
  RowSkip = NULL;
  RowSigs = NULL;
  BotHalf = NULL;
  Jctx = NULL;
  LocalMb = NULL;
  Slice0Mbs = NULL;
  Slice0Skip = NULL;
  memset(Slices, 0, sizeof(Slices));
  WorkerTask = NULL;
  ProducerTask = NULL;
  WorkStartSem = WorkDoneSem = NULL;
  WorkerExit = false;
  Slice0RowsReady = 0;
  Slice0RowsConsumed = 0;
  JobAbort = false;
  JobIsIdr = false;
  JobIs420 = false;
  JobQp = 28;
}

H264JpegDctEncoder::~H264JpegDctEncoder() {
  Free();
}

void H264JpegDctEncoder::WorkerLoop() {
  while (true) {
    if (xSemaphoreTake(WorkStartSem, portMAX_DELAY) != pdTRUE) continue;
    if (WorkerExit) {
      xSemaphoreGive(WorkDoneSem);
      break;
    }
    EncodeSlice0Worker();
    xSemaphoreGive(WorkDoneSem);
  }
}

bool H264JpegDctEncoder::Init(uint16_t width, uint16_t height) {
  Free();
  if (width == 0 || height == 0 || (width & 15) != 0 || (height & 7) != 0) return false;

  Width = width;
  Height = height;
  CodedHeight = (height + 15U) & ~15U;
  CropBottom = CodedHeight - height;
  MbW = width / 16U;
  MbH = CodedHeight / 16U;
  // Asymmetric 75% Core 0 (Slice 0) / 25% Core 1 (Slice 1) split balances Core 1's full-frame Huffman scan during IDR & motion!
  MidMbY = (uint16_t)((MbH * 3U) / 4U);
  if (MidMbY < 1U) MidMbY = 1U;
  if (MidMbY >= MbH) MidMbY = MbH - 1U;
  uint32_t total_mbs = (uint32_t)MbW * MbH;
  LevelIdc = (total_mbs <= 1620U) ? 30 : ((total_mbs <= 3600U) ? 31 : 40);
  FrameNum = 0;
  IdrPicId = 0;
  Qp = (total_mbs > 3600U) ? 22 : 21;
  SensorGainX16 = 16;

  Borders    = (H264MbBorderState *)heap_caps_calloc(total_mbs, sizeof(H264MbBorderState), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  DctSigs    = (H264MbDctSig *)heap_caps_aligned_alloc(16, total_mbs * sizeof(H264MbDctSig), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  size_t blk_row_sz = (size_t)MbW * 64U * sizeof(int16_t);  // <= 15.0 KB each so all fit in fragmented internal L1 SRAM!
  TopY0      = (int16_t (*)[64])AllocPreferInternalSram(blk_row_sz);
  TopY1      = (int16_t (*)[64])AllocPreferInternalSram(blk_row_sz);
  TopCb      = (int16_t (*)[64])AllocPreferInternalSram(blk_row_sz);
  TopCr      = (int16_t (*)[64])AllocPreferInternalSram(blk_row_sz);
  TopMeta    = (TopHalfMeta *)AllocPreferInternalSram((size_t)MbW * sizeof(TopHalfMeta));
  RowSkip    = (uint8_t *)AllocPreferInternalSram(MbW);
  RowSigs    = (H264MbDctSig *)AllocPreferInternalSramAligned16((size_t)MbW * sizeof(H264MbDctSig));
  BotHalf    = (JpegHalfMbDct *)AllocPreferInternalSram(sizeof(JpegHalfMbDct));
  Jctx       = (JpegParseCtx *)AllocPreferInternalSram(sizeof(JpegParseCtx));
  LocalMb    = (JpegFullMbDct *)AllocPreferInternalSram(sizeof(JpegFullMbDct));
  size_t ring_rows = (MidMbY < kS0RingRows) ? MidMbY : kS0RingRows;
  Slice0Mbs  = (JpegFullMbDct *)heap_caps_malloc(ring_rows * (size_t)MbW * sizeof(JpegFullMbDct), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  Slice0Skip = (uint8_t *)heap_caps_calloc(total_mbs, 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!Borders || !DctSigs || !TopY0 || !TopY1 || !TopCb || !TopCr || !TopMeta || !RowSkip || !RowSigs || !BotHalf || !Jctx || !LocalMb || !Slice0Mbs || !Slice0Skip) {
    Serial.println(F("[H264_JPG] Allocation failed!"));
    Free();
    return false;
  }
  memset(DctSigs, 0, total_mbs * sizeof(H264MbDctSig));
  AllSram = esp_ptr_internal(TopY0) && esp_ptr_internal(TopY1) && esp_ptr_internal(TopCb) &&
            esp_ptr_internal(TopCr) && esp_ptr_internal(TopMeta) && esp_ptr_internal(RowSkip) &&
            esp_ptr_internal(BotHalf) && esp_ptr_internal(Jctx) && esp_ptr_internal(LocalMb);

  for (int s = 0; s < 2; s++) {
    size_t rbsp_cap = (s == 0) ? 327680 : 163840;  // 320 KB + 160 KB PSRAM caps support high-detail QP 15-19 frames without overflow
    Slices[s].TopNzY       = (uint8_t *)calloc(MbW * 4, 1);
    Slices[s].TopNzCb      = (uint8_t *)calloc(MbW * 2, 1);
    Slices[s].TopNzCr      = (uint8_t *)calloc(MbW * 2, 1);
    Slices[s].TopIsI4x4    = (uint8_t *)calloc(MbW, 1);
    Slices[s].TopI4x4Modes = (uint8_t *)calloc(MbW * 4, 1);
    Slices[s].MbScratch    = (H264MbEncodeScratch *)AllocPreferInternalSram(sizeof(H264MbEncodeScratch));
    Slices[s].RbspCap      = rbsp_cap;
    Slices[s].RbspBuf      = (uint8_t *)heap_caps_malloc(rbsp_cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!Slices[s].TopNzY || !Slices[s].TopNzCb || !Slices[s].TopNzCr || !Slices[s].TopIsI4x4 || !Slices[s].TopI4x4Modes || !Slices[s].MbScratch || !Slices[s].RbspBuf) {
      Serial.println(F("[H264_JPG] Slice buffer allocation failed!"));
      Free();
      return false;
    }
  }

  WorkStartSem = xSemaphoreCreateBinary();
  WorkDoneSem  = xSemaphoreCreateBinary();
  WorkerExit = false;
  if (!WorkStartSem || !WorkDoneSem ||
      xTaskCreatePinnedToCore(H264JpegCore0Entry, "H264JpgC0", 6144, this, 1, &WorkerTask, 0) != pdPASS) {
    Serial.println(F("[H264_JPG] Core 0 worker creation failed!"));
    WorkerTask = NULL;
    Free();
    return false;
  }

  Initialized = true;
  Serial.printf("[H264_JPG] Compressed-Domain JPEG-DCT->H.264 ready: %ux%u (coded %ux%u, L%u.%u, all_sram=%d, free_sram=%u KB, free_psram=%u KB)\n",
                Width, Height, Width, CodedHeight, LevelIdc / 10, LevelIdc % 10,
                (int)AllSram,
                (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) / 1024),
                (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024));
  return true;
}

void H264JpegDctEncoder::Free() {
  if (WorkerTask && WorkStartSem && WorkDoneSem) {
    WorkerExit = true;
    xSemaphoreGive(WorkStartSem);
    xSemaphoreTake(WorkDoneSem, pdMS_TO_TICKS(500));
    WorkerTask = NULL;
  }
  if (WorkStartSem) { vSemaphoreDelete(WorkStartSem); WorkStartSem = NULL; }
  if (WorkDoneSem)  { vSemaphoreDelete(WorkDoneSem);  WorkDoneSem = NULL; }

  if (Borders)    { free(Borders);    Borders = NULL; }
  if (DctSigs)    { free(DctSigs);    DctSigs = NULL; }
  if (TopY0)      { free(TopY0);      TopY0 = NULL; }
  if (TopY1)      { free(TopY1);      TopY1 = NULL; }
  if (TopCb)      { free(TopCb);      TopCb = NULL; }
  if (TopCr)      { free(TopCr);      TopCr = NULL; }
  if (TopMeta)    { free(TopMeta);    TopMeta = NULL; }
  if (RowSkip)    { free(RowSkip);    RowSkip = NULL; }
  if (RowSigs)    { free(RowSigs);    RowSigs = NULL; }
  if (BotHalf)    { free(BotHalf);    BotHalf = NULL; }
  if (Jctx)       { free(Jctx);       Jctx = NULL; }
  if (LocalMb)    { free(LocalMb);    LocalMb = NULL; }
  if (Slice0Mbs)  { free(Slice0Mbs);  Slice0Mbs = NULL; }
  if (Slice0Skip) { free(Slice0Skip); Slice0Skip = NULL; }
  AllSram = false;

  for (int s = 0; s < 2; s++) {
    if (Slices[s].TopNzY)       { free(Slices[s].TopNzY);       Slices[s].TopNzY = NULL; }
    if (Slices[s].TopNzCb)      { free(Slices[s].TopNzCb);      Slices[s].TopNzCb = NULL; }
    if (Slices[s].TopNzCr)      { free(Slices[s].TopNzCr);      Slices[s].TopNzCr = NULL; }
    if (Slices[s].TopIsI4x4)    { free(Slices[s].TopIsI4x4);    Slices[s].TopIsI4x4 = NULL; }
    if (Slices[s].TopI4x4Modes) { free(Slices[s].TopI4x4Modes); Slices[s].TopI4x4Modes = NULL; }
    if (Slices[s].MbScratch)    { free(Slices[s].MbScratch);    Slices[s].MbScratch = NULL; }
    if (Slices[s].RbspBuf)      { free(Slices[s].RbspBuf);      Slices[s].RbspBuf = NULL; }
  }
  Initialized = false;
}

void __attribute__((optimize("O2")))
H264JpegDctEncoder::EncodeCodedMb(int slice_idx, uint16_t mbx, uint16_t mby, uint16_t mby_start,
                                  const JpegFullMbDct &mb, bool is_idr, bool is_420,
                                  uint8_t qp, H264BitWriter *bw) {
  H264JpegSliceCtx &sc = Slices[slice_idx];

  bool slice_has_top  = (mby > mby_start);
  bool slice_has_left = (mbx > 0);
  uint32_t mb_idx = (uint32_t)mby * MbW + mbx;
  // Hybrid zero-drift + seamless perimeter prediction (constrained_intra_pred_flag = 0):
  // - DC predictor always uses adjacent neighbors (even P_SKIP) so moving edges blend smoothly into stationary walls (never jumping to 128 gray!)
  // - Directional Vertical/Horizontal modes are only chosen when that neighbor is also coded Intra in this frame (zero P_SKIP deblocking streak!)
  bool has_top    = slice_has_top;
  bool has_left   = slice_has_left;
  bool intra_top  = slice_has_top  && (is_idr || !Slice0Skip[mb_idx - MbW]);
  bool intra_left = slice_has_left && (is_idr || !Slice0Skip[mb_idx - 1]);
  const H264MbBorderState *top_b  = has_top  ? &Borders[mb_idx - MbW] : NULL;
  const H264MbBorderState *left_b = has_left ? &Borders[mb_idx - 1]   : NULL;

  // 1. Exact 3-mode I_16x16 (0=Vertical, 1=Horizontal, 2=DC) spatial predictors in 4x4 H.264 DCT space!
  uint32_t top_sum = 0, left_sum = 0;
  int32_t th4[4][4], lh4[4][4];
  if (has_top) {
    for (int bx = 0; bx < 4; bx++) {
      const uint8_t *t = top_b->bot_y + bx * 4;
      top_sum += (uint32_t)t[0] + t[1] + t[2] + t[3];
      if (intra_top) {
        int32_t s0 = (int32_t)t[0] + t[3], s3 = (int32_t)t[0] - t[3];
        int32_t s1 = (int32_t)t[1] + t[2], s2 = (int32_t)t[1] - t[2];
        th4[bx][0] = 4 * (s0 + s1);
        th4[bx][1] = 4 * ((s3 << 1) + s2);
        th4[bx][2] = 4 * (s0 - s1);
        th4[bx][3] = 4 * (s3 - (s2 << 1));
      }
    }
  }
  if (has_left) {
    for (int by = 0; by < 4; by++) {
      const uint8_t *l = left_b->right_y + by * 4;
      left_sum += (uint32_t)l[0] + l[1] + l[2] + l[3];
      if (intra_left) {
        int32_t s0 = (int32_t)l[0] + l[3], s3 = (int32_t)l[0] - l[3];
        int32_t s1 = (int32_t)l[1] + l[2], s2 = (int32_t)l[1] - l[2];
        lh4[by][0] = 4 * (s0 + s1);
        lh4[by][1] = 4 * ((s3 << 1) + s2);
        lh4[by][2] = 4 * (s0 - s1);
        lh4[by][3] = 4 * (s3 - (s2 << 1));
      }
    }
  }

  uint8_t p_dc = 128;
  if (has_top && has_left) {
    p_dc = (uint8_t)((top_sum + left_sum + 16U) >> 5);
  } else if (has_top) {
    p_dc = (uint8_t)((top_sum + 8U) >> 4);
  } else if (has_left) {
    p_dc = (uint8_t)((left_sum + 8U) >> 4);
  }
  int32_t luma_dc_bias = 16 * (128 - (int32_t)p_dc);

  // 2. Direct Q12 fused 8x8 DCT -> sixteen 4x4 H.264 blocks + DCT-domain 3-mode cost & variance AQ metrics
  H264MbEncodeScratch &ms = *sc.MbScratch;
  int32_t (*w16)[4][16] = ms.w16;
  uint32_t cost_dc = 0, cost_vert = 0, cost_horz = 0;
  int32_t dc_min = 0x7FFFFFFF, dc_max = -0x7FFFFFFF;
  uint32_t ac_l1 = 0;
  for (int q = 0; q < 4; q++) {
    int qy = (q >> 1) * 2;
    int qx = (q & 1) * 2;
    int32_t w4[2][2][16];
    FusedLuma8x8To4x4x4(mb.y[q], mb.y_rmask[q], w4);
    for (int sy = 0; sy < 2; sy++) {
      for (int sx = 0; sx < 2; sx++) {
        int by = qy + sy, bx = qx + sx;
        int32_t *dst_w = w16[by][bx];
        memcpy(dst_w, w4[sy][sx], 16 * sizeof(int32_t));
        int32_t w0 = dst_w[0];
        if (w0 < dc_min) dc_min = w0;
        if (w0 > dc_max) dc_max = w0;
        uint32_t row0_mag = Abs32(dst_w[1]) + Abs32(dst_w[2]) + Abs32(dst_w[3]);
        uint32_t col0_mag = Abs32(dst_w[4]) + Abs32(dst_w[8]) + Abs32(dst_w[12]);
        ac_l1 += row0_mag + col0_mag;
        cost_dc += Abs32(w0 + luma_dc_bias) + row0_mag + col0_mag;
        if (intra_top) {
          cost_vert += Abs32(w0 + 2048 - th4[bx][0]) +
                       Abs32(dst_w[1] - th4[bx][1]) +
                       Abs32(dst_w[2] - th4[bx][2]) +
                       Abs32(dst_w[3] - th4[bx][3]) + col0_mag;
        }
        if (intra_left) {
          cost_horz += Abs32(w0 + 2048 - lh4[by][0]) +
                       Abs32(dst_w[4]  - lh4[by][1]) +
                       Abs32(dst_w[8]  - lh4[by][2]) +
                       Abs32(dst_w[12] - lh4[by][3]) + row0_mag;
        }
      }
    }
  }

  int best_mode = 2;  // DC
  uint32_t best_cost = cost_dc;
  if (intra_top && cost_vert < best_cost) {
    best_cost = cost_vert;
    best_mode = 0;    // Vertical
  }
  if (intra_left && cost_horz < best_cost) {
    best_cost = cost_horz;
    best_mode = 1;    // Horizontal
  }

  // Per-macroblock Edge & Variance Adaptive Quantization (mb_qp_delta):
  // Sharp contours/rods/text get -2..-3 QP (down to QP 15, ~45% finer Qstep!), while flat high-gain walls avoid wasting bits on grain!
  int32_t dc_spread = dc_max - dc_min;
  int eff_qp_i = (int)qp;
  if (dc_spread >= 320) {
    eff_qp_i -= 3;
  } else if (dc_spread >= 160 || ac_l1 >= 1200U) {
    eff_qp_i -= 1;
  } else if (dc_spread < 80 && ac_l1 < 420U && SensorGainX16 >= 144U) {
    eff_qp_i += 1;
  }
  if (eff_qp_i < 15) eff_qp_i = 15;
  if (eff_qp_i > 29) eff_qp_i = 29;
  uint8_t eff_qp = (uint8_t)eff_qp_i;

  int qp_div6 = eff_qp / 6, qp_mod6 = eff_qp % 6;
  int qbits = 15 + qp_div6;
  // Use 0.428 AC rounding (instead of raw-pixel 0.333 deadzone) to avoid double-deadzoning already-JPEG-quantized AC detail!
  uint32_t f_intra = (3UL << qbits) / 7U;
  int qbits_dc = qbits + 1;
  uint32_t f_dc = (1UL << qbits_dc) / 3U;

  // PPS sets chroma_qp_index_offset = -2 -> ITU-T H.264 §8.5.8 derives chroma qP_I from macroblock QPY (eff_qp)
  int qpi = (eff_qp >= 2) ? ((int)eff_qp - 2) : 0;
  int cqp = kChromaQp[qpi];
  int cqp_div6 = cqp / 6, cqp_mod6 = cqp % 6;
  int cqbits = 15 + cqp_div6;
  uint32_t cf_intra = (3UL << cqbits) / 7U;
  int cqbits_dc = cqbits + 1;
  uint32_t cf_dc = (1UL << cqbits_dc) / 3U;

  H264MbBorderState new_b = {};
  bool use_i4x4 = false;
  uint8_t i4_modes[4][4];
  uint8_t y_i4_nz[16];
  uint8_t cbp_luma4 = 0;

  // 3A. Compressed-Domain Intra_4x4 (modes 0=Vert, 1=Horz, 2=DC) on medium/high-contrast edge macroblocks (eliminates 16x16 mosquito halos!)
  if (dc_spread >= 320) {
    uint8_t sub_bot[4][4][4];
    uint8_t sub_right[4][4][4];
    uint32_t cost_i4 = 0;
    int16_t (*y_i4_q)[16] = ms.y_i4_q;

    for (int blk = 0; blk < 16; blk++) {
      int bx = kLumaBlkX[blk], by = kLumaBlkY[blk];
      bool b_has_top    = (by > 0) || has_top;
      bool b_has_left   = (bx > 0) || has_left;
      bool b_intra_top  = (by > 0) || intra_top;
      bool b_intra_left = (bx > 0) || intra_left;
      const uint8_t *t4 = (by > 0) ? sub_bot[by - 1][bx]   : (has_top  ? (top_b->bot_y + bx * 4)    : NULL);
      const uint8_t *l4 = (bx > 0) ? sub_right[by][bx - 1] : (has_left ? (left_b->right_y + by * 4) : NULL);

      uint32_t ts = b_has_top  ? ((uint32_t)t4[0] + t4[1] + t4[2] + t4[3]) : 0U;
      uint32_t ls = b_has_left ? ((uint32_t)l4[0] + l4[1] + l4[2] + l4[3]) : 0U;
      uint8_t dc4 = 128U;
      if (b_has_top && b_has_left) dc4 = (uint8_t)((ts + ls + 4U) >> 3);
      else if (b_has_top)          dc4 = (uint8_t)((ts + 2U) >> 2);
      else if (b_has_left)         dc4 = (uint8_t)((ls + 2U) >> 2);

      const int32_t *sw = w16[by][bx];
      uint32_t r0_mag = Abs32(sw[1]) + Abs32(sw[2]) + Abs32(sw[3]);
      uint32_t c0_mag = Abs32(sw[4]) + Abs32(sw[8]) + Abs32(sw[12]);
      int32_t dc_bias4 = 16 * (128 - (int32_t)dc4);
      uint32_t b_best_cost = Abs32(sw[0] + dc_bias4) + r0_mag + c0_mag;
      uint8_t b_mode = 2U;  // DC

      int32_t b_th[4], b_lh[4];
      if (b_intra_top) {
        int32_t s0 = (int32_t)t4[0] + t4[3], s3 = (int32_t)t4[0] - t4[3];
        int32_t s1 = (int32_t)t4[1] + t4[2], s2 = (int32_t)t4[1] - t4[2];
        b_th[0] = 4 * (s0 + s1);
        b_th[1] = 4 * ((s3 << 1) + s2);
        b_th[2] = 4 * (s0 - s1);
        b_th[3] = 4 * (s3 - (s2 << 1));
        uint32_t cv = Abs32(sw[0] + 2048 - b_th[0]) + Abs32(sw[1] - b_th[1]) +
                      Abs32(sw[2] - b_th[2]) + Abs32(sw[3] - b_th[3]) + c0_mag;
        if (cv < b_best_cost) { b_best_cost = cv; b_mode = 0U; }
      }
      if (b_intra_left) {
        int32_t s0 = (int32_t)l4[0] + l4[3], s3 = (int32_t)l4[0] - l4[3];
        int32_t s1 = (int32_t)l4[1] + l4[2], s2 = (int32_t)l4[1] - l4[2];
        b_lh[0] = 4 * (s0 + s1);
        b_lh[1] = 4 * ((s3 << 1) + s2);
        b_lh[2] = 4 * (s0 - s1);
        b_lh[3] = 4 * (s3 - (s2 << 1));
        uint32_t ch = Abs32(sw[0] + 2048 - b_lh[0]) + Abs32(sw[4] - b_lh[1]) +
                      Abs32(sw[8] - b_lh[2]) + Abs32(sw[12] - b_lh[3]) + r0_mag;
        if (ch < b_best_cost) { b_best_cost = ch; b_mode = 1U; }
      }

      i4_modes[by][bx] = b_mode;
      cost_i4 += b_best_cost;

      int32_t rw[16];
      memcpy(rw, sw, sizeof(rw));
      if (b_mode == 0U) {
        rw[0] = rw[0] + 2048 - b_th[0]; rw[1] -= b_th[1]; rw[2] -= b_th[2]; rw[3] -= b_th[3];
      } else if (b_mode == 1U) {
        rw[0] = rw[0] + 2048 - b_lh[0]; rw[4] -= b_lh[1]; rw[8] -= b_lh[2]; rw[12] -= b_lh[3];
      } else {
        rw[0] += dc_bias4;
      }

      uint8_t nz = 0;
      bool has_ac = false;
      for (int k = 0; k < 16; k++) {
        uint8_t pos = kZigZag4x4[k];
        int16_t qv = Quant32(rw[pos], kMf[qp_mod6][kPosType[pos]], qbits, f_intra);
        y_i4_q[blk][k] = qv;
        if (qv != 0) {
          nz++;
          if (k > 0) has_ac = true;
        }
      }
      y_i4_nz[blk] = nz;
      if (nz > 0) cbp_luma4 |= (uint8_t)(1U << (blk >> 2));

      if (!has_ac) {
        int32_t d = (nz > 0) ? (((((int32_t)y_i4_q[blk][0] * kLevelScale[qp_mod6][0]) << qp_div6) + 32) >> 6) : 0;
        if (b_mode == 0U) {
          uint8_t r3 = ClampU8((int32_t)t4[3] + d);
          for (int r = 0; r < 4; r++) sub_right[by][bx][r] = r3;
          for (int c = 0; c < 4; c++) sub_bot[by][bx][c]   = ClampU8((int32_t)t4[c] + d);
        } else if (b_mode == 1U) {
          for (int r = 0; r < 4; r++) sub_right[by][bx][r] = ClampU8((int32_t)l4[r] + d);
          uint8_t b3 = ClampU8((int32_t)l4[3] + d);
          for (int c = 0; c < 4; c++) sub_bot[by][bx][c]   = b3;
        } else {
          uint8_t v = ClampU8((int32_t)dc4 + d);
          for (int i = 0; i < 4; i++) { sub_right[by][bx][i] = v; sub_bot[by][bx][i] = v; }
        }
      } else {
        uint8_t pred4[16];
        if (b_mode == 0U) {
          for (int r = 0; r < 4; r++) memcpy(pred4 + r * 4, t4, 4);
        } else if (b_mode == 1U) {
          for (int r = 0; r < 4; r++) memset(pred4 + r * 4, l4[r], 4);
        } else {
          memset(pred4, dc4, 16);
        }
        int32_t idct_in[16] = {0};
        for (int k = 0; k < 16; k++) {
          int16_t qv = y_i4_q[blk][k];
          if (qv != 0) {
            uint8_t pos = kZigZag4x4[k];
            idct_in[pos] = ((int32_t)qv * kLevelScale[qp_mod6][kPosType[pos]]) << qp_div6;
          }
        }
        uint8_t rec4[16];
        InverseDct4x4BlockPred(idct_in, pred4, rec4);
        for (int r = 0; r < 4; r++) sub_right[by][bx][r] = rec4[r * 4 + 3];
        for (int c = 0; c < 4; c++) sub_bot[by][bx][c]   = rec4[12 + c];
      }
    }

    if (cost_i4 + 1024U < best_cost) {
      use_i4x4 = true;
      for (int by = 0; by < 4; by++) {
        for (int r = 0; r < 4; r++) new_b.right_y[by * 4 + r] = sub_right[by][3][r];
      }
      for (int bx = 0; bx < 4; bx++) {
        for (int c = 0; c < 4; c++) new_b.bot_y[bx * 4 + c]   = sub_bot[3][bx][c];
      }
    }
  }

  int16_t y_dc_q[16];
  int16_t (*y_ac_q)[15] = ms.y_ac_q;
  uint8_t y_ac_nz[16];
  bool any_y_ac = false;

  if (!use_i4x4) {
    // 3B. Smooth / directional gradient macroblock: I_16x16 4x4 Hadamard DC + 7-subblock border reconstruction
    int32_t y_dc_mat[16];
    for (int by = 0; by < 4; by++) {
      for (int bx = 0; bx < 4; bx++) {
        uint8_t blk = kZOrderBlk[by][bx];
        int32_t *w = w16[by][bx];
        if (best_mode == 0) {
          w[0] = w[0] + 2048 - th4[bx][0];
          w[1] -= th4[bx][1];
          w[2] -= th4[bx][2];
          w[3] -= th4[bx][3];
        } else if (best_mode == 1) {
          w[0]  = w[0] + 2048 - lh4[by][0];
          w[4]  -= lh4[by][1];
          w[8]  -= lh4[by][2];
          w[12] -= lh4[by][3];
        } else {
          w[0] += luma_dc_bias;
        }
        y_dc_mat[by * 4 + bx] = w[0];

        uint8_t nz = 0;
        for (int k = 1; k < 16; k++) {
          uint8_t pos = kZigZag4x4[k];
          int16_t qv = Quant32(w[pos], kMf[qp_mod6][kPosType[pos]], qbits, f_intra);
          y_ac_q[blk][k - 1] = qv;
          if (qv != 0) nz++;
        }
        y_ac_nz[blk] = nz;
        if (nz > 0) any_y_ac = true;
      }
    }

    int32_t dc_had[16];
    Hadamard4x4(y_dc_mat, dc_had, true);
    int32_t y_dc_q_mat[16];
    for (int k = 0; k < 16; k++) {
      uint8_t pos = kZigZag4x4[k];
      int16_t qv = Quant32(dc_had[pos], kMf[qp_mod6][0], qbits_dc, f_dc);
      y_dc_q[k] = qv;
      y_dc_q_mat[pos] = qv;
    }

    int32_t dc_inv[16];
    Hadamard4x4(y_dc_q_mat, dc_inv, false);
    int scale_dc = kLevelScale[qp_mod6][0];
    int shift_dc = qp_div6 - 2;

    static const uint8_t kBorderLumaBlks[7] = { 5, 7, 10, 11, 13, 14, 15 };
    for (int bi = 0; bi < 7; bi++) {
      uint8_t blk = kBorderLumaBlks[bi];
      int bx = kLumaBlkX[blk], by = kLumaBlkY[blk];
      uint8_t pred4[16];
      if (best_mode == 0) {
        for (int r = 0; r < 4; r++) memcpy(pred4 + r * 4, top_b->bot_y + bx * 4, 4);
      } else if (best_mode == 1) {
        for (int r = 0; r < 4; r++) memset(pred4 + r * 4, left_b->right_y[by * 4 + r], 4);
      } else {
        memset(pred4, p_dc, 16);
      }

      int32_t dc_val = (dc_inv[by * 4 + bx] * scale_dc) << shift_dc;
      if (y_ac_nz[blk] == 0) {
        int32_t d = (dc_val + 32) >> 6;
        if (bx == 3) {
          for (int r = 0; r < 4; r++) new_b.right_y[by * 4 + r] = ClampU8((int32_t)pred4[r * 4 + 3] + d);
        }
        if (by == 3) {
          for (int c = 0; c < 4; c++) new_b.bot_y[bx * 4 + c]   = ClampU8((int32_t)pred4[12 + c]    + d);
        }
      } else {
        int32_t idct_in[16] = {0};
        idct_in[0] = dc_val;
        for (int k = 1; k < 16; k++) {
          int16_t qv = y_ac_q[blk][k - 1];
          if (qv != 0) {
            uint8_t pos = kZigZag4x4[k];
            idct_in[pos] = ((int32_t)qv * kLevelScale[qp_mod6][kPosType[pos]]) << qp_div6;
          }
        }
        uint8_t rec4[16];
        InverseDct4x4BlockPred(idct_in, pred4, rec4);
        if (bx == 3) {
          for (int r = 0; r < 4; r++) new_b.right_y[by * 4 + r] = rec4[r * 4 + 3];
        }
        if (by == 3) {
          for (int c = 0; c < 4; c++) new_b.bot_y[bx * 4 + c]   = rec4[12 + c];
        }
      }
    }
  }

  // 4. Chroma Cb & Cr compressed-domain 4:2:2->4:2:0 fold + 3-mode (0=DC, 1=Horz, 2=Vert) DCT prediction + border recon
  int16_t cb_dc_q[4], cr_dc_q[4];
  int16_t (*cb_ac_q)[15] = ms.cb_ac_q;
  int16_t (*cr_ac_q)[15] = ms.cr_ac_q;
  uint8_t cb_ac_nz[4], cr_ac_nz[4];
  bool any_c_dc = false, any_c_ac = false;

  uint8_t cdc[2][4];
  int32_t ch_th4[2][2][4];
  int32_t ch_lh4[2][2][4];
  int32_t (*cw4_all)[4][16] = ms.cw4_all;
  uint32_t cost_c_dc = 0, cost_c_horz = 0, cost_c_vert = 0;

  for (int ch = 0; ch < 2; ch++) {
    const uint8_t *top_c  = has_top  ? ((ch == 0) ? top_b->bot_cb   : top_b->bot_cr)   : NULL;
    const uint8_t *left_c = has_left ? ((ch == 0) ? left_b->right_cb : left_b->right_cr) : NULL;
    uint16_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    if (has_top) {
      s0 = (uint16_t)top_c[0] + top_c[1] + top_c[2] + top_c[3];
      s1 = (uint16_t)top_c[4] + top_c[5] + top_c[6] + top_c[7];
      for (int cbx = 0; cbx < 2; cbx++) {
        const uint8_t *t = top_c + cbx * 4;
        int32_t a0 = (int32_t)t[0] + t[3], a3 = (int32_t)t[0] - t[3];
        int32_t a1 = (int32_t)t[1] + t[2], a2 = (int32_t)t[1] - t[2];
        ch_th4[ch][cbx][0] = 4 * (a0 + a1);
        ch_th4[ch][cbx][1] = 4 * ((a3 << 1) + a2);
        ch_th4[ch][cbx][2] = 4 * (a0 - a1);
        ch_th4[ch][cbx][3] = 4 * (a3 - (a2 << 1));
      }
    }
    if (has_left) {
      s2 = (uint16_t)left_c[0] + left_c[1] + left_c[2] + left_c[3];
      s3 = (uint16_t)left_c[4] + left_c[5] + left_c[6] + left_c[7];
      for (int cby = 0; cby < 2; cby++) {
        const uint8_t *l = left_c + cby * 4;
        int32_t a0 = (int32_t)l[0] + l[3], a3 = (int32_t)l[0] - l[3];
        int32_t a1 = (int32_t)l[1] + l[2], a2 = (int32_t)l[1] - l[2];
        ch_lh4[ch][cby][0] = 4 * (a0 + a1);
        ch_lh4[ch][cby][1] = 4 * ((a3 << 1) + a2);
        ch_lh4[ch][cby][2] = 4 * (a0 - a1);
        ch_lh4[ch][cby][3] = 4 * (a3 - (a2 << 1));
      }
    }

    if (has_top && has_left) {
      cdc[ch][0] = (uint8_t)((s0 + s2 + 4U) >> 3);
      cdc[ch][1] = (uint8_t)((s1 + 2U) >> 2);
      cdc[ch][2] = (uint8_t)((s3 + 2U) >> 2);
      cdc[ch][3] = (uint8_t)((s1 + s3 + 4U) >> 3);
    } else if (has_top) {
      cdc[ch][0] = cdc[ch][2] = (uint8_t)((s0 + 2U) >> 2);
      cdc[ch][1] = cdc[ch][3] = (uint8_t)((s1 + 2U) >> 2);
    } else if (has_left) {
      cdc[ch][0] = cdc[ch][1] = (uint8_t)((s2 + 2U) >> 2);
      cdc[ch][2] = cdc[ch][3] = (uint8_t)((s3 + 2U) >> 2);
    } else {
      cdc[ch][0] = cdc[ch][1] = cdc[ch][2] = cdc[ch][3] = 128;
    }

    int32_t (*cw4)[16] = cw4_all[ch];
    if (!is_420) {
      const int16_t (*csrc)[64] = (ch == 0) ? mb.cb : mb.cr;
      const uint16_t *crm       = (ch == 0) ? mb.cb_rmask : mb.cr_rmask;
      FusedChroma422To2x4x4(csrc[0], crm[0], &cw4[0]);
      FusedChroma422To2x4x4(csrc[1], crm[1], &cw4[2]);
    } else {
      int32_t tmp4[2][2][16];
      const int16_t *csrc = (ch == 0) ? mb.cb[0] : mb.cr[0];
      uint16_t crm        = (ch == 0) ? mb.cb_rmask[0] : mb.cr_rmask[0];
      FusedLuma8x8To4x4x4(csrc, crm, tmp4);
      memcpy(cw4[0], tmp4[0][0], 64);
      memcpy(cw4[1], tmp4[0][1], 64);
      memcpy(cw4[2], tmp4[1][0], 64);
      memcpy(cw4[3], tmp4[1][1], 64);
    }

    for (int b = 0; b < 4; b++) {
      int cbx = b & 1, cby = b >> 1;
      const int32_t *w = cw4[b];
      uint32_t r0_mag = Abs32(w[1]) + Abs32(w[2]) + Abs32(w[3]);
      uint32_t c0_mag = Abs32(w[4]) + Abs32(w[8]) + Abs32(w[12]);
      cost_c_dc += Abs32(w[0] + 16 * (128 - (int32_t)cdc[ch][b])) + r0_mag + c0_mag;
      if (intra_left) {
        cost_c_horz += Abs32(w[0] + 2048 - ch_lh4[ch][cby][0]) +
                       Abs32(w[4]  - ch_lh4[ch][cby][1]) +
                       Abs32(w[8]  - ch_lh4[ch][cby][2]) +
                       Abs32(w[12] - ch_lh4[ch][cby][3]) + r0_mag;
      }
      if (intra_top) {
        cost_c_vert += Abs32(w[0] + 2048 - ch_th4[ch][cbx][0]) +
                       Abs32(w[1] - ch_th4[ch][cbx][1]) +
                       Abs32(w[2] - ch_th4[ch][cbx][2]) +
                       Abs32(w[3] - ch_th4[ch][cbx][3]) + c0_mag;
      }
    }
  }

  // H.264 §8.3.4: intra_chroma_pred_mode 0=DC, 1=Horizontal, 2=Vertical
  int best_c_mode = 0;
  uint32_t best_c_cost = cost_c_dc;
  if (intra_left && cost_c_horz < best_c_cost) {
    best_c_cost = cost_c_horz;
    best_c_mode = 1;
  }
  if (intra_top && cost_c_vert < best_c_cost) {
    best_c_mode = 2;
  }

  for (int ch = 0; ch < 2; ch++) {
    const uint8_t *top_c  = has_top  ? ((ch == 0) ? top_b->bot_cb   : top_b->bot_cr)   : NULL;
    const uint8_t *left_c = has_left ? ((ch == 0) ? left_b->right_cb : left_b->right_cr) : NULL;
    int32_t (*cw4)[16]  = cw4_all[ch];
    int16_t *dc_q       = (ch == 0) ? cb_dc_q : cr_dc_q;
    int16_t (*ac_q)[15] = (ch == 0) ? cb_ac_q : cr_ac_q;
    uint8_t *ac_nz      = (ch == 0) ? cb_ac_nz : cr_ac_nz;

    int32_t c_dc[4];
    for (int b = 0; b < 4; b++) {
      int cbx = b & 1, cby = b >> 1;
      int32_t *w = cw4[b];
      if (best_c_mode == 1) {
        w[0]  = w[0] + 2048 - ch_lh4[ch][cby][0];
        w[4]  -= ch_lh4[ch][cby][1];
        w[8]  -= ch_lh4[ch][cby][2];
        w[12] -= ch_lh4[ch][cby][3];
      } else if (best_c_mode == 2) {
        w[0] = w[0] + 2048 - ch_th4[ch][cbx][0];
        w[1] -= ch_th4[ch][cbx][1];
        w[2] -= ch_th4[ch][cbx][2];
        w[3] -= ch_th4[ch][cbx][3];
      } else {
        w[0] += 16 * (128 - (int32_t)cdc[ch][b]);
      }
      c_dc[b] = w[0];
      uint8_t nz = 0;
      for (int k = 1; k < 16; k++) {
        uint8_t pos = kZigZag4x4[k];
        int16_t qv = Quant32(w[pos], kMf[cqp_mod6][kPosType[pos]], cqbits, cf_intra);
        ac_q[b][k - 1] = qv;
        if (qv != 0) nz++;
      }
      ac_nz[b] = nz;
      if (nz > 0) any_c_ac = true;
    }

    int32_t h0 = (c_dc[0] + c_dc[1]) + (c_dc[2] + c_dc[3]);
    int32_t h1 = (c_dc[0] - c_dc[1]) + (c_dc[2] - c_dc[3]);
    int32_t h2 = (c_dc[0] + c_dc[1]) - (c_dc[2] + c_dc[3]);
    int32_t h3 = (c_dc[0] - c_dc[1]) - (c_dc[2] - c_dc[3]);
    dc_q[0] = Quant32(h0, kMf[cqp_mod6][0], cqbits_dc, cf_dc);
    dc_q[1] = Quant32(h1, kMf[cqp_mod6][0], cqbits_dc, cf_dc);
    dc_q[2] = Quant32(h2, kMf[cqp_mod6][0], cqbits_dc, cf_dc);
    dc_q[3] = Quant32(h3, kMf[cqp_mod6][0], cqbits_dc, cf_dc);
    if (dc_q[0] || dc_q[1] || dc_q[2] || dc_q[3]) any_c_dc = true;

    int32_t ih[4];
    ih[0] = ((int32_t)dc_q[0] + dc_q[1]) + ((int32_t)dc_q[2] + dc_q[3]);
    ih[1] = ((int32_t)dc_q[0] - dc_q[1]) + ((int32_t)dc_q[2] - dc_q[3]);
    ih[2] = ((int32_t)dc_q[0] + dc_q[1]) - ((int32_t)dc_q[2] + dc_q[3]);
    ih[3] = ((int32_t)dc_q[0] - dc_q[1]) - ((int32_t)dc_q[2] - dc_q[3]);
    int cscale_dc = kLevelScale[cqp_mod6][0];

    uint8_t *dst_bot   = (ch == 0) ? new_b.bot_cb   : new_b.bot_cr;
    uint8_t *dst_right = (ch == 0) ? new_b.right_cb : new_b.right_cr;
    for (int b = 1; b < 4; b++) {  // b=0 is interior; only b=1,2,3 touch right/bottom border
      int cbx = b & 1, cby = b >> 1;
      uint8_t cpred4[16];
      if (best_c_mode == 1) {
        for (int r = 0; r < 4; r++) memset(cpred4 + r * 4, left_c[cby * 4 + r], 4);
      } else if (best_c_mode == 2) {
        for (int r = 0; r < 4; r++) memcpy(cpred4 + r * 4, top_c + cbx * 4, 4);
      } else {
        memset(cpred4, cdc[ch][b], 16);
      }

      int32_t dc_val = ((ih[b] * cscale_dc) << cqp_div6) >> 1;
      if (ac_nz[b] == 0) {
        int32_t d = (dc_val + 32) >> 6;
        if (cbx == 1) {
          for (int r = 0; r < 4; r++) dst_right[cby * 4 + r] = ClampU8((int32_t)cpred4[r * 4 + 3] + d);
        }
        if (cby == 1) {
          for (int c = 0; c < 4; c++) dst_bot[cbx * 4 + c]   = ClampU8((int32_t)cpred4[12 + c]    + d);
        }
      } else {
        int32_t idct_in[16] = {0};
        idct_in[0] = dc_val;
        for (int k = 1; k < 16; k++) {
          int16_t qv = ac_q[b][k - 1];
          if (qv != 0) {
            uint8_t pos = kZigZag4x4[k];
            idct_in[pos] = ((int32_t)qv * kLevelScale[cqp_mod6][kPosType[pos]]) << cqp_div6;
          }
        }
        uint8_t rec4[16];
        InverseDct4x4BlockPred(idct_in, cpred4, rec4);
        if (cbx == 1) {
          for (int r = 0; r < 4; r++) dst_right[cby * 4 + r] = rec4[r * 4 + 3];
        }
        if (cby == 1) {
          for (int c = 0; c < 4; c++) dst_bot[cbx * 4 + c]   = rec4[12 + c];
        }
      }
    }
  }
  Borders[mb_idx] = new_b;

  // 5. Write CAVLC bitstream (Hybrid Intra_4x4 on sharp edges / Intra_16x16 on gradients + per-MB mb_qp_delta AQ!)
  int cbp_chroma = any_c_ac ? 2 : (any_c_dc ? 1 : 0);
  uint8_t cur_nz_y[4][4] = {{0}};

  if (use_i4x4) {
    bw_put_ue(bw, is_idr ? 0U : 5U);  // mb_type: 0 = I_4x4 in I-slice, 5 = I_4x4 in P-slice
    for (int blk = 0; blk < 16; blk++) {
      int bx = kLumaBlkX[blk], by = kLumaBlkY[blk];
      int left_m = (bx > 0) ? (int)i4_modes[by][bx - 1]
                            : (slice_has_left ? (sc.LeftIsI4x4 ? (int)sc.LeftI4x4Modes[by] : 2) : -1);
      int top_m  = (by > 0) ? (int)i4_modes[by - 1][bx]
                            : (slice_has_top  ? (sc.TopIsI4x4[mbx] ? (int)sc.TopI4x4Modes[mbx * 4 + bx] : 2) : -1);
      int pred_m = (left_m < 0 || top_m < 0) ? 2 : ((left_m < top_m) ? left_m : top_m);
      int cur_m  = (int)i4_modes[by][bx];
      if (cur_m == pred_m) {
        bw_put(bw, 1, 1);
      } else {
        bw_put(bw, 0, 1);
        uint32_t rem = (cur_m < pred_m) ? (uint32_t)cur_m : (uint32_t)(cur_m - 1);
        bw_put(bw, rem, 3);
      }
    }
    bw_put_ue(bw, (uint32_t)best_c_mode);
    uint8_t full_cbp = (uint8_t)((cbp_chroma << 4) | cbp_luma4);
    bw_put_ue(bw, kIntra4x4CbpToCodeNum[full_cbp]);

    if (cbp_luma4 != 0 || cbp_chroma != 0) {
      bw_put_se(bw, (int32_t)eff_qp - (int32_t)sc.CurrQp);
      sc.CurrQp = eff_qp;

      for (int q = 0; q < 4; q++) {
        if (cbp_luma4 & (1U << q)) {
          for (int sub = 0; sub < 4; sub++) {
            int blk = (q << 2) + sub;
            int bx = kLumaBlkX[blk], by = kLumaBlkY[blk];
            bool hl = (bx > 0) || slice_has_left;
            bool ht = (by > 0) || slice_has_top;
            uint8_t nA = (bx > 0) ? cur_nz_y[by][bx - 1] : sc.LeftNzY[by];
            uint8_t nB = (by > 0) ? cur_nz_y[by - 1][bx] : sc.TopNzY[mbx * 4 + bx];
            H264EncodeCavlcBlock(bw, ms.y_i4_q[blk], 16, CalcNc(hl, nA, ht, nB));
            cur_nz_y[by][bx] = y_i4_nz[blk];
          }
        }
      }
    }
    sc.LeftIsI4x4 = 1U;
    sc.TopIsI4x4[mbx] = 1U;
    for (int i = 0; i < 4; i++) {
      sc.LeftI4x4Modes[i] = i4_modes[i][3];
      sc.TopI4x4Modes[mbx * 4 + i] = i4_modes[3][i];
    }
  } else {
    int cbp_luma = any_y_ac ? 1 : 0;
    uint32_t i_mb_type = 1U + (uint32_t)best_mode + 4U * (uint32_t)cbp_chroma + 12U * (uint32_t)cbp_luma;
    bw_put_ue(bw, is_idr ? i_mb_type : (i_mb_type + 5U));
    bw_put_ue(bw, (uint32_t)best_c_mode);
    bw_put_se(bw, (int32_t)eff_qp - (int32_t)sc.CurrQp);
    sc.CurrQp = eff_qp;

    int nC_dc = CalcNc(slice_has_left, sc.LeftNzY[0], slice_has_top, sc.TopNzY[mbx * 4 + 0]);
    H264EncodeCavlcBlock(bw, y_dc_q, 16, nC_dc);

    if (cbp_luma) {
      for (int blk = 0; blk < 16; blk++) {
        int bx = kLumaBlkX[blk], by = kLumaBlkY[blk];
        bool hl = (bx > 0) || slice_has_left;
        bool ht = (by > 0) || slice_has_top;
        uint8_t nA = (bx > 0) ? cur_nz_y[by][bx - 1] : sc.LeftNzY[by];
        uint8_t nB = (by > 0) ? cur_nz_y[by - 1][bx] : sc.TopNzY[mbx * 4 + bx];
        H264EncodeCavlcBlock(bw, y_ac_q[blk], 15, CalcNc(hl, nA, ht, nB));
        cur_nz_y[by][bx] = y_ac_nz[blk];
      }
    }
    sc.LeftIsI4x4 = 0U;
    sc.TopIsI4x4[mbx] = 0U;
  }

  for (int i = 0; i < 4; i++) {
    sc.LeftNzY[i] = cur_nz_y[i][3];
    sc.TopNzY[mbx * 4 + i] = cur_nz_y[3][i];
  }

  if ((!use_i4x4 || cbp_luma4 != 0 || cbp_chroma != 0) && cbp_chroma >= 1) {
    H264EncodeCavlcBlock(bw, cb_dc_q, 4, -1);
    H264EncodeCavlcBlock(bw, cr_dc_q, 4, -1);
  }

  uint8_t cur_nz_cb[2][2] = {{0}}, cur_nz_cr[2][2] = {{0}};
  if ((!use_i4x4 || cbp_luma4 != 0 || cbp_chroma != 0) && cbp_chroma == 2) {
    for (int b = 0; b < 4; b++) {
      int bx = b & 1, by = b >> 1;
      bool hl = (bx > 0) || slice_has_left;
      bool ht = (by > 0) || slice_has_top;
      uint8_t nA = (bx > 0) ? cur_nz_cb[by][bx - 1] : sc.LeftNzCb[by];
      uint8_t nB = (by > 0) ? cur_nz_cb[by - 1][bx] : sc.TopNzCb[mbx * 2 + bx];
      H264EncodeCavlcBlock(bw, cb_ac_q[b], 15, CalcNc(hl, nA, ht, nB));
      cur_nz_cb[by][bx] = cb_ac_nz[b];
    }
    for (int b = 0; b < 4; b++) {
      int bx = b & 1, by = b >> 1;
      bool hl = (bx > 0) || slice_has_left;
      bool ht = (by > 0) || slice_has_top;
      uint8_t nA = (bx > 0) ? cur_nz_cr[by][bx - 1] : sc.LeftNzCr[by];
      uint8_t nB = (by > 0) ? cur_nz_cr[by - 1][bx] : sc.TopNzCr[mbx * 2 + bx];
      H264EncodeCavlcBlock(bw, cr_ac_q[b], 15, CalcNc(hl, nA, ht, nB));
      cur_nz_cr[by][bx] = cr_ac_nz[b];
    }
  }
  for (int i = 0; i < 2; i++) {
    sc.LeftNzCb[i] = cur_nz_cb[i][1];
    sc.TopNzCb[mbx * 2 + i] = cur_nz_cb[1][i];
    sc.LeftNzCr[i] = cur_nz_cr[i][1];
    sc.TopNzCr[mbx * 2 + i] = cur_nz_cr[1][i];
  }
}

void __attribute__((optimize("O2")))
H264JpegDctEncoder::EncodeSlice0Worker() {
  H264JpegSliceCtx &sc = Slices[0];
  sc.RbspLen = 0;
  sc.SkippedMbs = 0;
  bool is_idr = JobIsIdr;
  bool is_420 = JobIs420;
  uint8_t qp = JobQp;

  H264BitWriter bw;
  bw_init(&bw, sc.RbspBuf, sc.RbspCap);
  bw_put_ue(&bw, 0);                         // first_mb_in_slice = 0
  bw_put_ue(&bw, is_idr ? 2 : 0);            // slice_type: 2=I, 0=P
  bw_put_ue(&bw, 0);                         // pps_id
  bw_put(&bw, FrameNum & 0xFF, 8);
  if (is_idr) {
    bw_put_ue(&bw, IdrPicId & 0xFF);
    bw_put(&bw, 0, 1);
    bw_put(&bw, 0, 1);
  } else {
    bw_put(&bw, 0, 1);
    bw_put(&bw, 0, 1);
    bw_put(&bw, 0, 1);
  }
  bw_put_se(&bw, (int32_t)qp - 26);
  bw_put_ue(&bw, 0);                         // disable_deblocking_filter_idc = 0 (phone GPU deblocks full frame + slice boundary!)
  bw_put_se(&bw, 1);                         // slice_alpha_c0_offset_div2 = +1 (+2 offset smooths 16x16 motion seams cleanly)
  bw_put_se(&bw, 1);                         // slice_beta_offset_div2 = +1

  memset(sc.TopNzY, 0, MbW * 4);
  memset(sc.TopNzCb, 0, MbW * 2);
  memset(sc.TopNzCr, 0, MbW * 2);
  memset(sc.TopIsI4x4, 0, MbW);
  sc.CurrQp = qp;

  uint32_t skip_run = 0;
  uint16_t skipped = 0;

  for (uint16_t mby = 0; mby < MidMbY; mby++) {
    while (Slice0RowsReady <= mby && !JobAbort) {
      ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(2));
    }
    if (JobAbort) return;

    memset(sc.LeftNzY, 0, 4);
    memset(sc.LeftNzCb, 0, 2);
    memset(sc.LeftNzCr, 0, 2);
    sc.LeftIsI4x4 = 0U;

    uint32_t row_base = (uint32_t)mby * MbW;
    uint32_t ring_base = (uint32_t)(mby & (kS0RingRows - 1U)) * MbW;
    for (uint16_t mbx = 0; mbx < MbW; mbx++) {
      uint32_t idx = row_base + mbx;
      if (Slice0Skip[idx]) {
        skip_run++;
        skipped++;
        memset(sc.LeftNzY, 0, 4);
        memset(sc.TopNzY + mbx * 4, 0, 4);
        memset(sc.LeftNzCb, 0, 2);
        memset(sc.TopNzCb + mbx * 2, 0, 2);
        memset(sc.LeftNzCr, 0, 2);
        memset(sc.TopNzCr + mbx * 2, 0, 2);
        sc.LeftIsI4x4 = 0U;
        sc.TopIsI4x4[mbx] = 0U;
        continue;
      }
      if (!is_idr) {
        bw_put_ue(&bw, skip_run);
        skip_run = 0;
      }
      EncodeCodedMb(0, mbx, mby, 0, Slice0Mbs[ring_base + mbx], is_idr, is_420, qp, &bw);
    }
    __sync_synchronize();
    Slice0RowsConsumed = mby + 1U;
    if (ProducerTask) {
      xTaskNotifyGive(ProducerTask);
    }
  }

  if (!is_idr && skip_run > 0) {
    bw_put_ue(&bw, skip_run);
  }
  sc.RbspLen = bw_finish_rbsp(&bw);
  sc.SkippedMbs = skipped;
}

size_t __attribute__((optimize("O2")))
H264JpegDctEncoder::EncodeJpegFrame(const uint8_t *jpeg_buf, size_t jpeg_len,
                                    uint8_t *out_buf, size_t out_cap,
                                    bool force_idr, H264PieStats *stats) {
  if (!Initialized || !jpeg_buf || !out_buf) return 0;
  uint32_t t0 = micros();

  JpegParseCtx &jctx = *Jctx;
  if (!ParseJpegHeaders(jpeg_buf, jpeg_len, &jctx)) return 0;
  if (jctx.width != Width || jctx.height != Height) return 0;
  LastRestartInterval = jctx.restart_interval;

  bool is_idr = force_idr || (FrameNum == 0) || (FrameNum >= 120);
  if (is_idr) FrameNum = 0;

  size_t out_pos = 0;
  if (is_idr) {
    out_pos = H264WriteSpsPpsExt(out_buf, out_cap, MbW, MbH, LevelIdc, CropBottom, -2, false);
    if (out_pos == 0) return 0;
  }

  uint8_t max_motion_qp = ((uint32_t)MbW * MbH > 3600U) ? 27 : 26;
  uint8_t qp = Qp;
  if (qp < 18) qp = 18;
  if (qp > 30) qp = 30;
  uint16_t refresh_row = (uint16_t)(FrameNum % MbH);

  // Per-8x8-block Parseval DCT SSD threshold: 1:1 unbinned FHD pixels carry ~2.5x higher high-gain Bayer shot-noise variance than 2x2-downscaled HD
  bool is_fhd_res = ((uint32_t)MbW * MbH > 3600U);
  uint32_t qy_step = jctx.qtab[jctx.comp_qt[0]][1];
  uint32_t qc_step = jctx.qtab[jctx.comp_qt[1]][1];
  uint32_t gain_floor = (uint32_t)SensorGainX16 * (is_fhd_res ? 32U : 14U);
  const uint32_t kSkipYSsdThresh = 4000U + 11U * qy_step * qy_step + gain_floor;
  const uint32_t kSkipCSsdThresh = 5600U + 14U * qc_step * qc_step + gain_floor;

  // Launch Core 0 Slice-0 consumer immediately so it runs row-by-row behind our Huffman scan!
  Slice0RowsReady = 0;
  Slice0RowsConsumed = 0;
  JobAbort = false;
  JobIsIdr = is_idr;
  JobIs420 = jctx.is_420;
  JobQp = qp;
  ProducerTask = xTaskGetCurrentTaskHandle();
  xTaskNotifyStateClear(NULL);
  if (WorkerTask) xTaskNotifyStateClear(WorkerTask);
  __sync_synchronize();
  xSemaphoreGive(WorkStartSem);

  // Initialize Slice 1 writer on Core 1
  H264JpegSliceCtx &sc1 = Slices[1];
  sc1.RbspLen = 0;
  sc1.SkippedMbs = 0;
  H264BitWriter bw1;
  bw_init(&bw1, sc1.RbspBuf, sc1.RbspCap);
  bw_put_ue(&bw1, (uint32_t)MidMbY * MbW);   // first_mb_in_slice
  bw_put_ue(&bw1, is_idr ? 2 : 0);
  bw_put_ue(&bw1, 0);
  bw_put(&bw1, FrameNum & 0xFF, 8);
  if (is_idr) {
    bw_put_ue(&bw1, IdrPicId & 0xFF);
    bw_put(&bw1, 0, 1);
    bw_put(&bw1, 0, 1);
  } else {
    bw_put(&bw1, 0, 1);
    bw_put(&bw1, 0, 1);
    bw_put(&bw1, 0, 1);
  }
  bw_put_se(&bw1, (int32_t)qp - 26);
  bw_put_ue(&bw1, 0);                        // disable_deblocking_filter_idc = 0 (phone GPU deblocks full frame + slice boundary!)
  bw_put_se(&bw1, 1);                        // slice_alpha_c0_offset_div2 = +1
  bw_put_se(&bw1, 1);                        // slice_beta_offset_div2 = +1

  memset(sc1.TopNzY, 0, MbW * 4);
  memset(sc1.TopNzCb, 0, MbW * 2);
  memset(sc1.TopNzCr, 0, MbW * 2);
  memset(sc1.TopIsI4x4, 0, MbW);
  sc1.CurrQp = qp;
  uint32_t s1_skip_run = 0;
  uint16_t s1_skipped = 0;

  JpegBitReader br = { jctx.scan_ptr, jctx.scan_end, 0, 0, false };
  int32_t dc_pred[3] = { 0, 0, 0 };
  uint32_t mcu_counter = 0;
  const JpegHuffLut *h_ydc = &jctx.huff[jctx.comp_dc[0]];
  const JpegHuffLut *h_yac = &jctx.huff[jctx.comp_ac[0]];
  const JpegHuffLut *h_udc = &jctx.huff[jctx.comp_dc[1]];
  const JpegHuffLut *h_uac = &jctx.huff[jctx.comp_ac[1]];
  const JpegHuffLut *h_vdc = &jctx.huff[jctx.comp_dc[2]];
  const JpegHuffLut *h_vac = &jctx.huff[jctx.comp_ac[2]];
  const uint16_t *q_y = jctx.qtab[jctx.comp_qt[0]];
  const uint16_t *q_u = jctx.qtab[jctx.comp_qt[1]];
  const uint16_t *q_v = jctx.qtab[jctx.comp_qt[2]];

  uint16_t jpeg_mcu_rows_y = jctx.is_420 ? ((Height + 15U) / 16U) : ((Height + 7U) / 8U);
  alignas(16) H264MbDctSig cur_sig;
  JpegFullMbDct &local_mb = *LocalMb;

  for (uint16_t mby = 0; mby < MbH; mby++) {
    bool in_s0 = (mby < MidMbY);
    if (in_s0) {
      while ((uint16_t)(mby - Slice0RowsConsumed) >= kS0RingRows) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(2));
      }
    } else {
      memset(sc1.LeftNzY, 0, 4);
      memset(sc1.LeftNzCb, 0, 2);
      memset(sc1.LeftNzCr, 0, 2);
      sc1.LeftIsI4x4 = 0U;
    }

    uint32_t row_base = (uint32_t)mby * MbW;
    uint32_t ring_base = (uint32_t)(mby & (kS0RingRows - 1U)) * MbW;

    if (!jctx.is_420) {
      bool has_bot_mcu_row = ((uint16_t)(2U * mby + 1U) < jpeg_mcu_rows_y);

      if (!is_idr && mby != refresh_row) {
        // Spatially-Adaptive Single-Pass Per-MCU Checkpoint Scanner:
        // Never rewinds or double-scans a whole row! Stationary MBs run SigOnly once; contiguous moving regions decode directly in 1 pass;
        // isolated motion boundaries rewind only that single 16x8 MCU (4 blocks) via TopMeta[mbx].ckpt / bot_ckpt!
        bool top_prev_moved = false;
        for (uint16_t mbx = 0; mbx < MbW; mbx++) {
          if (jctx.restart_interval > 0 && mcu_counter > 0 && (mcu_counter % jctx.restart_interval) == 0) {
            JpegHandleRestart(br, dc_pred);
          }
          H264MbDctSig &rsig = RowSigs[mbx];
          TopHalfMeta &tm = TopMeta[mbx];
          uint32_t mb_idx = row_base + mbx;

          if (!top_prev_moved) {
            SaveMcuCkpt(br, dc_pred, tm.ckpt);
            DecodeLumaSigOnly8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], rsig.y_sig[0]);
            DecodeLumaSigOnly8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], rsig.y_sig[1]);
            DecodeChromaSigOnly8x8(br, h_udc, h_uac, q_u, dc_pred[1], rsig.c_sig[0]);
            DecodeChromaSigOnly8x8(br, h_vdc, h_vac, q_v, dc_pred[2], rsig.c_sig[2]);
            if (PieTopHalfSigMatches(&rsig, &DctSigs[mb_idx], kSkipYSsdThresh, kSkipCSsdThresh)) {
              tm.top_match = 1U;
              tm.top_full  = 0U;
            } else {
              RestoreMcuCkpt(tm.ckpt, br, dc_pred);
              tm.y0_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], TopY0[mbx], rsig.y_sig[0]);
              tm.y1_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], TopY1[mbx], rsig.y_sig[1]);
              tm.cb_rmask = DecodeChromaBlock8x8(br, h_udc, h_uac, q_u, dc_pred[1], TopCb[mbx], rsig.c_sig[0]);
              tm.cr_rmask = DecodeChromaBlock8x8(br, h_vdc, h_vac, q_v, dc_pred[2], TopCr[mbx], rsig.c_sig[2]);
              tm.top_match = 0U;
              tm.top_full  = 1U;
              top_prev_moved = true;
            }
          } else {
            tm.y0_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], TopY0[mbx], rsig.y_sig[0]);
            tm.y1_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], TopY1[mbx], rsig.y_sig[1]);
            tm.cb_rmask = DecodeChromaBlock8x8(br, h_udc, h_uac, q_u, dc_pred[1], TopCb[mbx], rsig.c_sig[0]);
            tm.cr_rmask = DecodeChromaBlock8x8(br, h_vdc, h_vac, q_v, dc_pred[2], TopCr[mbx], rsig.c_sig[2]);
            bool tmatch = PieTopHalfSigMatches(&rsig, &DctSigs[mb_idx], kSkipYSsdThresh, kSkipCSsdThresh);
            tm.top_match = tmatch ? 1U : 0U;
            tm.top_full  = 1U;
            top_prev_moved = !tmatch;
          }
          mcu_counter++;
        }

        JpegHalfMbDct &bh = *BotHalf;
        bool bot_prev_moved = false;
        for (uint16_t mbx = 0; mbx < MbW; mbx++) {
          H264MbDctSig &rsig = RowSigs[mbx];
          TopHalfMeta &tm = TopMeta[mbx];
          uint32_t mb_idx = row_base + mbx;
          bool do_skip = false;

          if (!tm.top_match) {
            if (has_bot_mcu_row) {
              if (jctx.restart_interval > 0 && mcu_counter > 0 && (mcu_counter % jctx.restart_interval) == 0) {
                JpegHandleRestart(br, dc_pred);
              }
              bh.y0_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], bh.y0, rsig.y_sig[2]);
              bh.y1_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], bh.y1, rsig.y_sig[3]);
              bh.cb_rmask = DecodeChromaBlock8x8(br, h_udc, h_uac, q_u, dc_pred[1], bh.cb, rsig.c_sig[1]);
              bh.cr_rmask = DecodeChromaBlock8x8(br, h_vdc, h_vac, q_v, dc_pred[2], bh.cr, rsig.c_sig[3]);
              mcu_counter++;
            } else {
              memcpy(bh.y0, TopY0[mbx], 128); bh.y0_rmask = tm.y0_rmask; memcpy(rsig.y_sig[2], rsig.y_sig[0], 16);
              memcpy(bh.y1, TopY1[mbx], 128); bh.y1_rmask = tm.y1_rmask; memcpy(rsig.y_sig[3], rsig.y_sig[1], 16);
              memcpy(bh.cb, TopCb[mbx], 128); bh.cb_rmask = tm.cb_rmask; memcpy(rsig.c_sig[1], rsig.c_sig[0],  8);
              memcpy(bh.cr, TopCr[mbx], 128); bh.cr_rmask = tm.cr_rmask; memcpy(rsig.c_sig[3], rsig.c_sig[2],  8);
            }
            do_skip = false;
            bot_prev_moved = true;
          } else if (has_bot_mcu_row) {
            if (jctx.restart_interval > 0 && mcu_counter > 0 && (mcu_counter % jctx.restart_interval) == 0) {
              JpegHandleRestart(br, dc_pred);
            }
            if (!bot_prev_moved) {
              JpegMcuCkpt bot_ckpt;
              SaveMcuCkpt(br, dc_pred, bot_ckpt);
              DecodeLumaSigOnly8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], rsig.y_sig[2]);
              DecodeLumaSigOnly8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], rsig.y_sig[3]);
              DecodeChromaSigOnly8x8(br, h_udc, h_uac, q_u, dc_pred[1], rsig.c_sig[1]);
              DecodeChromaSigOnly8x8(br, h_vdc, h_vac, q_v, dc_pred[2], rsig.c_sig[3]);
              do_skip = PieBotHalfSigMatches(&rsig, &DctSigs[mb_idx], kSkipYSsdThresh, kSkipCSsdThresh);
              if (!do_skip) {
                RestoreMcuCkpt(bot_ckpt, br, dc_pred);
                bh.y0_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], bh.y0, rsig.y_sig[2]);
                bh.y1_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], bh.y1, rsig.y_sig[3]);
                bh.cb_rmask = DecodeChromaBlock8x8(br, h_udc, h_uac, q_u, dc_pred[1], bh.cb, rsig.c_sig[1]);
                bh.cr_rmask = DecodeChromaBlock8x8(br, h_vdc, h_vac, q_v, dc_pred[2], bh.cr, rsig.c_sig[3]);
              }
            } else {
              bh.y0_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], bh.y0, rsig.y_sig[2]);
              bh.y1_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], bh.y1, rsig.y_sig[3]);
              bh.cb_rmask = DecodeChromaBlock8x8(br, h_udc, h_uac, q_u, dc_pred[1], bh.cb, rsig.c_sig[1]);
              bh.cr_rmask = DecodeChromaBlock8x8(br, h_vdc, h_vac, q_v, dc_pred[2], bh.cr, rsig.c_sig[3]);
              do_skip = PieBotHalfSigMatches(&rsig, &DctSigs[mb_idx], kSkipYSsdThresh, kSkipCSsdThresh);
            }
            mcu_counter++;
            bot_prev_moved = !do_skip;
            if (!do_skip && !tm.top_full) {
              JpegBitReader tbr = { tm.ckpt.ptr, br.end, tm.ckpt.bit_buf, (int)tm.ckpt.bit_cnt, tm.ckpt.marker_hit != 0 };
              int32_t tdc[3] = { (int32_t)tm.ckpt.dc0, (int32_t)tm.ckpt.dc1, (int32_t)tm.ckpt.dc2 };
              tm.y0_rmask = DecodeLumaBlock8x8  (tbr, h_ydc, h_yac, q_y, tdc[0], TopY0[mbx], rsig.y_sig[0]);
              tm.y1_rmask = DecodeLumaBlock8x8  (tbr, h_ydc, h_yac, q_y, tdc[0], TopY1[mbx], rsig.y_sig[1]);
              tm.cb_rmask = DecodeChromaBlock8x8(tbr, h_udc, h_uac, q_u, tdc[1], TopCb[mbx], rsig.c_sig[0]);
              tm.cr_rmask = DecodeChromaBlock8x8(tbr, h_vdc, h_vac, q_v, tdc[2], TopCr[mbx], rsig.c_sig[2]);
              tm.top_full = 1U;
            }
          } else {
            memcpy(rsig.y_sig[2], rsig.y_sig[0], 16);
            memcpy(rsig.y_sig[3], rsig.y_sig[1], 16);
            memcpy(rsig.c_sig[1], rsig.c_sig[0],  8);
            memcpy(rsig.c_sig[3], rsig.c_sig[2],  8);
            do_skip = PieBotHalfSigMatches(&rsig, &DctSigs[mb_idx], kSkipYSsdThresh, kSkipCSsdThresh);
            bot_prev_moved = !do_skip;
            if (!do_skip) {
              if (!tm.top_full) {
                JpegBitReader tbr = { tm.ckpt.ptr, br.end, tm.ckpt.bit_buf, (int)tm.ckpt.bit_cnt, tm.ckpt.marker_hit != 0 };
                int32_t tdc[3] = { (int32_t)tm.ckpt.dc0, (int32_t)tm.ckpt.dc1, (int32_t)tm.ckpt.dc2 };
                tm.y0_rmask = DecodeLumaBlock8x8  (tbr, h_ydc, h_yac, q_y, tdc[0], TopY0[mbx], rsig.y_sig[0]);
                tm.y1_rmask = DecodeLumaBlock8x8  (tbr, h_ydc, h_yac, q_y, tdc[0], TopY1[mbx], rsig.y_sig[1]);
                tm.cb_rmask = DecodeChromaBlock8x8(tbr, h_udc, h_uac, q_u, tdc[1], TopCb[mbx], rsig.c_sig[0]);
                tm.cr_rmask = DecodeChromaBlock8x8(tbr, h_vdc, h_vac, q_v, tdc[2], TopCr[mbx], rsig.c_sig[2]);
                tm.top_full = 1U;
              }
              memcpy(bh.y0, TopY0[mbx], 128); bh.y0_rmask = tm.y0_rmask;
              memcpy(bh.y1, TopY1[mbx], 128); bh.y1_rmask = tm.y1_rmask;
              memcpy(bh.cb, TopCb[mbx], 128); bh.cb_rmask = tm.cb_rmask;
              memcpy(bh.cr, TopCr[mbx], 128); bh.cr_rmask = tm.cr_rmask;
            }
          }

          Slice0Skip[mb_idx] = do_skip ? 1U : 0U;
          if (do_skip) {
            if (!in_s0) {
              s1_skip_run++;
              s1_skipped++;
              memset(sc1.LeftNzY, 0, 4);
              memset(sc1.TopNzY + mbx * 4, 0, 4);
              memset(sc1.LeftNzCb, 0, 2);
              memset(sc1.TopNzCb + mbx * 2, 0, 2);
              memset(sc1.LeftNzCr, 0, 2);
              memset(sc1.TopNzCr + mbx * 2, 0, 2);
              sc1.LeftIsI4x4 = 0U;
              sc1.TopIsI4x4[mbx] = 0U;
            }
          } else {
            DctSigs[mb_idx] = rsig;
            if (in_s0) {
              JpegFullMbDct &dst = Slice0Mbs[ring_base + mbx];
              memcpy(dst.y[0], TopY0[mbx], 128); dst.y_rmask[0] = tm.y0_rmask;
              memcpy(dst.y[1], TopY1[mbx], 128); dst.y_rmask[1] = tm.y1_rmask;
              memcpy(dst.y[2], bh.y0,      128); dst.y_rmask[2] = bh.y0_rmask;
              memcpy(dst.y[3], bh.y1,      128); dst.y_rmask[3] = bh.y1_rmask;
              memcpy(dst.cb[0], TopCb[mbx], 128); dst.cb_rmask[0] = tm.cb_rmask;
              memcpy(dst.cb[1], bh.cb,      128); dst.cb_rmask[1] = bh.cb_rmask;
              memcpy(dst.cr[0], TopCr[mbx], 128); dst.cr_rmask[0] = tm.cr_rmask;
              memcpy(dst.cr[1], bh.cr,      128); dst.cr_rmask[1] = bh.cr_rmask;
            } else {
              bw_put_ue(&bw1, s1_skip_run);
              s1_skip_run = 0;
              memcpy(local_mb.y[0], TopY0[mbx], 128); local_mb.y_rmask[0] = tm.y0_rmask;
              memcpy(local_mb.y[1], TopY1[mbx], 128); local_mb.y_rmask[1] = tm.y1_rmask;
              memcpy(local_mb.y[2], bh.y0,      128); local_mb.y_rmask[2] = bh.y0_rmask;
              memcpy(local_mb.y[3], bh.y1,      128); local_mb.y_rmask[3] = bh.y1_rmask;
              memcpy(local_mb.cb[0], TopCb[mbx], 128); local_mb.cb_rmask[0] = tm.cb_rmask;
              memcpy(local_mb.cb[1], bh.cb,      128); local_mb.cb_rmask[1] = bh.cb_rmask;
              memcpy(local_mb.cr[0], TopCr[mbx], 128); local_mb.cr_rmask[0] = tm.cr_rmask;
              memcpy(local_mb.cr[1], bh.cr,      128); local_mb.cr_rmask[1] = bh.cr_rmask;
              EncodeCodedMb(1, mbx, mby, MidMbY, local_mb, false, false, qp, &bw1);
            }
          }
        }
      } else {
        // Direct 1-Pass Full Decode (used only on IDR keyframes and the single periodic intra-refresh row)
        for (uint16_t mbx = 0; mbx < MbW; mbx++) {
          if (jctx.restart_interval > 0 && mcu_counter > 0 && (mcu_counter % jctx.restart_interval) == 0) {
            JpegHandleRestart(br, dc_pred);
          }
          H264MbDctSig &rsig = RowSigs[mbx];
          TopHalfMeta &tm = TopMeta[mbx];
          tm.y0_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], TopY0[mbx], rsig.y_sig[0]);
          tm.y1_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], TopY1[mbx], rsig.y_sig[1]);
          tm.cb_rmask = DecodeChromaBlock8x8(br, h_udc, h_uac, q_u, dc_pred[1], TopCb[mbx], rsig.c_sig[0]);
          tm.cr_rmask = DecodeChromaBlock8x8(br, h_vdc, h_vac, q_v, dc_pred[2], TopCr[mbx], rsig.c_sig[2]);
          mcu_counter++;
        }

        JpegHalfMbDct &bh = *BotHalf;
        for (uint16_t mbx = 0; mbx < MbW; mbx++) {
          H264MbDctSig &rsig = RowSigs[mbx];
          const TopHalfMeta &tm = TopMeta[mbx];
          if (has_bot_mcu_row) {
            if (jctx.restart_interval > 0 && mcu_counter > 0 && (mcu_counter % jctx.restart_interval) == 0) {
              JpegHandleRestart(br, dc_pred);
            }
            bh.y0_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], bh.y0, rsig.y_sig[2]);
            bh.y1_rmask = DecodeLumaBlock8x8  (br, h_ydc, h_yac, q_y, dc_pred[0], bh.y1, rsig.y_sig[3]);
            bh.cb_rmask = DecodeChromaBlock8x8(br, h_udc, h_uac, q_u, dc_pred[1], bh.cb, rsig.c_sig[1]);
            bh.cr_rmask = DecodeChromaBlock8x8(br, h_vdc, h_vac, q_v, dc_pred[2], bh.cr, rsig.c_sig[3]);
            mcu_counter++;
          } else {
            memcpy(bh.y0, TopY0[mbx], 128); memcpy(rsig.y_sig[2], rsig.y_sig[0], 16); bh.y0_rmask = tm.y0_rmask;
            memcpy(bh.y1, TopY1[mbx], 128); memcpy(rsig.y_sig[3], rsig.y_sig[1], 16); bh.y1_rmask = tm.y1_rmask;
            memcpy(bh.cb, TopCb[mbx], 128); memcpy(rsig.c_sig[1], rsig.c_sig[0],  8); bh.cb_rmask = tm.cb_rmask;
            memcpy(bh.cr, TopCr[mbx], 128); memcpy(rsig.c_sig[3], rsig.c_sig[2],  8); bh.cr_rmask = tm.cr_rmask;
          }

          uint32_t mb_idx = row_base + mbx;
          Slice0Skip[mb_idx] = 0;
          DctSigs[mb_idx] = rsig;

          if (in_s0) {
            JpegFullMbDct &dst = Slice0Mbs[ring_base + mbx];
            memcpy(dst.y[0], TopY0[mbx], 128); dst.y_rmask[0] = tm.y0_rmask;
            memcpy(dst.y[1], TopY1[mbx], 128); dst.y_rmask[1] = tm.y1_rmask;
            memcpy(dst.y[2], bh.y0,      128); dst.y_rmask[2] = bh.y0_rmask;
            memcpy(dst.y[3], bh.y1,      128); dst.y_rmask[3] = bh.y1_rmask;
            memcpy(dst.cb[0], TopCb[mbx], 128); dst.cb_rmask[0] = tm.cb_rmask;
            memcpy(dst.cb[1], bh.cb,      128); dst.cb_rmask[1] = bh.cb_rmask;
            memcpy(dst.cr[0], TopCr[mbx], 128); dst.cr_rmask[0] = tm.cr_rmask;
            memcpy(dst.cr[1], bh.cr,      128); dst.cr_rmask[1] = bh.cr_rmask;
          } else {
            if (!is_idr) {
              bw_put_ue(&bw1, s1_skip_run);
              s1_skip_run = 0;
            }
            memcpy(local_mb.y[0], TopY0[mbx], 128); local_mb.y_rmask[0] = tm.y0_rmask;
            memcpy(local_mb.y[1], TopY1[mbx], 128); local_mb.y_rmask[1] = tm.y1_rmask;
            memcpy(local_mb.y[2], bh.y0,      128); local_mb.y_rmask[2] = bh.y0_rmask;
            memcpy(local_mb.y[3], bh.y1,      128); local_mb.y_rmask[3] = bh.y1_rmask;
            memcpy(local_mb.cb[0], TopCb[mbx], 128); local_mb.cb_rmask[0] = tm.cb_rmask;
            memcpy(local_mb.cb[1], bh.cb,      128); local_mb.cb_rmask[1] = bh.cb_rmask;
            memcpy(local_mb.cr[0], TopCr[mbx], 128); local_mb.cr_rmask[0] = tm.cr_rmask;
            memcpy(local_mb.cr[1], bh.cr,      128); local_mb.cr_rmask[1] = bh.cr_rmask;
            EncodeCodedMb(1, mbx, mby, MidMbY, local_mb, is_idr, false, qp, &bw1);
          }
        }
      }
    } else {
      // YUV420 JPEG (16x16 MCU = Y00, Y01, Y10, Y11, Cb, Cr)
      for (uint16_t mbx = 0; mbx < MbW; mbx++) {
        if (jctx.restart_interval > 0 && mcu_counter > 0 && (mcu_counter % jctx.restart_interval) == 0) {
          JpegHandleRestart(br, dc_pred);
        }
        memset(&cur_sig, 0, sizeof(cur_sig));
        for (int q = 0; q < 4; q++) {
          local_mb.y_rmask[q] = DecodeLumaBlock8x8(br, h_ydc, h_yac, q_y, dc_pred[0], local_mb.y[q], cur_sig.y_sig[q]);
        }
        local_mb.cb_rmask[0] = DecodeChromaBlock8x8(br, h_udc, h_uac, q_u, dc_pred[1], local_mb.cb[0], cur_sig.c_sig[0]);
        local_mb.cr_rmask[0] = DecodeChromaBlock8x8(br, h_vdc, h_vac, q_v, dc_pred[2], local_mb.cr[0], cur_sig.c_sig[2]);
        local_mb.cb_rmask[1] = 0;
        local_mb.cr_rmask[1] = 0;
        mcu_counter++;

        uint32_t mb_idx = row_base + mbx;
        bool do_skip = (!is_idr && mby != refresh_row) &&
                       PieDctSigMatches(&cur_sig, &DctSigs[mb_idx], kSkipYSsdThresh, kSkipCSsdThresh);
        Slice0Skip[mb_idx] = do_skip ? 1 : 0;
        if (in_s0) {
          if (!do_skip) {
            DctSigs[mb_idx] = cur_sig;
            Slice0Mbs[ring_base + mbx] = local_mb;
          }
        } else {
          if (do_skip) {
            s1_skip_run++;
            s1_skipped++;
            memset(sc1.LeftNzY, 0, 4);
            memset(sc1.TopNzY + mbx * 4, 0, 4);
            memset(sc1.LeftNzCb, 0, 2);
            memset(sc1.TopNzCb + mbx * 2, 0, 2);
            memset(sc1.LeftNzCr, 0, 2);
            memset(sc1.TopNzCr + mbx * 2, 0, 2);
            sc1.LeftIsI4x4 = 0U;
            sc1.TopIsI4x4[mbx] = 0U;
          } else {
            if (!is_idr) {
              bw_put_ue(&bw1, s1_skip_run);
              s1_skip_run = 0;
            }
            DctSigs[mb_idx] = cur_sig;
            EncodeCodedMb(1, mbx, mby, MidMbY, local_mb, is_idr, true, qp, &bw1);
          }
        }
      }
    }

    if (in_s0) {
      __sync_synchronize();
      Slice0RowsReady = mby + 1;
      if (WorkerTask) {
        xTaskNotifyGive(WorkerTask);
      }
    }
  }

  if (!is_idr && s1_skip_run > 0) {
    bw_put_ue(&bw1, s1_skip_run);
  }
  sc1.RbspLen = bw_finish_rbsp(&bw1);
  sc1.SkippedMbs = s1_skipped;

  // Wait for Core 0 to finish Slice 0
  xSemaphoreTake(WorkDoneSem, portMAX_DELAY);

  if (Slices[0].RbspLen == 0 || Slices[1].RbspLen == 0) {
    Qp = 31;
    return 0;
  }

  uint8_t nal_hdr = is_idr ? 0x65 : 0x41;
  size_t n0 = H264WriteAnnexB(out_buf + out_pos, out_cap - out_pos, nal_hdr, Slices[0].RbspBuf, Slices[0].RbspLen);
  if (n0 == 0) { Qp = 31; return 0; }
  out_pos += n0;

  size_t n1 = H264WriteAnnexB(out_buf + out_pos, out_cap - out_pos, nal_hdr, Slices[1].RbspBuf, Slices[1].RbspLen);
  if (n1 == 0) { Qp = 31; return 0; }
  out_pos += n1;

  // Motion-proportional rate control: scales frame budget with coded_total so full-frame motion never starves QP to 36-40 blocky squares!
  uint32_t total_mbs_frame = (uint32_t)MbW * MbH;
  uint32_t skipped_total   = (uint32_t)Slices[0].SkippedMbs + Slices[1].SkippedMbs;
  uint32_t coded_total     = (total_mbs_frame > skipped_total) ? (total_mbs_frame - skipped_total) : 0U;
  bool is_fhd_frame        = (total_mbs_frame > 3600U);
  uint32_t idr_hi          = is_fhd_frame ? 175000U : 115000U;
  uint32_t idr_lo          = is_fhd_frame ?  55000U :  35000U;
  uint32_t p_budget_hi     = 5500U + coded_total * (is_fhd_frame ? 19U : 24U);
  uint32_t p_hard_cap      = is_fhd_frame ? 195000U : 135000U;
  uint32_t p_budget_lo     = 2600U + coded_total * (is_fhd_frame ? 10U : 13U);

  if (is_idr) {
    IdrPicId++;
    if (out_pos > idr_hi && Qp < max_motion_qp) Qp += 1;
    else if (out_pos < idr_lo && Qp > 18) Qp -= 1;
  } else {
    uint8_t min_p_qp = is_fhd_frame ? 19 : 18;
    if (out_pos > p_hard_cap && Qp < 30) Qp += 2;
    else if (out_pos > p_budget_hi && Qp < max_motion_qp) Qp += 1;
    else if (out_pos < p_budget_lo && Qp > min_p_qp) Qp -= 1;
    else if (Qp > max_motion_qp && out_pos < p_hard_cap) Qp -= 1;
  }

  FrameNum++;
  if (stats) {
    stats->encode_us = micros() - t0;
    stats->skipped_mbs = Slices[0].SkippedMbs + Slices[1].SkippedMbs;
    stats->total_mbs = MbW * MbH;
    stats->qp_used = qp;
    stats->is_idr = is_idr;
  }
  return out_pos;
}
