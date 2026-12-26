#include "h264_enc_pie.h"

#include <Arduino.h>
#include <string.h>
#include <stdlib.h>
#include <esp_heap_caps.h>

// ============================================================================
// Xtensa ESP32-S3 PIE 128-bit SIMD Assembly Kernels
// ============================================================================

#if defined(CONFIG_IDF_TARGET_ESP32S3)

// Deinterleaves one row of YUYV (width*2 bytes, 16-byte aligned, width%16==0)
// into planar Y (width bytes) and optionally U, V (width/2 bytes each, on even rows).
// Uses ESP32-S3 PIE 128-bit ee.vld.128.ip / ee.vunzip.8 / ee.vst.128.ip.
static void PieYuyvRowToYuv420(const uint8_t *src, uint8_t *dst_y,
                               uint8_t *dst_u, uint8_t *dst_v, uint16_t width) {
  int blocks32 = width / 32;  // 32 pixels = 64 bytes YUYV -> 32 Y, 16 U, 16 V
  if (dst_u && dst_v) {
    for (int i = 0; i < blocks32; i++) {
      // Load 64 bytes of Y0 U0 Y1 V0 ...
      // Block A (16 px): q0, q1 -> unzip8 -> q0 = 16 Y, q1 = 8(U,V)
      // Block B (16 px): q2, q3 -> unzip8 -> q2 = 16 Y, q3 = 8(U,V)
      // Then unzip8 q1, q3 -> q1 = 16 U, q3 = 16 V
      asm volatile (
        "ee.vld.128.ip  q0, %[s], 16\n"
        "ee.vld.128.ip  q1, %[s], 16\n"
        "ee.vunzip.8    q0, q1\n"
        "ee.vst.128.ip  q0, %[y], 16\n"
        "ee.vld.128.ip  q2, %[s], 16\n"
        "ee.vld.128.ip  q3, %[s], 16\n"
        "ee.vunzip.8    q2, q3\n"
        "ee.vst.128.ip  q2, %[y], 16\n"
        "ee.vunzip.8    q1, q3\n"
        "ee.vst.128.ip  q1, %[u], 16\n"
        "ee.vst.128.ip  q3, %[v], 16\n"
        : [s] "+r"(src), [y] "+r"(dst_y), [u] "+r"(dst_u), [v] "+r"(dst_v)
        :
        : "memory"
      );
    }
  } else {
    for (int i = 0; i < blocks32; i++) {
      asm volatile (
        "ee.vld.128.ip  q0, %[s], 16\n"
        "ee.vld.128.ip  q1, %[s], 16\n"
        "ee.vunzip.8    q0, q1\n"
        "ee.vst.128.ip  q0, %[y], 16\n"
        "ee.vld.128.ip  q2, %[s], 16\n"
        "ee.vld.128.ip  q3, %[s], 16\n"
        "ee.vunzip.8    q2, q3\n"
        "ee.vst.128.ip  q2, %[y], 16\n"
        : [s] "+r"(src), [y] "+r"(dst_y)
        :
        : "memory"
      );
    }
  }
}

// Computes Sum of Squared Differences (SSD) between two 16x16 uint8 blocks
// (16-byte aligned rows) using ESP32-S3 PIE 128-bit int8 MAC (ACCX).
// Converts uint8 -> int8 via XOR 0x80, subtracts 16 lanes in 1 cycle, squares & accumulates in 1 cycle!
static const uint8_t alignas(16) kXor80[16] = {
  0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80,
  0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80
};

static uint32_t PieSsd16x8(const uint8_t *cur, int cur_stride,
                           const uint8_t *ref, int ref_stride) {
  uint32_t ssd = 0;
  const uint8_t *xor_ptr = kXor80;
  asm volatile (
    "ee.zero.accx\n"
    "ee.vld.128.ip  q7, %[xp], 0\n"
    "movi           a8, 8\n"
    "1:\n"
    "ee.vld.128.xp  q0, %[c], %[cs]\n"
    "ee.vld.128.xp  q1, %[r], %[rs]\n"
    "ee.xorq        q0, q0, q7\n"
    "ee.xorq        q1, q1, q7\n"
    "ee.vsubs.s8    q2, q0, q1\n"
    "ee.vmulas.s8.accx q2, q2\n"
    "addi           a8, a8, -1\n"
    "bnez           a8, 1b\n"
    "rur.accx_0     %[out]\n"
    : [c] "+r"(cur), [r] "+r"(ref), [xp] "+r"(xor_ptr), [out] "=r"(ssd)
    : [cs] "r"(cur_stride), [rs] "r"(ref_stride)
    : "a8", "memory"
  );
  return ssd;
}

// Unpacks & diffs a 16x4 luma strip (cur vs 16-byte-stride pred, both 16-byte aligned)
// into two 4x8 int16 buffers: diff_left (blocks bx=0,1) and diff_right (blocks bx=2,3).
static inline void PieDiff16x4(const uint8_t *cur, int cur_stride, const uint8_t *pred16,
                               int16_t *diff_left, int16_t *diff_right) {
  asm volatile (
    "movi           a8, 4\n"
    "1:\n"
    "ee.vld.128.xp  q0, %[c], %[cs]\n"
    "ee.vld.128.ip  q1, %[p], 16\n"
    "ee.zero.q      q6\n"
    "ee.zero.q      q7\n"
    "ee.vzip.8      q0, q6\n"
    "ee.vzip.8      q1, q7\n"
    "ee.vsubs.s16   q0, q0, q1\n"
    "ee.vsubs.s16   q6, q6, q7\n"
    "ee.vst.128.ip  q0, %[dl], 16\n"
    "ee.vst.128.ip  q6, %[dr], 16\n"
    "addi           a8, a8, -1\n"
    "bnez           a8, 1b\n"
    : [c] "+r"(cur), [p] "+r"(pred16), [dl] "+r"(diff_left), [dr] "+r"(diff_right)
    : [cs] "r"(cur_stride)
    : "a8", "memory"
  );
}

// Computes two simultaneous 2D 4x4 H.264 integer forward DCTs on 4x8 int16 input,
// storing Block A and Block B in column-major order (16-byte aligned).
static inline void PieDct2x4x4ColMajor(const int16_t *in4x8, int16_t *outA_cm, int16_t *outB_cm) {
  asm volatile (
    "ee.vld.128.ip  q0, %[in], 16\n"
    "ee.vld.128.ip  q1, %[in], 16\n"
    "ee.vld.128.ip  q2, %[in], 16\n"
    "ee.vld.128.ip  q3, %[in], 16\n"
    // Vertical 4-pt butterfly across rows q0..q3
    "ee.vadds.s16   q4, q0, q3\n"
    "ee.vsubs.s16   q5, q0, q3\n"
    "ee.vadds.s16   q6, q1, q2\n"
    "ee.vsubs.s16   q7, q1, q2\n"
    "ee.vadds.s16   q0, q4, q6\n"
    "ee.vsubs.s16   q2, q4, q6\n"
    "ee.vadds.s16   q4, q5, q5\n"
    "ee.vadds.s16   q1, q4, q7\n"
    "ee.vadds.s16   q6, q7, q7\n"
    "ee.vsubs.s16   q3, q5, q6\n"
    // Transpose to interleaved columns q0..q3
    "ee.vunzip.16   q0, q1\n"
    "ee.vunzip.16   q2, q3\n"
    "ee.vunzip.16   q0, q2\n"
    "ee.vunzip.16   q1, q3\n"
    // Horizontal 4-pt butterfly across cols q0..q3
    "ee.vadds.s16   q4, q0, q3\n"
    "ee.vsubs.s16   q5, q0, q3\n"
    "ee.vadds.s16   q6, q1, q2\n"
    "ee.vsubs.s16   q7, q1, q2\n"
    "ee.vadds.s16   q0, q4, q6\n"
    "ee.vsubs.s16   q2, q4, q6\n"
    "ee.vadds.s16   q4, q5, q5\n"
    "ee.vadds.s16   q1, q4, q7\n"
    "ee.vadds.s16   q6, q7, q7\n"
    "ee.vsubs.s16   q3, q5, q6\n"
    // De-interleave A and B into column-major 4x4 int16 matrices
    "ee.vunzip.16   q0, q1\n"
    "ee.vunzip.16   q2, q3\n"
    "ee.vst.128.ip  q0, %[oa], 16\n"
    "ee.vst.128.ip  q2, %[oa], 16\n"
    "ee.vst.128.ip  q1, %[ob], 16\n"
    "ee.vst.128.ip  q3, %[ob], 16\n"
    : [in] "+r"(in4x8), [oa] "+r"(outA_cm), [ob] "+r"(outB_cm)
    :
    : "memory"
  );
}

// 128-bit burst copy of 16x16 block between strided 16-byte-aligned buffers
static inline void PieCopy16x16Strided(const uint8_t *src, int src_stride, uint8_t *dst, int dst_stride) {
  for (int i = 0; i < 4; i++) {
    asm volatile (
      "ee.vld.128.xp  q0, %[s], %[ss]\n"
      "ee.vld.128.xp  q1, %[s], %[ss]\n"
      "ee.vld.128.xp  q2, %[s], %[ss]\n"
      "ee.vld.128.xp  q3, %[s], %[ss]\n"
      "ee.vst.128.xp  q0, %[d], %[ds]\n"
      "ee.vst.128.xp  q1, %[d], %[ds]\n"
      "ee.vst.128.xp  q2, %[d], %[ds]\n"
      "ee.vst.128.xp  q3, %[d], %[ds]\n"
      : [s] "+r"(src), [d] "+r"(dst)
      : [ss] "r"(src_stride), [ds] "r"(dst_stride)
      : "memory"
    );
  }
}

#else

static void PieYuyvRowToYuv420(const uint8_t *src, uint8_t *dst_y,
                               uint8_t *dst_u, uint8_t *dst_v, uint16_t width) {
  for (int x = 0; x < width; x += 2) {
    dst_y[x]     = src[x * 2 + 0];
    dst_y[x + 1] = src[x * 2 + 2];
    if (dst_u && dst_v) {
      dst_u[x >> 1] = src[x * 2 + 1];
      dst_v[x >> 1] = src[x * 2 + 3];
    }
  }
}

static uint32_t PieSsd16x8(const uint8_t *cur, int cur_stride,
                           const uint8_t *ref, int ref_stride) {
  uint32_t ssd = 0;
  for (int y = 0; y < 8; y++) {
    for (int x = 0; x < 16; x++) {
      int d = (int)cur[y * cur_stride + x] - (int)ref[y * ref_stride + x];
      ssd += (uint32_t)(d * d);
    }
  }
  return ssd;
}

static inline void PieDiff16x4(const uint8_t *cur, int cur_stride, const uint8_t *pred16,
                               int16_t *diff_left, int16_t *diff_right) {
  for (int r = 0; r < 4; r++) {
    for (int x = 0; x < 8; x++) {
      diff_left[r * 8 + x]  = (int16_t)cur[r * cur_stride + x]     - (int16_t)pred16[r * 16 + x];
      diff_right[r * 8 + x] = (int16_t)cur[r * cur_stride + 8 + x] - (int16_t)pred16[r * 16 + 8 + x];
    }
  }
}

static inline void PieCopy16x16Strided(const uint8_t *src, int src_stride, uint8_t *dst, int dst_stride) {
  for (int r = 0; r < 16; r++) {
    memcpy(dst + r * dst_stride, src + r * src_stride, 16);
  }
}

#endif

// ============================================================================
// Fast Bitstream Writer + Emulation Prevention
// ============================================================================

size_t H264WriteAnnexB(uint8_t *dst, size_t dst_cap, uint8_t nal_hdr,
                       const uint8_t *rbsp, size_t rbsp_len) {
  if (dst_cap < 5 || rbsp_len == 0) return 0;
  size_t p = 0;
  dst[p++] = 0x00; dst[p++] = 0x00; dst[p++] = 0x00; dst[p++] = 0x01;
  dst[p++] = nal_hdr;
  int z = 0;
  for (size_t i = 0; i < rbsp_len; i++) {
    uint8_t b = rbsp[i];
    if (z == 2 && b <= 3) {
      if (p >= dst_cap) return 0;
      dst[p++] = 0x03;
      z = 0;
    }
    if (p >= dst_cap) return 0;
    dst[p++] = b;
    z = (b == 0) ? (z + 1) : 0;
  }
  return p;
}

static inline size_t WriteAnnexB(uint8_t *dst, size_t dst_cap, uint8_t nal_hdr,
                                 const uint8_t *rbsp, size_t rbsp_len) {
  return H264WriteAnnexB(dst, dst_cap, nal_hdr, rbsp, rbsp_len);
}

// ============================================================================
// ITU-T H.264 CAVLC Tables (Tables 9-5, 9-7, 9-8, 9-9, 9-10)
// ============================================================================

struct VlcEntry { uint16_t bits; uint8_t len; };

// Table 9-5: coeff_token[vlc_idx 0..1][TotalCoeff 0..16][TrailingOnes 0..3]
// vlc_idx=0: 0<=nC<2, vlc_idx=1: 2<=nC<4
static const VlcEntry kCoeffToken[2][17][4] = {
  // nC in [0, 2)
  {
    { {0x1,1},   {0,0},      {0,0},      {0,0} },      // TC=0
    { {0x5,6},   {0x1,2},    {0,0},      {0,0} },      // TC=1
    { {0x7,8},   {0x4,6},    {0x1,3},    {0,0} },      // TC=2
    { {0x7,9},   {0x6,8},    {0x5,7},    {0x3,5} },    // TC=3
    { {0x7,10},  {0x6,9},    {0x5,8},    {0x3,6} },    // TC=4
    { {0x7,11},  {0x6,10},   {0x5,9},    {0x4,7} },    // TC=5
    { {0xF,13},  {0x6,11},   {0x5,10},   {0x4,8} },    // TC=6
    { {0xB,13},  {0xE,13},   {0x5,11},   {0x4,9} },    // TC=7
    { {0x8,13},  {0xA,13},   {0xD,13},   {0x4,10} },   // TC=8
    { {0xF,14},  {0xE,14},   {0x9,13},   {0x4,11} },   // TC=9
    { {0xB,14},  {0xA,14},   {0xD,14},   {0xC,13} },   // TC=10
    { {0xF,15},  {0xE,15},   {0x9,14},   {0xC,14} },   // TC=11
    { {0xB,15},  {0xA,15},   {0xD,15},   {0x8,14} },   // TC=12
    { {0xF,16},  {0x1,15},   {0x9,15},   {0xC,15} },   // TC=13
    { {0xB,16},  {0xE,16},   {0xD,16},   {0x8,15} },   // TC=14
    { {0x7,16},  {0xA,16},   {0x9,16},   {0xC,16} },   // TC=15
    { {0x4,16},  {0x6,16},   {0x5,16},   {0x8,16} },   // TC=16
  },
  // nC in [2, 4)
  {
    { {0x3,2},   {0,0},      {0,0},      {0,0} },      // TC=0
    { {0xB,6},   {0x2,2},    {0,0},      {0,0} },      // TC=1
    { {0x7,6},   {0x7,5},    {0x3,3},    {0,0} },      // TC=2
    { {0x7,7},   {0xA,6},    {0x9,6},    {0x5,4} },    // TC=3
    { {0x7,8},   {0x6,6},    {0x5,6},    {0x4,4} },    // TC=4
    { {0x4,8},   {0x6,7},    {0x5,7},    {0x6,5} },    // TC=5
    { {0x7,9},   {0x6,8},    {0x5,8},    {0x8,6} },    // TC=6
    { {0xF,11},  {0x6,9},    {0x5,9},    {0x4,6} },    // TC=7
    { {0xB,11},  {0xE,11},   {0xD,11},   {0x4,7} },    // TC=8
    { {0xF,12},  {0xA,11},   {0x9,11},   {0x4,9} },    // TC=9
    { {0xB,12},  {0xE,12},   {0xD,12},   {0xC,11} },   // TC=10
    { {0x8,12},  {0xA,12},   {0x9,12},   {0x8,11} },   // TC=11
    { {0xF,13},  {0xE,13},   {0xD,13},   {0xC,12} },   // TC=12
    { {0xB,13},  {0xA,13},   {0x9,13},   {0xC,13} },   // TC=13
    { {0x7,13},  {0xB,14},   {0x6,13},   {0x8,13} },   // TC=14
    { {0x9,14},  {0x8,14},   {0xA,14},   {0x1,13} },   // TC=15
    { {0x7,14},  {0x6,14},   {0x5,14},   {0x4,14} },   // TC=16
  }
};

// Exact ITU-T H.264 Table 9-5 for nC in [4, 8) (verified against FFmpeg h264_cavlc.c)
static const VlcEntry kCoeffTokenNc4[17][4] = {
  { {15,4},  {0,0},    {0,0},    {0,0} },     // 0
  { {15,6},  {14,4},   {0,0},    {0,0} },     // 1
  { {11,6},  {15,5},   {13,4},   {0,0} },     // 2
  { {8,6},   {12,5},   {14,5},   {12,4} },    // 3
  { {15,7},  {10,5},   {11,5},   {11,4} },    // 4
  { {11,7},  {8,5},    {9,5},    {10,4} },    // 5
  { {9,7},   {14,6},   {13,6},   {9,4} },     // 6
  { {8,7},   {10,6},   {9,6},    {8,4} },     // 7
  { {15,8},  {14,7},   {13,7},   {13,5} },    // 8
  { {11,8},  {14,8},   {10,7},   {12,6} },    // 9
  { {15,9},  {10,8},   {13,8},   {12,7} },    // 10
  { {11,9},  {14,9},   {9,8},    {12,8} },    // 11
  { {8,9},   {10,9},   {13,9},   {8,8} },     // 12
  { {13,10}, {7,9},    {9,9},    {12,9} },    // 13
  { {9,10},  {12,10},  {11,10},  {10,10} },   // 14
  { {5,10},  {8,10},   {7,10},   {6,10} },    // 15
  { {1,10},  {4,10},   {3,10},   {2,10} },    // 16
};

// Table 9-5: Chroma DC (nC = -1), TC 0..4, T1 0..3
static const VlcEntry kCoeffTokenChromaDc[5][4] = {
  { {0x1,2},  {0,0},    {0,0},    {0,0} },   // 0
  { {0x7,6},  {0x1,1},  {0,0},    {0,0} },   // 1
  { {0x4,6},  {0x6,6},  {0x1,3},  {0,0} },   // 2
  { {0x3,6},  {0x3,7},  {0x2,7},  {0x5,6} }, // 3
  { {0x2,6},  {0x3,8},  {0x2,8},  {0x0,7} }, // 4
};

// Table 9-7 & 9-8: total_zeros[TotalCoeff - 1 (0..14)][total_zeros (0..15)]
static const VlcEntry kTotalZeros[15][16] = {
  // TC=1
  { {1,1},{3,3},{2,3},{3,4},{2,4},{3,5},{2,5},{3,6},{2,6},{3,7},{2,7},{3,8},{2,8},{3,9},{2,9},{1,9} },
  // TC=2
  { {7,3},{6,3},{5,3},{4,3},{3,3},{5,4},{4,4},{3,4},{2,4},{3,5},{2,5},{3,6},{2,6},{1,6},{0,6},{0,0} },
  // TC=3
  { {5,4},{7,3},{6,3},{5,3},{4,4},{3,4},{4,3},{3,3},{2,4},{3,5},{2,5},{1,6},{1,5},{0,6},{0,0},{0,0} },
  // TC=4
  { {3,5},{7,3},{5,4},{4,4},{6,3},{5,3},{4,3},{3,4},{3,3},{2,4},{2,5},{1,5},{0,5},{0,0},{0,0},{0,0} },
  // TC=5
  { {5,4},{4,4},{3,4},{7,3},{6,3},{5,3},{4,3},{3,3},{2,4},{1,5},{1,4},{0,5},{0,0},{0,0},{0,0},{0,0} },
  // TC=6
  { {1,6},{1,5},{7,3},{6,3},{5,3},{4,3},{3,3},{2,3},{1,4},{1,3},{0,6},{0,0},{0,0},{0,0},{0,0},{0,0} },
  // TC=7
  { {1,6},{1,5},{5,3},{4,3},{3,3},{3,2},{2,3},{1,4},{1,3},{0,6},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0} },
  // TC=8
  { {1,6},{1,4},{1,5},{3,3},{3,2},{2,2},{2,3},{1,3},{0,6},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0} },
  // TC=9
  { {1,6},{0,6},{1,4},{3,2},{2,2},{1,3},{1,2},{1,5},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0} },
  // TC=10
  { {1,5},{0,5},{1,3},{3,2},{2,2},{1,2},{1,4},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0} },
  // TC=11
  { {0,4},{1,4},{1,3},{2,3},{1,1},{3,3},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0} },
  // TC=12
  { {0,4},{1,4},{1,2},{1,1},{1,3},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0} },
  // TC=13
  { {0,3},{1,3},{1,1},{1,2},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0} },
  // TC=14
  { {0,2},{1,2},{1,1},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0} },
  // TC=15
  { {0,1},{1,1},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0},{0,0} },
};

// Table 9-9: total_zeros for Chroma DC (maxNumCoeff = 4), TC 1..3
static const VlcEntry kTotalZerosChromaDc[3][4] = {
  { {1,1}, {1,2}, {1,3}, {0,3} },
  { {1,1}, {1,2}, {0,2}, {0,0} },
  { {1,1}, {0,1}, {0,0}, {0,0} },
};

// Table 9-10: run_before[min(zerosLeft, 7) - 1][run_before 0..6]
static const VlcEntry kRunBefore[7][7] = {
  { {1,1}, {0,1}, {0,0}, {0,0}, {0,0}, {0,0}, {0,0} }, // zl=1
  { {1,1}, {1,2}, {0,2}, {0,0}, {0,0}, {0,0}, {0,0} }, // zl=2
  { {3,2}, {2,2}, {1,2}, {0,2}, {0,0}, {0,0}, {0,0} }, // zl=3
  { {3,2}, {2,2}, {1,2}, {1,3}, {0,3}, {0,0}, {0,0} }, // zl=4
  { {3,2}, {2,2}, {3,3}, {2,3}, {1,3}, {0,3}, {0,0} }, // zl=5
  { {3,2}, {0,3}, {1,3}, {3,3}, {2,3}, {5,3}, {4,3} }, // zl=6
  { {7,3}, {6,3}, {5,3}, {4,3}, {3,3}, {2,3}, {1,3} }, // zl>=7
};

// 4x4 zig-zag scan (index -> row*4 + col)
static const uint8_t kZigZag4x4[16] = {
  0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15
};

// 16 luma 4x4 sub-block scan order in Z-order: (bx, by) in 0..3
static const uint8_t kLumaBlockX[16] = { 0,1,0,1, 2,3,2,3, 0,1,0,1, 2,3,2,3 };
static const uint8_t kLumaBlockY[16] = { 0,0,1,1, 0,0,1,1, 2,2,3,3, 2,2,3,3 };

// Quantization tables
static const uint16_t kMf[6][3] = {
  {13107, 5243, 8066},
  {11916, 4660, 7490},
  {10082, 4194, 6554},
  { 9362, 3647, 5825},
  { 8192, 3355, 5243},
  { 7282, 2893, 4559}
};
static const uint8_t kLevelScale[6][3] = {
  {10, 16, 13},
  {11, 18, 14},
  {13, 20, 16},
  {14, 23, 18},
  {16, 25, 20},
  {18, 29, 23}
};
static const uint8_t kPosType[16] = {
  0, 2, 0, 2,
  2, 1, 2, 1,
  0, 2, 0, 2,
  2, 1, 2, 1
};

// ============================================================================
// CAVLC Residual Block Encoder (ITU-T H.264 §9.2)
// ============================================================================

void __attribute__((noinline, optimize("O2")))
H264EncodeCavlcBlock(H264BitWriter *bw, const int16_t *coeffs, int max_num_coeff, int nC) {
  int total_coeff = 0;
  int last_nz = -1;
  int16_t nz_levels[16];
  uint8_t nz_runs[16];

  // Collect non-zero coefficients in forward scan order
  int run = 0;
  for (int i = 0; i < max_num_coeff; i++) {
    if (coeffs[i] != 0) {
      nz_levels[total_coeff] = coeffs[i];
      nz_runs[total_coeff] = (uint8_t)run;
      total_coeff++;
      last_nz = i;
      run = 0;
    } else {
      run++;
    }
  }

  // Count trailing ones (up to 3) from the end
  int t1 = 0;
  for (int i = total_coeff - 1; i >= 0 && t1 < 3; i--) {
    if (nz_levels[i] == 1 || nz_levels[i] == -1) {
      t1++;
    } else {
      break;
    }
  }

  // 1. Write coeff_token
  if (nC == -1) {
    VlcEntry e = kCoeffTokenChromaDc[total_coeff][t1];
    bw_put(bw, e.bits, e.len);
  } else if (nC >= 8) {
    if (total_coeff == 0) {
      bw_put(bw, 0x03, 6);
    } else {
      bw_put(bw, ((total_coeff - 1) << 2) | t1, 6);
    }
  } else if (nC >= 4) {
    VlcEntry e = kCoeffTokenNc4[total_coeff][t1];
    bw_put(bw, e.bits, e.len);
  } else {
    int tbl = (nC >= 2) ? 1 : 0;
    VlcEntry e = kCoeffToken[tbl][total_coeff][t1];
    bw_put(bw, e.bits, e.len);
  }

  if (total_coeff == 0) return;

  // 2. Trailing ones signs (reverse order)
  for (int i = 0; i < t1; i++) {
    int16_t lv = nz_levels[total_coeff - 1 - i];
    bw_put(bw, (lv < 0) ? 1 : 0, 1);
  }

  // 3. Remaining levels (reverse order)
  int suffix_len = (total_coeff > 10 && t1 < 3) ? 1 : 0;
  for (int i = total_coeff - 1 - t1; i >= 0; i--) {
    int32_t lv = nz_levels[i];
    uint32_t level_code = (lv > 0) ? (uint32_t)((lv << 1) - 2) : (uint32_t)(((-lv) << 1) - 1);
    if (i == total_coeff - 1 - t1 && t1 < 3) {
      level_code -= 2;
    }

    uint32_t prefix = level_code >> suffix_len;
    if ((suffix_len == 0 && prefix < 14) || (suffix_len > 0 && prefix < 15)) {
      bw_put(bw, 1, (int)prefix + 1);
      if (suffix_len > 0) {
        bw_put(bw, level_code & ((1U << suffix_len) - 1), suffix_len);
      }
    } else if (suffix_len == 0 && level_code < 30) {
      bw_put(bw, 1, 15);  // prefix == 14: 14 zeros + 1
      bw_put(bw, level_code - 14, 4);
    } else {
      // Escape (ITU-T H.264 §9.2.2 / FFmpeg decode_residual): prefix == 15 -> 12-bit suffix
      uint32_t base = (suffix_len == 0) ? 30U : (15U << suffix_len);
      uint32_t esc_val = level_code - base;
      if (esc_val < 4096U) {
        bw_put(bw, 1, 16);  // 15 zeros + 1
        bw_put(bw, esc_val, 12);
      } else {
        uint32_t p = 16;
        while (esc_val >= (1U << (p - 3))) p++;
        uint32_t ext_val = esc_val - ((1U << (p - 3)) - 4096U);
        bw_put(bw, 1, (int)p + 1);
        bw_put(bw, ext_val, (int)(p - 3));
      }
    }

    int32_t abs_lv = (lv < 0) ? -lv : lv;
    if (suffix_len == 0) {
      suffix_len = 1;
    }
    if (abs_lv > (3 << (suffix_len - 1)) && suffix_len < 6) {
      suffix_len++;
    }
  }

  // 4. total_zeros
  int total_zeros = (last_nz + 1) - total_coeff;
  if (total_coeff < max_num_coeff) {
    VlcEntry tz = (nC == -1) ? kTotalZerosChromaDc[total_coeff - 1][total_zeros]
                             : kTotalZeros[total_coeff - 1][total_zeros];
    bw_put(bw, tz.bits, tz.len);
  }

  // 5. run_before (reverse order, skip the last coefficient as its run is implied)
  int zeros_left = total_zeros;
  for (int i = total_coeff - 1; i > 0 && zeros_left > 0; i--) {
    int rb = nz_runs[i];
    int idx = (zeros_left > 7) ? 6 : (zeros_left - 1);
    if (rb < 7) {
      VlcEntry e = kRunBefore[idx][rb];
      bw_put(bw, e.bits, e.len);
    } else {
      // zeros_left >= 7 and rb >= 7: (rb - 6) zeros + '1' -> wait: Table 9-10:
      // rb=7 -> 0001 (4 bits), rb=8 -> 00001 (5 bits)... i.e. (rb - 4) zeros + '1'
      int nzeros = rb - 4;
      bw_put(bw, 1, nzeros + 1);
    }
    zeros_left -= rb;
  }
}

static inline void EncodeCavlcBlock(H264BitWriter *bw, const int16_t *coeffs, int max_num_coeff, int nC) {
  H264EncodeCavlcBlock(bw, coeffs, max_num_coeff, nC);
}

// ============================================================================
// 4x4 Integer Forward/Inverse DCT, Hadamard & Quantization
// ============================================================================

static inline uint8_t ClampU8(int32_t v) {
  return (v < 0) ? 0 : ((v > 255) ? 255 : (uint8_t)v);
}

static void __attribute__((optimize("O2")))
ForwardDct4x4(const int16_t in[16], int32_t out[16]) {
  int32_t tmp[16];
  for (int i = 0; i < 4; i++) {
    int32_t x0 = in[i*4+0], x1 = in[i*4+1], x2 = in[i*4+2], x3 = in[i*4+3];
    int32_t s0 = x0 + x3, s3 = x0 - x3;
    int32_t s1 = x1 + x2, s2 = x1 - x2;
    tmp[i*4+0] = s0 + s1;
    tmp[i*4+1] = (s3 << 1) + s2;
    tmp[i*4+2] = s0 - s1;
    tmp[i*4+3] = s3 - (s2 << 1);
  }
  for (int j = 0; j < 4; j++) {
    int32_t x0 = tmp[0+j], x1 = tmp[4+j], x2 = tmp[8+j], x3 = tmp[12+j];
    int32_t s0 = x0 + x3, s3 = x0 - x3;
    int32_t s1 = x1 + x2, s2 = x1 - x2;
    out[0+j]  = s0 + s1;
    out[4+j]  = (s3 << 1) + s2;
    out[8+j]  = s0 - s1;
    out[12+j] = s3 - (s2 << 1);
  }
}

static void __attribute__((noinline, optimize("O2")))
InverseDct4x4Add(const int32_t in[16], const uint8_t *pred, int pred_stride,
                 uint8_t *rec, int rec_stride) {
  int32_t tmp[16];
  for (int i = 0; i < 4; i++) {
    int32_t x0 = in[i*4+0], x1 = in[i*4+1], x2 = in[i*4+2], x3 = in[i*4+3];
    int32_t e0 = x0 + x2, e1 = x0 - x2;
    int32_t e2 = (x1 >> 1) - x3, e3 = x1 + (x3 >> 1);
    tmp[i*4+0] = e0 + e3;
    tmp[i*4+1] = e1 + e2;
    tmp[i*4+2] = e1 - e2;
    tmp[i*4+3] = e0 - e3;
  }
  for (int j = 0; j < 4; j++) {
    int32_t x0 = tmp[0+j], x1 = tmp[4+j], x2 = tmp[8+j], x3 = tmp[12+j];
    int32_t e0 = x0 + x2, e1 = x0 - x2;
    int32_t e2 = (x1 >> 1) - x3, e3 = x1 + (x3 >> 1);
    rec[0 * rec_stride + j] = ClampU8((int32_t)pred[0 * pred_stride + j] + ((e0 + e3 + 32) >> 6));
    rec[1 * rec_stride + j] = ClampU8((int32_t)pred[1 * pred_stride + j] + ((e1 + e2 + 32) >> 6));
    rec[2 * rec_stride + j] = ClampU8((int32_t)pred[2 * pred_stride + j] + ((e1 - e2 + 32) >> 6));
    rec[3 * rec_stride + j] = ClampU8((int32_t)pred[3 * pred_stride + j] + ((e0 - e3 + 32) >> 6));
  }
}

static void __attribute__((optimize("O2")))
Hadamard4x4(const int32_t in[16], int32_t out[16], bool forward_div2) {
  int32_t tmp[16];
  for (int i = 0; i < 4; i++) {
    int32_t s0 = in[i*4+0] + in[i*4+3], s3 = in[i*4+0] - in[i*4+3];
    int32_t s1 = in[i*4+1] + in[i*4+2], s2 = in[i*4+1] - in[i*4+2];
    tmp[i*4+0] = s0 + s1;
    tmp[i*4+1] = s3 + s2;
    tmp[i*4+2] = s0 - s1;
    tmp[i*4+3] = s3 - s2;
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
      out[0+j]  = v0;
      out[4+j]  = v1;
      out[8+j]  = v2;
      out[12+j] = v3;
    }
  }
}

// 32-bit single-cycle quantization (max ac <= 32640, mf <= 13107 -> ac*mf + f < 2^29)
static inline int16_t Quant32(int32_t c, uint32_t mf, int qbits, uint32_t f) {
  uint32_t ac = (c < 0) ? (uint32_t)(-c) : (uint32_t)c;
  uint32_t lv = (ac * mf + f) >> qbits;
  if (lv > 2047U) lv = 2047U;
  return (int16_t)((c < 0) ? -(int32_t)lv : (int32_t)lv);
}

#if !defined(CONFIG_IDF_TARGET_ESP32S3)
static inline void PieDct2x4x4ColMajor(const int16_t *in4x8, int16_t *outA_cm, int16_t *outB_cm) {
  int16_t inA[16], inB[16];
  int32_t dA[16], dB[16];
  for (int r = 0; r < 4; r++) {
    for (int c = 0; c < 4; c++) {
      inA[r * 4 + c] = in4x8[r * 8 + c];
      inB[r * 4 + c] = in4x8[r * 8 + 4 + c];
    }
  }
  ForwardDct4x4(inA, dA);
  ForwardDct4x4(inB, dB);
  for (int r = 0; r < 4; r++) {
    for (int c = 0; c < 4; c++) {
      outA_cm[c * 4 + r] = (int16_t)dA[r * 4 + c];
      outB_cm[c * 4 + r] = (int16_t)dB[r * 4 + c];
    }
  }
}
#endif

// Column-major 4x4 zig-zag scan (index -> col*4 + row) matching PieDct2x4x4ColMajor output
static const uint8_t kZigZag4x4ColMajor[16] = {
  0, 4, 1, 2, 5, 8, 12, 9, 6, 3, 7, 10, 13, 14, 11, 15
};

// Z-order block index for (by, bx)
static const uint8_t kZOrderBlk[4][4] = {
  {  0,  1,  4,  5 },
  {  2,  3,  6,  7 },
  {  8,  9, 12, 13 },
  { 10, 11, 14, 15 }
};

// ============================================================================
// Intra 16x16 & Chroma 8x8 Prediction + Encoding
// ============================================================================

static void __attribute__((optimize("O2")))
BuildIntra16x16Pred(uint8_t pred[256], int mode,
                    const uint8_t *top, const uint8_t *left,
                    bool has_top, bool has_left) {
  if (mode == 0 && has_top) {  // Vertical
    for (int y = 0; y < 16; y++) memcpy(pred + y * 16, top, 16);
  } else if (mode == 1 && has_left) {  // Horizontal
    for (int y = 0; y < 16; y++) memset(pred + y * 16, left[y], 16);
  } else {  // DC (mode == 2)
    int sum = 0;
    uint8_t dc = 128;
    if (has_top && has_left) {
      for (int i = 0; i < 16; i++) sum += top[i] + left[i];
      dc = (uint8_t)((sum + 16) >> 5);
    } else if (has_top) {
      for (int i = 0; i < 16; i++) sum += top[i];
      dc = (uint8_t)((sum + 8) >> 4);
    } else if (has_left) {
      for (int i = 0; i < 16; i++) sum += left[i];
      dc = (uint8_t)((sum + 8) >> 4);
    }
    memset(pred, dc, 256);
  }
}

static void __attribute__((optimize("O2")))
BuildChroma8x8Pred(uint8_t pred[64], int mode,
                   const uint8_t *top, const uint8_t *left,
                   bool has_top, bool has_left) {
  if (mode == 1 && has_left) {  // ITU-T H.264 §8.3.4.2 Intra_Chroma_Horizontal
    for (int y = 0; y < 8; y++) memset(pred + y * 8, left[y], 8);
    return;
  }
  if (mode == 2 && has_top) {   // ITU-T H.264 §8.3.4.3 Intra_Chroma_Vertical
    for (int y = 0; y < 8; y++) memcpy(pred + y * 8, top, 8);
    return;
  }
  // mode == 0: ITU-T H.264 §8.3.4.1 exact 4x4 sub-block DC prediction for 8x8 chroma!
  uint8_t dc[4];
  int s0 = 0, s1 = 0, s2 = 0, s3 = 0;
  if (has_top) {
    for (int i = 0; i < 4; i++) { s0 += top[i]; s1 += top[4 + i]; }
  }
  if (has_left) {
    for (int i = 0; i < 4; i++) { s2 += left[i]; s3 += left[4 + i]; }
  }
  if (has_top && has_left) {
    dc[0] = (uint8_t)((s0 + s2 + 4) >> 3);
    dc[1] = (uint8_t)((s1 + 2) >> 2);
    dc[2] = (uint8_t)((s3 + 2) >> 2);
    dc[3] = (uint8_t)((s1 + s3 + 4) >> 3);
  } else if (has_top) {
    dc[0] = dc[2] = (uint8_t)((s0 + 2) >> 2);
    dc[1] = dc[3] = (uint8_t)((s1 + 2) >> 2);
  } else if (has_left) {
    dc[0] = dc[1] = (uint8_t)((s2 + 2) >> 2);
    dc[2] = dc[3] = (uint8_t)((s3 + 2) >> 2);
  } else {
    dc[0] = dc[1] = dc[2] = dc[3] = 128;
  }
  for (int y = 0; y < 4; y++) {
    memset(pred + y * 8 + 0, dc[0], 4);
    memset(pred + y * 8 + 4, dc[1], 4);
    memset(pred + (y + 4) * 8 + 0, dc[2], 4);
    memset(pred + (y + 4) * 8 + 4, dc[3], 4);
  }
}

static inline uint32_t PieSsd16x16(const uint8_t *cur, int cur_stride,
                                   const uint8_t *ref, int ref_stride) {
  return PieSsd16x8(cur, cur_stride, ref, ref_stride) +
         PieSsd16x8(cur + 8 * cur_stride, cur_stride, ref + 8 * ref_stride, ref_stride);
}

static inline uint32_t __attribute__((optimize("O2")))
ChromaSad8x8Fast(const uint8_t *cur, int cur_stride, const uint8_t pred[64]) {
  uint32_t sad = 0;
  for (int y = 0; y < 8; y += 2) {
    const uint8_t *c = cur + y * cur_stride;
    const uint8_t *p = pred + y * 8;
    for (int x = 0; x < 8; x++) {
      int d = (int)c[x] - (int)p[x];
      sad += (uint32_t)((d < 0) ? -d : d);
    }
  }
  return sad;
}

static uint32_t Sad16x16Fast(const uint8_t *cur, int cur_stride, const uint8_t pred[256]) {
  uint32_t sad = 0;
  for (int y = 0; y < 16; y += 2) {  // subsampled every 2nd row for speed
    const uint8_t *c = cur + y * cur_stride;
    const uint8_t *p = pred + y * 16;
    for (int x = 0; x < 16; x++) {
      int d = (int)c[x] - (int)p[x];
      sad += (d < 0) ? -d : d;
    }
  }
  return sad;
}

static inline uint32_t __attribute__((optimize("O2")))
ChromaSsd8x8(const uint8_t *cur, int cur_stride,
             const uint8_t *ref, int ref_stride) {
  uint32_t ssd = 0;
  for (int y = 0; y < 8; y++) {
    const uint8_t *c = cur + y * cur_stride;
    const uint8_t *r = ref + y * ref_stride;
    for (int x = 0; x < 8; x++) {
      int d = (int)c[x] - (int)r[x];
      ssd += (uint32_t)(d * d);
    }
  }
  return ssd;
}

static inline int CalcNc(bool has_left, uint8_t nA, bool has_top, uint8_t nB) {
  if (has_left && has_top) return (nA + nB + 1) >> 1;
  if (has_left) return nA;
  if (has_top) return nB;
  return 0;
}

// ============================================================================
// H264PieEncoder Dual-Core + PIE SIMD Implementation
// ============================================================================

static void H264Core0WorkerEntry(void *arg) {
  ((H264PieEncoder *)arg)->WorkerLoop();
  vTaskDelete(NULL);
}

static uint8_t *AllocAligned16PreferSram(size_t sz) {
  uint8_t *p = (uint8_t *)heap_caps_aligned_alloc(16, sz, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if (!p) {
    p = (uint8_t *)heap_caps_aligned_alloc(16, sz, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  }
  return p;
}

H264PieEncoder::H264PieEncoder() {
  Width = Height = MbW = MbH = 0;
  FrameNum = IdrPicId = 0;
  Qp = 24;
  SensorGainX16 = 16;
  Initialized = false;
  RefY = RefCb = RefCr = NULL;
  PrevY = PrevCb = PrevCr = NULL;
  memset(Slices, 0, sizeof(Slices));
  WorkerTask = NULL;
  WorkStartSem = NULL;
  WorkDoneSem = NULL;
  WorkerExit = false;
  JobYuyv = NULL;
  JobIsIdr = false;
  JobQp = 30;
  JobRefreshRow = 0;
}

H264PieEncoder::~H264PieEncoder() {
  Free();
}

void H264PieEncoder::WorkerLoop() {
  while (true) {
    if (xSemaphoreTake(WorkStartSem, portMAX_DELAY) != pdTRUE) continue;
    if (WorkerExit) {
      xSemaphoreGive(WorkDoneSem);
      break;
    }
    uint16_t mid = MbH / 2;
    EncodeSlice(1, mid, MbH, JobYuyv, JobIsIdr, JobQp, JobRefreshRow);
    xSemaphoreGive(WorkDoneSem);
  }
}

bool H264PieEncoder::Init(uint16_t width, uint16_t height) {
  Free();
  if ((width & 15) || (height & 15) || width == 0 || height == 0) return false;
  Width = width;
  Height = height;
  MbW = width / 16;
  MbH = height / 16;
  FrameNum = 0;
  IdrPicId = 0;
  Qp = 24;
  SensorGainX16 = 16;

  size_t y_size = (size_t)width * height;
  size_t c_size = y_size / 4;
  RefY   = (uint8_t *)heap_caps_aligned_alloc(16, y_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  RefCb  = (uint8_t *)heap_caps_aligned_alloc(16, c_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  RefCr  = (uint8_t *)heap_caps_aligned_alloc(16, c_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  PrevY  = (uint8_t *)heap_caps_aligned_alloc(16, y_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  PrevCb = (uint8_t *)heap_caps_aligned_alloc(16, c_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  PrevCr = (uint8_t *)heap_caps_aligned_alloc(16, c_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!RefY || !RefCb || !RefCr || !PrevY || !PrevCb || !PrevCr) {
    Free();
    return false;
  }

  for (int s = 0; s < 2; s++) {
    Slices[s].StripY  = AllocAligned16PreferSram((size_t)width * 16);
    Slices[s].StripCb = AllocAligned16PreferSram((size_t)(width / 2) * 8);
    Slices[s].StripCr = AllocAligned16PreferSram((size_t)(width / 2) * 8);
    Slices[s].RowBuf  = AllocAligned16PreferSram((size_t)width * 2);
    Slices[s].TopNzY  = (uint8_t *)calloc(MbW * 4, 1);
    Slices[s].TopNzCb = (uint8_t *)calloc(MbW * 2, 1);
    Slices[s].TopNzCr = (uint8_t *)calloc(MbW * 2, 1);
    Slices[s].RbspCap = 131072;  // 128 KB/slice in PSRAM prevents IDR overflow on detailed scenes at QP 20-24
    Slices[s].RbspBuf = (uint8_t *)heap_caps_malloc(Slices[s].RbspCap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!Slices[s].StripY || !Slices[s].StripCb || !Slices[s].StripCr || !Slices[s].RowBuf ||
        !Slices[s].TopNzY || !Slices[s].TopNzCb || !Slices[s].TopNzCr || !Slices[s].RbspBuf) {
      Serial.println(F("[H264_PIE] Slice allocation failed!"));
      Free();
      return false;
    }
  }

  WorkStartSem = xSemaphoreCreateBinary();
  WorkDoneSem  = xSemaphoreCreateBinary();
  WorkerExit = false;
  if (!WorkStartSem || !WorkDoneSem ||
      xTaskCreatePinnedToCore(H264Core0WorkerEntry, "H264Core0", 6144, this, 1, &WorkerTask, 0) != pdPASS) {
    Serial.println(F("[H264_PIE] Core 0 worker creation failed!"));
    WorkerTask = NULL;
    Free();
    return false;
  }

  memset(RefY, 128, y_size);
  memset(RefCb, 128, c_size);
  memset(RefCr, 128, c_size);
  memset(PrevY, 128, y_size);
  memset(PrevCb, 128, c_size);
  memset(PrevCr, 128, c_size);
  Initialized = true;
  Serial.printf("[H264_PIE] Dual-Core + PIE SIMD ready: %ux%u (sram0=%d, sram1=%d)\n",
                Width, Height,
                (int)esp_ptr_internal(Slices[0].StripY),
                (int)esp_ptr_internal(Slices[1].StripY));
  return true;
}

void H264PieEncoder::Free() {
  if (WorkerTask && WorkStartSem && WorkDoneSem) {
    WorkerExit = true;
    xSemaphoreGive(WorkStartSem);
    xSemaphoreTake(WorkDoneSem, pdMS_TO_TICKS(500));
    WorkerTask = NULL;
  }
  if (WorkStartSem) { vSemaphoreDelete(WorkStartSem); WorkStartSem = NULL; }
  if (WorkDoneSem)  { vSemaphoreDelete(WorkDoneSem);  WorkDoneSem = NULL; }

  if (RefY)   { free(RefY);   RefY = NULL; }
  if (RefCb)  { free(RefCb);  RefCb = NULL; }
  if (RefCr)  { free(RefCr);  RefCr = NULL; }
  if (PrevY)  { free(PrevY);  PrevY = NULL; }
  if (PrevCb) { free(PrevCb); PrevCb = NULL; }
  if (PrevCr) { free(PrevCr); PrevCr = NULL; }

  for (int s = 0; s < 2; s++) {
    if (Slices[s].StripY)  { free(Slices[s].StripY);  Slices[s].StripY = NULL; }
    if (Slices[s].StripCb) { free(Slices[s].StripCb); Slices[s].StripCb = NULL; }
    if (Slices[s].StripCr) { free(Slices[s].StripCr); Slices[s].StripCr = NULL; }
    if (Slices[s].RowBuf)  { free(Slices[s].RowBuf);  Slices[s].RowBuf = NULL; }
    if (Slices[s].TopNzY)  { free(Slices[s].TopNzY);  Slices[s].TopNzY = NULL; }
    if (Slices[s].TopNzCb) { free(Slices[s].TopNzCb); Slices[s].TopNzCb = NULL; }
    if (Slices[s].TopNzCr) { free(Slices[s].TopNzCr); Slices[s].TopNzCr = NULL; }
    if (Slices[s].RbspBuf) { free(Slices[s].RbspBuf); Slices[s].RbspBuf = NULL; }
  }
  Initialized = false;
}

size_t H264WriteSpsPpsExt(uint8_t *out_buf, size_t out_cap,
                          uint16_t mb_w, uint16_t mb_h,
                          uint8_t level_idc, uint16_t crop_bottom_px,
                          int8_t chroma_qp_offset,
                          bool constrained_intra) {
  size_t pos = 0;
  uint8_t tmp[64];
  H264BitWriter bw;

  // SPS: Constrained Baseline (profile 66, 0xE0)
  bw_init(&bw, tmp, sizeof(tmp));
  bw_put(&bw, 66, 8);
  bw_put(&bw, 0xE0, 8);
  bw_put(&bw, level_idc, 8);
  bw_put_ue(&bw, 0);          // sps_id
  bw_put_ue(&bw, 4);          // log2_max_frame_num_minus4 = 4 -> 8-bit frame_num (0..255)
  bw_put_ue(&bw, 2);          // pic_order_cnt_type = 2
  bw_put_ue(&bw, 1);          // max_num_ref_frames = 1
  bw_put(&bw, 0, 1);          // gaps_in_frame_num_value_allowed_flag
  bw_put_ue(&bw, mb_w - 1);
  bw_put_ue(&bw, mb_h - 1);
  bw_put(&bw, 1, 1);          // frame_mbs_only_flag
  bw_put(&bw, 1, 1);          // direct_8x8_inference_flag
  if (crop_bottom_px > 0) {
    bw_put(&bw, 1, 1);                    // frame_cropping_flag = 1
    bw_put_ue(&bw, 0);                    // frame_crop_left_offset
    bw_put_ue(&bw, 0);                    // frame_crop_right_offset
    bw_put_ue(&bw, 0);                    // frame_crop_top_offset
    bw_put_ue(&bw, crop_bottom_px / 2U);  // frame_crop_bottom_offset (CropUnitY = 2)
  } else {
    bw_put(&bw, 0, 1);                    // frame_cropping_flag = 0
  }
  // Annex-E VUI: full-range [0..255] ITU-R BT.601 (matches OV3660 JFIF/ISP YCbCr, preventing <16 shadow crush,
  // >235 highlight clipping, and 720p/1080p BT.709 hue shift) + zero-reorder-frame low-latency decoder hint!
  bw_put(&bw, 1, 1);          // vui_parameters_present_flag = 1
  bw_put(&bw, 0, 1);          // aspect_ratio_info_present_flag = 0
  bw_put(&bw, 0, 1);          // overscan_info_present_flag = 0
  bw_put(&bw, 1, 1);          // video_signal_type_present_flag = 1
  bw_put(&bw, 5, 3);          // video_format = 5 (Unspecified)
  bw_put(&bw, 1, 1);          // video_full_range_flag = 1 (0..255 PC/JFIF full range)
  bw_put(&bw, 1, 1);          // colour_description_present_flag = 1
  bw_put(&bw, 6, 8);          // colour_primaries = 6 (SMPTE 170M / BT.601)
  bw_put(&bw, 6, 8);          // transfer_characteristics = 6 (SMPTE 170M / BT.601)
  bw_put(&bw, 6, 8);          // matrix_coefficients = 6 (SMPTE 170M / BT.601)
  bw_put(&bw, 0, 1);          // chroma_loc_info_present_flag = 0
  bw_put(&bw, 0, 1);          // timing_info_present_flag = 0
  bw_put(&bw, 0, 1);          // nal_hrd_parameters_present_flag = 0
  bw_put(&bw, 0, 1);          // vcl_hrd_parameters_present_flag = 0
  bw_put(&bw, 0, 1);          // pic_struct_present_flag = 0
  bw_put(&bw, 1, 1);          // bitstream_restriction_flag = 1
  bw_put(&bw, 1, 1);          // motion_vectors_over_pic_boundaries_flag = 1
  bw_put_ue(&bw, 0);          // max_bytes_per_pic_denom
  bw_put_ue(&bw, 0);          // max_bits_per_mb_denom
  bw_put_ue(&bw, 10);         // log2_max_mv_length_horizontal
  bw_put_ue(&bw, 10);         // log2_max_mv_length_vertical
  bw_put_ue(&bw, 0);          // max_num_reorder_frames = 0 (zero B-frame reorder latency)
  bw_put_ue(&bw, 1);          // max_dec_frame_buffering = 1
  size_t len = bw_finish_rbsp(&bw);
  size_t n = H264WriteAnnexB(out_buf + pos, out_cap - pos, 0x67, tmp, len);
  if (n == 0) return 0;
  pos += n;

  // PPS: CAVLC, pic_init_qp=26, deblocking_filter_control_present=1
  bw_init(&bw, tmp, sizeof(tmp));
  bw_put_ue(&bw, 0);          // pps_id
  bw_put_ue(&bw, 0);          // sps_id
  bw_put(&bw, 0, 1);          // entropy_coding_mode_flag = CAVLC
  bw_put(&bw, 0, 1);          // bottom_field_pic_order_in_frame_present_flag
  bw_put_ue(&bw, 0);          // num_slice_groups_minus1
  bw_put_ue(&bw, 0);          // num_ref_idx_l0_default_active_minus1
  bw_put_ue(&bw, 0);          // num_ref_idx_l1_default_active_minus1
  bw_put(&bw, 0, 1);          // weighted_pred_flag
  bw_put(&bw, 0, 2);          // weighted_bipred_idc
  bw_put_se(&bw, 0);          // pic_init_qp_minus26 (26)
  bw_put_se(&bw, 0);          // pic_init_qs_minus26
  bw_put_se(&bw, chroma_qp_offset); // chroma_qp_index_offset
  bw_put(&bw, 1, 1);          // deblocking_filter_control_present_flag
  bw_put(&bw, constrained_intra ? 1 : 0, 1); // constrained_intra_pred_flag
  bw_put(&bw, 0, 1);          // redundant_pic_cnt_present_flag
  len = bw_finish_rbsp(&bw);
  n = H264WriteAnnexB(out_buf + pos, out_cap - pos, 0x68, tmp, len);
  if (n == 0) return 0;
  pos += n;

  return pos;
}

size_t H264PieEncoder::WriteSpsPps(uint8_t *out_buf, size_t out_cap) {
  return H264WriteSpsPpsExt(out_buf, out_cap, MbW, MbH, 30, 0, -2, false);
}

void __attribute__((optimize("O2")))
H264PieEncoder::EncodeSlice(int slice_idx, uint16_t mby_start, uint16_t mby_end,
                            const uint8_t *yuyv, bool is_idr, uint8_t qp, uint16_t refresh_row) {
  H264SliceCtx &sc = Slices[slice_idx];
  sc.RbspLen = 0;
  sc.SkippedMbs = 0;

  int qp_div6 = qp / 6;
  int qp_mod6 = qp % 6;
  int qbits = 15 + qp_div6;
  uint32_t f_intra = (1UL << qbits) / 3U;
  int qbits_dc = qbits + 1;
  uint32_t f_dc = f_intra << 1;

  static const uint8_t kChromaQp[52] = {
     0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15,16,17,18,19,
    20,21,22,23,24,25,26,27,28,29,29,30,31,32,32,33,34,34,35,35,
    36,36,37,37,37,38,38,38,39,39,39,39
  };
  int cqp = kChromaQp[(qp >= 2) ? (qp - 2) : 0];
  int cqp_div6 = cqp / 6;
  int cqp_mod6 = cqp % 6;
  int cqbits = 15 + cqp_div6;
  uint32_t cf_intra = (1UL << cqbits) / 3U;
  int cqbits_dc = cqbits + 1;
  uint32_t cf_dc = cf_intra << 1;

  H264BitWriter bw;
  bw_init(&bw, sc.RbspBuf, sc.RbspCap);
  bw_put_ue(&bw, (uint32_t)mby_start * MbW); // first_mb_in_slice (0 for Slice 0, 600 for Slice 1)
  bw_put_ue(&bw, is_idr ? 2 : 0);            // slice_type: 2=I (multi-slice allowed), 0=P (multi-slice allowed)
  bw_put_ue(&bw, 0);                         // pic_parameter_set_id
  bw_put(&bw, FrameNum & 0xFF, 8);           // frame_num (8 bits)
  if (is_idr) {
    bw_put_ue(&bw, IdrPicId & 0xFF);
    bw_put(&bw, 0, 1);                       // no_output_of_prior_pics_flag
    bw_put(&bw, 0, 1);                       // long_term_reference_flag
  } else {
    bw_put(&bw, 0, 1);                       // num_ref_idx_active_override_flag = 0
    bw_put(&bw, 0, 1);                       // ref_pic_list_modification_flag_l0 = 0
    bw_put(&bw, 0, 1);                       // adaptive_ref_pic_marking_mode_flag = 0
  }
  bw_put_se(&bw, (int32_t)qp - 26);          // slice_qp_delta
  bw_put_ue(&bw, 0);                         // disable_deblocking_filter_idc = 0 (decoder GPU deblocks full frame incl. y=240 slice seam!)
  bw_put_se(&bw, 1);                         // slice_alpha_c0_offset_div2 = +1
  bw_put_se(&bw, 1);                         // slice_beta_offset_div2 = +1

  memset(sc.TopNzY, 0, MbW * 4);
  memset(sc.TopNzCb, 0, MbW * 2);
  memset(sc.TopNzCr, 0, MbW * 2);

  uint32_t skip_run = 0;
  uint16_t skipped_mbs = 0;
  // Gain-aware PIE SIMD temporal P_SKIP threshold against PrevY/PrevCb/PrevCr (raw unquantized YUV422 pixels):
  // scales gently with OV3660 analog gain (0x350B) so indoor 6x gain background skips at ~96% while 16x8 half-blocks catch fine motion!
  uint32_t gain_excess = (SensorGainX16 > 16U) ? (uint32_t)(SensorGainX16 - 16U) : 0U;
  const uint32_t kSkipSsdThresh = 5400U + gain_excess * 58U;
  const uint32_t kSkipHalf16x8Thresh = (kSkipSsdThresh * 3U) / 5U;
  const uint32_t kSkipChromaSsdThresh = 3000U + gain_excess * 26U;

  uint16_t cw = Width / 2;
  alignas(16) uint8_t pred_y[256];
  alignas(16) uint8_t cand_y[256];
  alignas(16) uint8_t rec_y[256];
  alignas(16) int16_t diff_left[32], diff_right[32];
  alignas(16) int16_t dct_cm[4][16];
  uint8_t pred_cb[64], pred_cr[64];
  uint8_t cand_cb[64], cand_cr[64];
  uint8_t rec_cb[64], rec_cr[64];
  uint8_t top_y[16], left_y[16];
  uint8_t top_cb[8], left_cb[8], top_cr[8], left_cr[8];

  for (uint16_t mby = mby_start; mby < mby_end; mby++) {
    const uint8_t *yuyv_row = yuyv + (size_t)mby * 16 * Width * 2;
    for (int r = 0; r < 16; r++) {
      uint8_t *dy = sc.StripY + r * Width;
      uint8_t *du = ((r & 1) == 0) ? (sc.StripCb + (r >> 1) * cw) : NULL;
      uint8_t *dv = ((r & 1) == 0) ? (sc.StripCr + (r >> 1) * cw) : NULL;
      const uint8_t *src_r = yuyv_row + r * Width * 2;
      if (((uintptr_t)src_r & 15U) != 0) {
        memcpy(sc.RowBuf, src_r, (size_t)Width * 2);
        src_r = sc.RowBuf;
      }
      PieYuyvRowToYuv420(src_r, dy, du, dv, Width);
    }

    memset(sc.LeftNzY, 0, sizeof(sc.LeftNzY));
    memset(sc.LeftNzCb, 0, sizeof(sc.LeftNzCb));
    memset(sc.LeftNzCr, 0, sizeof(sc.LeftNzCr));
    bool have_sram_left = false;

    for (uint16_t mbx = 0; mbx < MbW; mbx++) {
      const uint8_t *cur_y  = sc.StripY  + mbx * 16;
      const uint8_t *cur_cb = sc.StripCb + mbx * 8;
      const uint8_t *cur_cr = sc.StripCr + mbx * 8;

      uint8_t *ref_y  = RefY  + (size_t)mby * 16 * Width + mbx * 16;
      uint8_t *ref_cb = RefCb + (size_t)mby * 8 * cw + mbx * 8;
      uint8_t *ref_cr = RefCr + (size_t)mby * 8 * cw + mbx * 8;
      uint8_t *prv_y  = PrevY  + (size_t)mby * 16 * Width + mbx * 16;
      uint8_t *prv_cb = PrevCb + (size_t)mby * 8 * cw + mbx * 8;
      uint8_t *prv_cr = PrevCr + (size_t)mby * 8 * cw + mbx * 8;

      if (!is_idr && mby != refresh_row) {
        uint32_t ssd_top = PieSsd16x8(cur_y, Width, prv_y, Width);
        if (ssd_top < kSkipHalf16x8Thresh) {
          uint32_t ssd_bot = PieSsd16x8(cur_y + 8 * Width, Width, prv_y + 8 * Width, Width);
          if (ssd_bot < kSkipHalf16x8Thresh && (ssd_top + ssd_bot) < kSkipSsdThresh) {
            uint32_t cssd = ChromaSsd8x8(cur_cb, cw, prv_cb, cw) +
                            ChromaSsd8x8(cur_cr, cw, prv_cr, cw);
            if (cssd < kSkipChromaSsdThresh) {
              skip_run++;
              skipped_mbs++;
              have_sram_left = false;
              memset(sc.LeftNzY, 0, 4);
              memset(sc.TopNzY + mbx * 4, 0, 4);
              memset(sc.LeftNzCb, 0, 2);
              memset(sc.TopNzCb + mbx * 2, 0, 2);
              memset(sc.LeftNzCr, 0, 2);
              memset(sc.TopNzCr + mbx * 2, 0, 2);
              continue;
            }
          }
        }
      }

      if (!is_idr) {
        bw_put_ue(&bw, skip_run);
        skip_run = 0;
      }

      // ITU-T H.264 §6.4.1: top neighbor is unavailable across slice boundary (mby == mby_start)!
      bool has_top = (mby > mby_start);
      bool has_left = (mbx > 0);
      if (has_top) {
        memcpy(top_y,  ref_y  - Width, 16);
        memcpy(top_cb, ref_cb - cw, 8);
        memcpy(top_cr, ref_cr - cw, 8);
      }
      if (has_left && !have_sram_left) {
        for (int r = 0; r < 16; r++) left_y[r] = ref_y[r * Width - 1];
        for (int r = 0; r < 8; r++) {
          left_cb[r] = ref_cb[r * cw - 1];
          left_cr[r] = ref_cr[r * cw - 1];
        }
      }

      // Intra 16x16 mode selection using 16-lane PIE SIMD SSD!
      int best_mode = 2;
      BuildIntra16x16Pred(pred_y, 2, top_y, left_y, has_top, has_left);
      uint32_t best_ssd = PieSsd16x16(cur_y, Width, pred_y, 16);
      if (has_top) {
        BuildIntra16x16Pred(cand_y, 0, top_y, left_y, has_top, has_left);
        uint32_t ssd = PieSsd16x16(cur_y, Width, cand_y, 16);
        if (ssd < best_ssd) { best_ssd = ssd; best_mode = 0; memcpy(pred_y, cand_y, 256); }
      }
      if (has_left) {
        BuildIntra16x16Pred(cand_y, 1, top_y, left_y, has_top, has_left);
        uint32_t ssd = PieSsd16x16(cur_y, Width, cand_y, 16);
        if (ssd < best_ssd) { best_ssd = ssd; best_mode = 1; memcpy(pred_y, cand_y, 256); }
      }

      // PIE SIMD 16x4 diff + dual 4x4 2D Forward DCT + 32-bit quant across 4 horizontal strips
      int32_t y_dc_mat[16];
      int16_t y_ac_q[16][15];
      uint8_t y_ac_nz[16];
      bool any_y_ac = false;

      for (int by = 0; by < 4; by++) {
        PieDiff16x4(cur_y + by * 4 * Width, Width, pred_y + by * 4 * 16, diff_left, diff_right);
        PieDct2x4x4ColMajor(diff_left,  dct_cm[0], dct_cm[1]);
        PieDct2x4x4ColMajor(diff_right, dct_cm[2], dct_cm[3]);

        for (int bx = 0; bx < 4; bx++) {
          uint8_t blk = kZOrderBlk[by][bx];
          const int16_t *cm = dct_cm[bx];
          y_dc_mat[by * 4 + bx] = cm[0];

          uint8_t nz = 0;
          for (int k = 1; k < 16; k++) {
            uint8_t cpos = kZigZag4x4ColMajor[k];
            int16_t q = Quant32(cm[cpos], kMf[qp_mod6][kPosType[cpos]], qbits, f_intra);
            y_ac_q[blk][k - 1] = q;
            if (q != 0) nz++;
          }
          y_ac_nz[blk] = nz;
          if (nz > 0) any_y_ac = true;
        }
      }

      // Luma 16x16 DC 4x4 Hadamard + 32-bit quant + inverse Hadamard
      int32_t dc_had[16];
      Hadamard4x4(y_dc_mat, dc_had, true);
      int16_t y_dc_q[16];
      int32_t y_dc_q_mat[16];
      for (int k = 0; k < 16; k++) {
        uint8_t pos = kZigZag4x4[k];
        int16_t q = Quant32(dc_had[pos], kMf[qp_mod6][0], qbits_dc, f_dc);
        y_dc_q[k] = q;
        y_dc_q_mat[pos] = q;
      }

      int32_t dc_inv[16];
      Hadamard4x4(y_dc_q_mat, dc_inv, false);
      int scale_dc = kLevelScale[qp_mod6][0];
      int shift_dc = qp_div6 - 2;

      // Reconstruct all 16 luma sub-blocks into fast SRAM rec_y[256], then 128-bit burst to PSRAM RefY
      for (int blk = 0; blk < 16; blk++) {
        int bx = kLumaBlockX[blk], by = kLumaBlockY[blk];
        int32_t idct_in[16] = {0};
        idct_in[0] = (dc_inv[by * 4 + bx] * scale_dc) << shift_dc;
        if (y_ac_nz[blk] > 0) {
          for (int k = 1; k < 16; k++) {
            int16_t q = y_ac_q[blk][k - 1];
            if (q != 0) {
              uint8_t pos = kZigZag4x4[k];
              idct_in[pos] = ((int32_t)q * kLevelScale[qp_mod6][kPosType[pos]]) << qp_div6;
            }
          }
        } else {
          // Fast DC-only 4x4 block reconstruction (skip 2D IDCT when all 15 AC coeffs == 0!)
          int32_t dc_delta = (idct_in[0] + 32) >> 6;
          for (int r = 0; r < 4; r++) {
            const uint8_t *py = pred_y + (by * 4 + r) * 16 + bx * 4;
            uint8_t *ry = rec_y + (by * 4 + r) * 16 + bx * 4;
            ry[0] = ClampU8((int32_t)py[0] + dc_delta);
            ry[1] = ClampU8((int32_t)py[1] + dc_delta);
            ry[2] = ClampU8((int32_t)py[2] + dc_delta);
            ry[3] = ClampU8((int32_t)py[3] + dc_delta);
          }
          continue;
        }
        InverseDct4x4Add(idct_in,
                         pred_y + by * 4 * 16 + bx * 4, 16,
                         rec_y  + by * 4 * 16 + bx * 4, 16);
      }
      for (int r = 0; r < 16; r++) left_y[r] = rec_y[r * 16 + 15];
      PieCopy16x16Strided(rec_y, 16, ref_y, Width);
      PieCopy16x16Strided(cur_y, Width, prv_y, Width);

      // Chroma Cb & Cr 8x8 3-mode (0=DC, 1=Horz, 2=Vert) prediction + 4x4 DCT + 2x2 DC Hadamard + 32-bit quant + SRAM recon
      int best_c_mode = 0;
      BuildChroma8x8Pred(pred_cb, 0, top_cb, left_cb, has_top, has_left);
      BuildChroma8x8Pred(pred_cr, 0, top_cr, left_cr, has_top, has_left);
      uint32_t best_c_sad = ChromaSad8x8Fast(cur_cb, cw, pred_cb) + ChromaSad8x8Fast(cur_cr, cw, pred_cr);
      if (has_left) {
        BuildChroma8x8Pred(cand_cb, 1, top_cb, left_cb, has_top, has_left);
        BuildChroma8x8Pred(cand_cr, 1, top_cr, left_cr, has_top, has_left);
        uint32_t csad = ChromaSad8x8Fast(cur_cb, cw, cand_cb) + ChromaSad8x8Fast(cur_cr, cw, cand_cr);
        if (csad < best_c_sad) {
          best_c_sad = csad;
          best_c_mode = 1;
          memcpy(pred_cb, cand_cb, 64);
          memcpy(pred_cr, cand_cr, 64);
        }
      }
      if (has_top) {
        BuildChroma8x8Pred(cand_cb, 2, top_cb, left_cb, has_top, has_left);
        BuildChroma8x8Pred(cand_cr, 2, top_cr, left_cr, has_top, has_left);
        uint32_t csad = ChromaSad8x8Fast(cur_cb, cw, cand_cb) + ChromaSad8x8Fast(cur_cr, cw, cand_cr);
        if (csad < best_c_sad) {
          best_c_sad = csad;
          best_c_mode = 2;
          memcpy(pred_cb, cand_cb, 64);
          memcpy(pred_cr, cand_cr, 64);
        }
      }

      int16_t cb_dc_q[4], cr_dc_q[4];
      int16_t cb_ac_q[4][15], cr_ac_q[4][15];
      uint8_t cb_ac_nz[4], cr_ac_nz[4];
      bool any_c_dc = false, any_c_ac = false;

      for (int ch = 0; ch < 2; ch++) {
        const uint8_t *cur_c = (ch == 0) ? cur_cb : cur_cr;
        const uint8_t *prd_c = (ch == 0) ? pred_cb : pred_cr;
        uint8_t *rec_c       = (ch == 0) ? rec_cb : rec_cr;
        uint8_t *ref_c       = (ch == 0) ? ref_cb : ref_cr;
        uint8_t *prv_c       = (ch == 0) ? prv_cb : prv_cr;
        uint8_t *lft_c       = (ch == 0) ? left_cb : left_cr;
        int16_t *dc_q        = (ch == 0) ? cb_dc_q : cr_dc_q;
        int16_t (*ac_q)[15]  = (ch == 0) ? cb_ac_q : cr_ac_q;
        uint8_t *ac_nz       = (ch == 0) ? cb_ac_nz : cr_ac_nz;

        int32_t c_dc[4];
        for (int b = 0; b < 4; b++) {
          int bx = (b & 1) * 4, by = (b >> 1) * 4;
          int16_t diff[16];
          for (int r = 0; r < 4; r++) {
            const uint8_t *cc = cur_c + (by + r) * cw + bx;
            const uint8_t *pc = prd_c + (by + r) * 8 + bx;
            diff[r*4+0] = (int16_t)cc[0] - (int16_t)pc[0];
            diff[r*4+1] = (int16_t)cc[1] - (int16_t)pc[1];
            diff[r*4+2] = (int16_t)cc[2] - (int16_t)pc[2];
            diff[r*4+3] = (int16_t)cc[3] - (int16_t)pc[3];
          }
          int32_t dct[16];
          ForwardDct4x4(diff, dct);
          c_dc[b] = dct[0];

          uint8_t nz = 0;
          for (int k = 1; k < 16; k++) {
            uint8_t pos = kZigZag4x4[k];
            int16_t q = Quant32(dct[pos], kMf[cqp_mod6][kPosType[pos]], cqbits, cf_intra);
            ac_q[b][k - 1] = q;
            if (q != 0) nz++;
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
        for (int b = 0; b < 4; b++) {
          int bx = (b & 1) * 4, by = (b >> 1) * 4;
          int32_t dc_val = ((ih[b] * cscale_dc) << cqp_div6) >> 1;
          if (ac_nz[b] > 0) {
            int32_t idct_in[16] = {0};
            idct_in[0] = dc_val;
            for (int k = 1; k < 16; k++) {
              int16_t q = ac_q[b][k - 1];
              if (q != 0) {
                uint8_t pos = kZigZag4x4[k];
                idct_in[pos] = ((int32_t)q * kLevelScale[cqp_mod6][kPosType[pos]]) << cqp_div6;
              }
            }
            InverseDct4x4Add(idct_in, prd_c + by * 8 + bx, 8, rec_c + by * 8 + bx, 8);
          } else {
            int32_t dc_delta = (dc_val + 32) >> 6;
            for (int r = 0; r < 4; r++) {
              const uint8_t *pc = prd_c + (by + r) * 8 + bx;
              uint8_t *rc = rec_c + (by + r) * 8 + bx;
              rc[0] = ClampU8((int32_t)pc[0] + dc_delta);
              rc[1] = ClampU8((int32_t)pc[1] + dc_delta);
              rc[2] = ClampU8((int32_t)pc[2] + dc_delta);
              rc[3] = ClampU8((int32_t)pc[3] + dc_delta);
            }
          }
        }
        for (int r = 0; r < 8; r++) {
          lft_c[r] = rec_c[r * 8 + 7];
          memcpy(ref_c + r * cw, rec_c + r * 8, 8);
          memcpy(prv_c + r * cw, cur_c + r * cw, 8);
        }
      }
      have_sram_left = true;

      int cbp_chroma = any_c_ac ? 2 : (any_c_dc ? 1 : 0);
      int cbp_luma = any_y_ac ? 1 : 0;
      uint32_t i_mb_type = 1 + (uint32_t)best_mode + 4 * (uint32_t)cbp_chroma + 12 * (uint32_t)cbp_luma;
      bw_put_ue(&bw, is_idr ? i_mb_type : (i_mb_type + 5));
      bw_put_ue(&bw, (uint32_t)best_c_mode);  // intra_chroma_pred_mode: 0=DC, 1=Horz, 2=Vert
      bw_put_se(&bw, 0);                      // mb_qp_delta = 0

      int nC_dc = CalcNc(has_left, sc.LeftNzY[0], has_top, sc.TopNzY[mbx * 4 + 0]);
      EncodeCavlcBlock(&bw, y_dc_q, 16, nC_dc);

      uint8_t cur_nz_y[4][4] = {{0}};
      if (cbp_luma) {
        for (int blk = 0; blk < 16; blk++) {
          int bx = kLumaBlockX[blk], by = kLumaBlockY[blk];
          bool hl = (bx > 0) || has_left;
          bool ht = (by > 0) || has_top;
          uint8_t nA = (bx > 0) ? cur_nz_y[by][bx - 1] : sc.LeftNzY[by];
          uint8_t nB = (by > 0) ? cur_nz_y[by - 1][bx] : sc.TopNzY[mbx * 4 + bx];
          EncodeCavlcBlock(&bw, y_ac_q[blk], 15, CalcNc(hl, nA, ht, nB));
          cur_nz_y[by][bx] = y_ac_nz[blk];
        }
      }
      for (int i = 0; i < 4; i++) {
        sc.LeftNzY[i] = cur_nz_y[i][3];
        sc.TopNzY[mbx * 4 + i] = cur_nz_y[3][i];
      }

      if (cbp_chroma >= 1) {
        EncodeCavlcBlock(&bw, cb_dc_q, 4, -1);
        EncodeCavlcBlock(&bw, cr_dc_q, 4, -1);
      }

      uint8_t cur_nz_cb[2][2] = {{0}}, cur_nz_cr[2][2] = {{0}};
      if (cbp_chroma == 2) {
        for (int b = 0; b < 4; b++) {
          int bx = b & 1, by = b >> 1;
          bool hl = (bx > 0) || has_left;
          bool ht = (by > 0) || has_top;
          uint8_t nA = (bx > 0) ? cur_nz_cb[by][bx - 1] : sc.LeftNzCb[by];
          uint8_t nB = (by > 0) ? cur_nz_cb[by - 1][bx] : sc.TopNzCb[mbx * 2 + bx];
          EncodeCavlcBlock(&bw, cb_ac_q[b], 15, CalcNc(hl, nA, ht, nB));
          cur_nz_cb[by][bx] = cb_ac_nz[b];
        }
        for (int b = 0; b < 4; b++) {
          int bx = b & 1, by = b >> 1;
          bool hl = (bx > 0) || has_left;
          bool ht = (by > 0) || has_top;
          uint8_t nA = (bx > 0) ? cur_nz_cr[by][bx - 1] : sc.LeftNzCr[by];
          uint8_t nB = (by > 0) ? cur_nz_cr[by - 1][bx] : sc.TopNzCr[mbx * 2 + bx];
          EncodeCavlcBlock(&bw, cr_ac_q[b], 15, CalcNc(hl, nA, ht, nB));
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
  }

  if (!is_idr && skip_run > 0) {
    bw_put_ue(&bw, skip_run);
  }

  sc.RbspLen = bw_finish_rbsp(&bw);
  sc.SkippedMbs = skipped_mbs;
}

size_t H264PieEncoder::EncodeYuyvFrame(const uint8_t *yuyv, uint8_t *out_buf, size_t out_cap,
                                       bool force_idr, H264PieStats *stats) {
  if (!Initialized || !yuyv || !out_buf) return 0;
  uint32_t t0 = micros();

  // Periodic IDR every 120 frames (~5-6s); RTCP PLI + rolling 1-row refresh handle mid-GOP recovery
  bool is_idr = force_idr || (FrameNum == 0) || (FrameNum >= 120);
  if (is_idr) {
    FrameNum = 0;
  }

  size_t out_pos = 0;
  if (is_idr) {
    out_pos = WriteSpsPps(out_buf, out_cap);
    if (out_pos == 0) return 0;
  }

  uint8_t qp = Qp;
  if (qp < 20) qp = 20;
  if (qp > 31) qp = 31;
  uint16_t refresh_row = (uint16_t)(FrameNum % MbH);
  uint16_t mid = MbH / 2;

  // Dispatch Slice 1 (bottom half: mby = 15..29) to Core 0 while Core 1 encodes Slice 0 (mby = 0..14)!
  JobYuyv = yuyv;
  JobIsIdr = is_idr;
  JobQp = qp;
  JobRefreshRow = refresh_row;
  xSemaphoreGive(WorkStartSem);

  EncodeSlice(0, 0, mid, yuyv, is_idr, qp, refresh_row);

  xSemaphoreTake(WorkDoneSem, portMAX_DELAY);

  if (Slices[0].RbspLen == 0 || Slices[1].RbspLen == 0) {
    Qp = 30;
    return 0;
  }

  uint8_t nal_hdr = is_idr ? 0x65 : 0x41;
  size_t n0 = WriteAnnexB(out_buf + out_pos, out_cap - out_pos, nal_hdr, Slices[0].RbspBuf, Slices[0].RbspLen);
  if (n0 == 0) { Qp = 30; return 0; }
  out_pos += n0;

  size_t n1 = WriteAnnexB(out_buf + out_pos, out_cap - out_pos, nal_hdr, Slices[1].RbspBuf, Slices[1].RbspLen);
  if (n1 == 0) { Qp = 30; return 0; }
  out_pos += n1;

  // Motion-proportional rate control: keeps full-frame motion crisp (QP <= 29) without blocking
  uint32_t total_mbs_frame = (uint32_t)MbW * MbH;
  uint32_t skipped_total   = (uint32_t)Slices[0].SkippedMbs + Slices[1].SkippedMbs;
  uint32_t coded_total     = (total_mbs_frame > skipped_total) ? (total_mbs_frame - skipped_total) : 0U;
  uint32_t p_budget_hi     = 2200U + coded_total * 20U;
  uint32_t p_budget_lo     = 1000U + coded_total * 10U;

  if (is_idr) {
    IdrPicId++;
    if (out_pos > 36000U && Qp < 29) Qp += 1;
    else if (out_pos < 14000U && Qp > 20) Qp -= 1;
  } else {
    if (out_pos > 44000U && Qp < 31) Qp += 2;
    else if (out_pos > p_budget_hi && Qp < 29) Qp += 1;
    else if (out_pos < p_budget_lo && Qp > 20) Qp -= 1;
    else if (Qp > 29 && out_pos < 44000U) Qp -= 1;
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
