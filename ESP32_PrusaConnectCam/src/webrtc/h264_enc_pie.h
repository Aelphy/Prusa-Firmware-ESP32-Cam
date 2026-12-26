#pragma once

#include <Arduino.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>

struct H264PieStats {
  uint32_t encode_us;
  uint16_t skipped_mbs;
  uint16_t total_mbs;
  uint8_t  qp_used;
  bool     is_idr;
};

struct H264BitWriter {
  uint8_t *buf;
  size_t   cap;
  size_t   byte_pos;
  uint64_t bit_buf;
  int      bit_cnt;
  bool     overflow;
};

static inline void bw_init(H264BitWriter *bw, uint8_t *buf, size_t cap) {
  bw->buf = buf;
  bw->cap = cap;
  bw->byte_pos = 0;
  bw->bit_buf = 0;
  bw->bit_cnt = 0;
  bw->overflow = false;
}

static inline void bw_flush_bytes(H264BitWriter *bw) {
  while (bw->bit_cnt >= 8) {
    bw->bit_cnt -= 8;
    uint8_t b = (uint8_t)((bw->bit_buf >> bw->bit_cnt) & 0xFFULL);
    if (bw->byte_pos < bw->cap) {
      bw->buf[bw->byte_pos++] = b;
    } else {
      bw->overflow = true;
    }
  }
}

static inline void bw_put(H264BitWriter *bw, uint32_t val, int nbits) {
  if (nbits <= 0) return;
  uint64_t mask = (nbits >= 32) ? 0xFFFFFFFFULL : ((1ULL << nbits) - 1ULL);
  bw->bit_buf = (bw->bit_buf << nbits) | ((uint64_t)val & mask);
  bw->bit_cnt += nbits;
  if (bw->bit_cnt >= 32) {
    bw_flush_bytes(bw);
  }
}

static inline void bw_put_ue(H264BitWriter *bw, uint32_t v) {
  uint32_t code = v + 1;
  int bits = 31 - __builtin_clz(code);
  if (bits > 0) bw_put(bw, 0, bits);
  bw_put(bw, code, bits + 1);
}

static inline void bw_put_se(H264BitWriter *bw, int32_t v) {
  uint32_t u = (v <= 0) ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);
  bw_put_ue(bw, u);
}

static inline size_t bw_finish_rbsp(H264BitWriter *bw) {
  bw_put(bw, 1, 1);
  int rem = bw->bit_cnt & 7;
  if (rem != 0) {
    bw_put(bw, 0, 8 - rem);
  }
  bw_flush_bytes(bw);
  return bw->overflow ? 0 : bw->byte_pos;
}

size_t H264WriteAnnexB(uint8_t *dst, size_t dst_cap, uint8_t nal_hdr,
                       const uint8_t *rbsp, size_t rbsp_len);
size_t H264WriteSpsPpsExt(uint8_t *out_buf, size_t out_cap,
                          uint16_t mb_w, uint16_t mb_h,
                          uint8_t level_idc, uint16_t crop_bottom_px,
                          int8_t chroma_qp_offset = 0,
                          bool constrained_intra = false);
void H264EncodeCavlcBlock(H264BitWriter *bw, const int16_t *coeffs, int max_num_coeff, int nC);

struct H264SliceCtx {
  // 16-byte aligned internal SRAM (or PSRAM fallback) strip buffers for PIE SIMD
  uint8_t *StripY;
  uint8_t *StripCb;
  uint8_t *StripCr;
  uint8_t *RowBuf;

  // Neighbor non-zero coefficient counts for CAVLC nC calculation
  uint8_t *TopNzY;    // MbW * 4
  uint8_t *TopNzCb;   // MbW * 2
  uint8_t *TopNzCr;   // MbW * 2
  uint8_t  LeftNzY[4];
  uint8_t  LeftNzCb[2];
  uint8_t  LeftNzCr[2];

  // Per-slice scratch RBSP buffer in PSRAM
  uint8_t *RbspBuf;
  size_t   RbspCap;
  size_t   RbspLen;
  uint16_t SkippedMbs;
};

class H264PieEncoder {
public:
  H264PieEncoder();
  ~H264PieEncoder();

  bool Init(uint16_t width, uint16_t height);
  void Free();

  // Encodes one YUYV (YUV422) frame of size width*height*2 into Annex-B H.264
  // Constrained Baseline using 2 parallel slices across Core 0 & Core 1 + PIE SIMD.
  size_t EncodeYuyvFrame(const uint8_t *yuyv, uint8_t *out_buf, size_t out_cap,
                         bool force_idr, H264PieStats *stats);

  // Internal entry point for Core 0 slice worker task
  void WorkerLoop();
  void SetSensorGainX16(uint8_t gain_x16) { SensorGainX16 = gain_x16 ? gain_x16 : 16; }

private:
  uint16_t Width;
  uint16_t Height;
  uint16_t MbW;
  uint16_t MbH;
  uint32_t FrameNum;
  uint32_t IdrPicId;
  uint8_t  Qp;
  uint8_t  SensorGainX16;
  bool     Initialized;

  // Reconstructed reference frame in PSRAM (YUV420 planar, 16-byte aligned)
  uint8_t *RefY;
  uint8_t *RefCb;
  uint8_t *RefCr;

  // Last-coded raw source pixels in PSRAM for quantization-error-free temporal P_SKIP detection
  uint8_t *PrevY;
  uint8_t *PrevCb;
  uint8_t *PrevCr;

  // Dual-slice contexts (Slice 0 on Core 1, Slice 1 on Core 0)
  H264SliceCtx Slices[2];

  // Core 0 worker synchronization
  TaskHandle_t      WorkerTask;
  SemaphoreHandle_t WorkStartSem;
  SemaphoreHandle_t WorkDoneSem;
  volatile bool     WorkerExit;

  // Per-frame shared read-only job parameters for worker
  const uint8_t *JobYuyv;
  bool           JobIsIdr;
  uint8_t        JobQp;
  uint16_t       JobRefreshRow;

  void EncodeSlice(int slice_idx, uint16_t mby_start, uint16_t mby_end,
                   const uint8_t *yuyv, bool is_idr, uint8_t qp, uint16_t refresh_row);
  size_t WriteSpsPps(uint8_t *out_buf, size_t out_cap);
};
