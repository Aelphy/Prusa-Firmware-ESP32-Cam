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

private:
  uint16_t Width;
  uint16_t Height;
  uint16_t MbW;
  uint16_t MbH;
  uint32_t FrameNum;
  uint32_t IdrPicId;
  uint8_t  Qp;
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
