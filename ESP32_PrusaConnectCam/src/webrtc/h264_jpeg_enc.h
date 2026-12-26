#pragma once

#include <Arduino.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>

#include "h264_enc_pie.h"

// Persistent 64-byte reconstructed border pixels per 16x16 macroblock for zero-drift
// 3-mode I_16x16 (Vertical, Horizontal, DC) and 3-mode Chroma_8x8 (DC, Horizontal, Vertical)
// prediction without a multi-MB pixel reference frame.
struct H264MbBorderState {
  uint8_t  bot_y[16];
  uint8_t  right_y[16];
  uint8_t  bot_cb[8];
  uint8_t  right_cb[8];
  uint8_t  bot_cr[8];
  uint8_t  right_cr[8];
};

// 96-byte (16-byte aligned) Parseval DCT-domain temporal signature per 16x16 macroblock:
// 4 Luma 8x8 blocks x 8 int16 (z=0..6 + HF L1 sum) = 64 B
// 4 Chroma 8x8 blocks x 4 int16 (z=0..2 + HF L1 sum) = 32 B
struct alignas(16) H264MbDctSig {
  int16_t y_sig[4][8];
  int16_t c_sig[4][4];
};

struct JpegMcuCkpt {
  const uint8_t *ptr;
  uint64_t       bit_buf;
  int16_t        dc0;
  int16_t        dc1;
  int16_t        dc2;
  int8_t         bit_cnt;
  uint8_t        marker_hit;
};

// Compact 40-byte per-MCU top-row checkpoint + mask metadata (<=4.8 KB in internal L1 SRAM, eliminating full-row Huffman re-scans)
struct TopHalfMeta {
  JpegMcuCkpt ckpt;
  uint16_t    y0_rmask;  // (cmask << 8) | rmask
  uint16_t    y1_rmask;
  uint16_t    cb_rmask;
  uint16_t    cr_rmask;
  uint8_t     top_full;
  uint8_t     top_match;
};

// Decoded dequantized DCT blocks for one 16x8 bottom MCU (YUV422) in internal SRAM
struct alignas(16) JpegHalfMbDct {
  int16_t  y0[64];
  int16_t  y1[64];
  int16_t  cb[64];
  int16_t  cr[64];
  int16_t  y0_sig[8];
  int16_t  y1_sig[8];
  int16_t  cb_sig[4];
  int16_t  cr_sig[4];
  uint16_t y0_rmask;
  uint16_t y1_rmask;
  uint16_t cb_rmask;
  uint16_t cr_rmask;
};

// Full 16x16 macroblock dequantized DCT payload for Slice 0 Core-0 queue
struct JpegFullMbDct {
  int16_t  y[4][64];   // Y00, Y01, Y10, Y11
  int16_t  cb[2][64];  // Cb_top, Cb_bot (or Cb full in 4:2:0)
  int16_t  cr[2][64];  // Cr_top, Cr_bot (or Cr full in 4:2:0)
  uint16_t y_rmask[4];
  uint16_t cb_rmask[2];
  uint16_t cr_rmask[2];
};

struct H264MbEncodeScratch {
  int32_t w16[4][4][16];
  int32_t cw4_all[2][4][16];
  union {
    int16_t y_ac_q[16][15];
    int16_t y_i4_q[16][16];
  };
  int16_t cb_ac_q[4][15];
  int16_t cr_ac_q[4][15];
};

struct H264JpegSliceCtx {
  uint8_t *TopNzY;       // MbW * 4
  uint8_t *TopNzCb;      // MbW * 2
  uint8_t *TopNzCr;      // MbW * 2
  uint8_t *TopIsI4x4;    // MbW (1 = I_4x4, 0 = I_16x16 / P_SKIP)
  uint8_t *TopI4x4Modes; // MbW * 4 (bottom-row 4x4 modes by=3, bx=0..3)
  uint8_t  LeftNzY[4];
  uint8_t  LeftNzCb[2];
  uint8_t  LeftNzCr[2];
  uint8_t  LeftIsI4x4;
  uint8_t  LeftI4x4Modes[4];
  uint8_t  CurrQp;
  H264MbEncodeScratch *MbScratch;

  uint8_t *RbspBuf;
  size_t   RbspCap;
  size_t   RbspLen;
  uint16_t SkippedMbs;
};

struct JpegParseCtx;

class H264JpegDctEncoder {
public:
  H264JpegDctEncoder();
  ~H264JpegDctEncoder();

  bool Init(uint16_t width, uint16_t height);
  void Free();

  // Transcodes one hardware JPEG frame (YUV422 or YUV420) directly in the DCT domain
  // into 2-slice Constrained Baseline H.264 Annex-B across Core 1 + Core 0 without pixel unpacking.
  size_t EncodeJpegFrame(const uint8_t *jpeg_buf, size_t jpeg_len,
                         uint8_t *out_buf, size_t out_cap,
                         bool force_idr, H264PieStats *stats);

  void WorkerLoop();
  bool IsAllInternalSram() const { return AllSram; }
  void SetSensorGainX16(uint8_t gain_x16) { SensorGainX16 = gain_x16 ? gain_x16 : 16; }
  uint16_t GetLastRestartInterval() const { return LastRestartInterval; }

private:
  uint16_t Width;
  uint16_t Height;
  uint16_t CodedHeight;
  uint16_t CropBottom;
  uint16_t MbW;
  uint16_t MbH;
  uint16_t MidMbY;
  uint8_t  LevelIdc;
  uint32_t FrameNum;
  uint32_t IdrPicId;
  uint8_t  Qp;
  uint8_t  SensorGainX16;
  uint16_t LastRestartInterval;
  bool     Initialized;
  bool     AllSram;

  H264MbBorderState *Borders;     // MbW * MbH (20 B/MB in PSRAM)
  H264MbDctSig      *DctSigs;     // MbW * MbH (96 B/MB, 16-byte aligned in PSRAM)
  int16_t          (*TopY0)[64];  // <= 15.0 KB internal L1 SRAM
  int16_t          (*TopY1)[64];  // <= 15.0 KB internal L1 SRAM
  int16_t          (*TopCb)[64];  // <= 15.0 KB internal L1 SRAM
  int16_t          (*TopCr)[64];  // <= 15.0 KB internal L1 SRAM
  TopHalfMeta       *TopMeta;     // <=  6.1 KB internal L1 SRAM
  uint8_t           *RowSkip;     // <=  120 B internal L1 SRAM
  H264MbDctSig      *RowSigs;     // <= 11.5 KB 16-byte aligned scratch row signatures
  JpegHalfMbDct     *BotHalf;     // 576 B scratch bottom MCU in internal L1 SRAM
  JpegParseCtx      *Jctx;        // 6.2 KB LUT Huffman context in fast internal SRAM (off stack!)
  JpegFullMbDct     *LocalMb;     // Scratch MB in internal SRAM (off stack!)
  JpegFullMbDct     *Slice0Mbs;   // 32-row ring buffer (32 * MbW) in PSRAM for Core 0 Slice 0
  uint8_t           *Slice0Skip;  // MidMbY * MbW (1 = P_SKIP, 0 = coded in Slice0Mbs)

  H264JpegSliceCtx   Slices[2];

  TaskHandle_t       WorkerTask;
  TaskHandle_t       ProducerTask;
  SemaphoreHandle_t  WorkStartSem;
  SemaphoreHandle_t  WorkDoneSem;
  volatile bool      WorkerExit;
  volatile uint16_t  Slice0RowsReady;
  volatile uint16_t  Slice0RowsConsumed;
  volatile bool      JobAbort;
  bool               JobIsIdr;
  bool               JobIs420;
  uint8_t            JobQp;

  void EncodeSlice0Worker();
  void EncodeCodedMb(int slice_idx, uint16_t mbx, uint16_t mby, uint16_t mby_start,
                     const JpegFullMbDct &mb, bool is_idr, bool is_420,
                     uint8_t qp, H264BitWriter *bw);
};
