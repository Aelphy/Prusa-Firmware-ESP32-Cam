#pragma once

#include <Arduino.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <lwip/sockets.h>

#include "webrtc_crypto.h"
#include "webrtc_dtls.h"
#include "webrtc_srtp.h"
#include "h264_enc_pie.h"
#include "h264_jpeg_enc.h"

typedef bool (*WebRtcSendOfferFn)(const char *req_id, const char *sdp_str, void *ctx);

#define WEBRTC_MAX_REMOTE_CANDS 12

struct WebRtcIceConfig {
  char stun_host[64];
  uint16_t stun_port;
  bool has_stun;
  char turn_host[64];
  uint16_t turn_port;
  char turn_user[128];
  char turn_pass[128];
  bool has_turn;
  bool relay_only;
};

struct WebRtcCandidateAddr {
  struct sockaddr_in addr;
  uint32_t prio;
  bool is_host;
  bool is_relay;
  uint8_t turn_bind_tries;
  uint32_t turn_bind_ms;
  bool turn_bind_failed;
  bool turn_chan_bound;
  uint16_t turn_chan;
  bool valid;
};

class WebRtcSession {
public:
  WebRtcSession();

  void Init(WebRtcSendOfferFn offer_cb, void *cb_ctx);
  void OnRequest(const char *req_id, uint32_t fps, uint32_t ttl_sec,
                 const WebRtcIceConfig *ice_cfg, uint8_t req_video_tier = 0,
                 bool req_tier_turn_only = false);
  void OnAnswer(const char *sdp_str);
  void OnRemoteCandidate(const char *cand_str);
  void Stop();
  bool IsActive() const { return Active; }
  String GetDiagLog();

  // Called by FreeRTOS tasks
  void TaskLoop();
  void TxWorkerLoop();

private:
  WebRtcIdentity Identity;
  WebRtcSendOfferFn OfferCb;
  void *OfferCbCtx;

  volatile bool Active;
  volatile bool StopRequested;
  TaskHandle_t TaskHandle;
  SemaphoreHandle_t Lock;
  SemaphoreHandle_t SockLock;

  // Core-0 Async SRTP + Paced UDP TX Worker (double-buffered off Core 1's encode path)
  TaskHandle_t TxTaskHandle;
  SemaphoreHandle_t TxStartSem;
  SemaphoreHandle_t TxIdleSem;
  volatile bool TxWorkerExit;
  const uint8_t *TxJobBuf;
  size_t TxJobLen;
  uint32_t TxJobTs90k;
  volatile bool TxLastOk;

  int UdpSock;
  uint16_t LocalPort;
  char ReqId[64];
  char LocalUfrag[16];
  char LocalPwd[32];
  char RemoteUfrag[32];
  char RemotePwd[64];
  uint32_t Ssrc;
  uint32_t TargetFps;
  uint32_t TtlSec;
  uint32_t StartMs;
  uint32_t LastPeerRxMs;
  uint32_t LastKeepaliveTxMs;
  uint32_t LastSnapTeeMs;
  uint8_t RequestedVideoTier;
  bool RequestedTierTurnOnly;
  uint8_t InitialCameraVideoTier;
  WebRtcIceConfig IceCfg;

  // RFC 5766 TURN-UDP relay state
  int TurnSock;
  struct sockaddr_in TurnServerAddr;
  bool TurnAllocated;
  char RelayIp[24];
  uint16_t RelayPort;
  char TurnRealm[128];
  char TurnNonce[128];
  uint8_t TurnKey[16];
  bool HasTurnKey;
  uint32_t LastTurnRefreshMs;
  uint8_t *TurnTxBuf;

  WebRtcCandidateAddr RemoteCands[WEBRTC_MAX_REMOTE_CANDS];
  int RemoteCandCount;
  struct sockaddr_in PeerAddr;
  bool HasPeerAddr;
  bool PeerViaTurn;
  bool IceNominated;

  WebRtcDtls Dtls;
  WebRtcSrtp Srtp;
  H264PieEncoder Encoder;
  H264JpegDctEncoder JpegEncoder;
  bool SrtpStarted;
  bool ForceIdr;
  bool YuvStarted;
  bool UseJpegDct;
  uint16_t StreamW;
  uint16_t StreamH;
  uint8_t ActiveCfgFrameSize;
  uint8_t ActiveJpegQuality;

  uint32_t FrameIdx;
  uint32_t LastFrameMs;
  uint32_t LastStunCheckMs;
  uint8_t *FrameBuf[2];
  uint8_t FrameBufIdx;
  size_t FrameBufCap;
  char *DiagLog;
  size_t DiagLogLen;

  void LogDiag(const char *fmt, ...);
  void WaitTxIdle();
  uint8_t ResolveTargetFrameSize();
  bool HasSameSubnetHostCandidate() const;
  int FindRemoteCandidate(const struct sockaddr_in *from) const;
  int EnsureRemoteCandidateUnlocked(const struct sockaddr_in *from, bool is_host, bool is_relay, uint32_t prio);

  void GatherCandidatesParallel(bool *out_has_srflx, char *srflx_ip, size_t ip_cap, uint16_t *srflx_port,
                                bool *out_has_turn, char *turn_mapped_ip, size_t tm_cap, uint16_t *turn_mapped_port);
  void ComputeTurnKey();
  size_t AppendTurnAuth(uint8_t *pkt, size_t pos) const;
  bool TurnSendChannelBind(int cand_idx);
  bool TurnSendRefresh(uint32_t lifetime_sec);
  bool TurnSendToAddr(const struct sockaddr_in *dst, const uint8_t *data, size_t len);
  void HandleTurnPacket(const uint8_t *pkt, size_t len);
  void OnPeerPayload(const uint8_t *pkt, size_t len, const struct sockaddr_in *from, bool via_turn);

  void AddRemoteCandidateFromLine(const char *line);
  void SendStunBindingRequest(const struct sockaddr_in *dst, bool use_candidate, bool via_turn);
  void HandleStunPacket(const uint8_t *pkt, size_t len, const struct sockaddr_in *from, bool via_turn);
  bool SendUdpToPeer(const uint8_t *data, size_t len);
  static bool StaticSendToPeer(const uint8_t *data, size_t len, void *ctx);
};

extern WebRtcSession SystemWebRtc;
