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

struct WebRtcCandidateAddr {
  struct sockaddr_in addr;
  uint32_t prio;
  bool is_host;
  bool valid;
};

class WebRtcSession {
public:
  WebRtcSession();

  void Init(WebRtcSendOfferFn offer_cb, void *cb_ctx);
  void OnRequest(const char *req_id, uint32_t fps, uint32_t ttl_sec,
                 const char *stun_host, uint16_t stun_port);
  void OnAnswer(const char *sdp_str);
  void OnRemoteCandidate(const char *cand_str);
  void Stop();
  bool IsActive() const { return Active; }

  // Called by FreeRTOS task
  void TaskLoop();

private:
  WebRtcIdentity Identity;
  WebRtcSendOfferFn OfferCb;
  void *OfferCbCtx;

  volatile bool Active;
  volatile bool StopRequested;
  TaskHandle_t TaskHandle;
  SemaphoreHandle_t Lock;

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
  char StunHost[64];
  uint16_t StunPort;

  WebRtcCandidateAddr RemoteCands[WEBRTC_MAX_REMOTE_CANDS];
  int RemoteCandCount;
  struct sockaddr_in PeerAddr;
  bool HasPeerAddr;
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

  uint32_t FrameIdx;
  uint32_t LastFrameMs;
  uint32_t LastStunCheckMs;
  uint8_t *FrameBuf;
  size_t FrameBufCap;

  int FindRemoteCandidate(const struct sockaddr_in *from) const;

  bool DiscoverSrflx(const char *stun_host, uint16_t stun_port, char *out_ip, size_t ip_cap, uint16_t *out_port);
  void AddRemoteCandidateFromLine(const char *line);
  void SendStunBindingRequest(const struct sockaddr_in *dst, bool use_candidate);
  void HandleStunPacket(const uint8_t *pkt, size_t len, const struct sockaddr_in *from);
  bool SendUdpToPeer(const uint8_t *data, size_t len);
  static bool StaticSendToPeer(const uint8_t *data, size_t len, void *ctx);
};

extern WebRtcSession SystemWebRtc;
