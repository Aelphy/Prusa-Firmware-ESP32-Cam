#include "webrtc_session.h"
#include "../camera/camera.h"

#include <WiFi.h>
#include <lwip/netdb.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <esp_heap_caps.h>

WebRtcSession SystemWebRtc;

#define STUN_MAGIC_COOKIE       0x2112A442UL
#define STUN_BINDING_REQUEST    0x0001
#define STUN_BINDING_RESPONSE   0x0101
#define TURN_ALLOCATE_REQUEST   0x0003
#define TURN_ALLOCATE_RESPONSE  0x0103
#define TURN_ALLOCATE_ERROR     0x0113
#define TURN_REFRESH_REQUEST    0x0004
#define TURN_REFRESH_RESPONSE   0x0104
#define TURN_REFRESH_ERROR      0x0114
#define TURN_SEND_INDICATION    0x0016
#define TURN_DATA_INDICATION    0x0017
#define TURN_CHANBIND_REQUEST   0x0009
#define TURN_CHANBIND_RESPONSE  0x0109
#define TURN_CHANBIND_ERROR     0x0119

#define STUN_ATTR_MAPPED_ADDR   0x0001
#define STUN_ATTR_USERNAME      0x0006
#define STUN_ATTR_MSG_INTEGRITY 0x0008
#define STUN_ATTR_ERROR_CODE    0x0009
#define TURN_ATTR_CHANNEL_NUM   0x000C
#define TURN_ATTR_LIFETIME      0x000D
#define TURN_ATTR_XOR_PEER_ADDR 0x0012
#define TURN_ATTR_DATA          0x0013
#define TURN_ATTR_REALM         0x0014
#define TURN_ATTR_NONCE         0x0015
#define TURN_ATTR_XOR_RELAYED   0x0016
#define TURN_ATTR_REQ_TRANSPORT 0x0019
#define STUN_ATTR_XOR_MAPPED    0x0020
#define STUN_ATTR_PRIORITY      0x0024
#define STUN_ATTR_USE_CANDIDATE 0x0025
#define STUN_ATTR_FINGERPRINT   0x8028
#define STUN_ATTR_ICE_CONTROLLING 0x802A

#define TURN_TX_BUF_CAP         1600

static inline uint16_t r16(const uint8_t *p) { return ((uint16_t)p[0] << 8) | p[1]; }
static inline uint32_t r32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void w16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xFF); }
static inline void w32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v & 0xFF);
}

static bool IsNonPublicIpv4(uint32_t host_ip) {
  if ((host_ip >> 24) == 0 || (host_ip >> 24) == 10 || (host_ip >> 24) == 127) return true;
  if ((host_ip & 0xFFF00000UL) == 0xAC100000UL) return true;  // 172.16.0.0/12
  if ((host_ip & 0xFFFF0000UL) == 0xC0A80000UL) return true;  // 192.168.0.0/16
  if ((host_ip & 0xFFFF0000UL) == 0xA9FE0000UL) return true;  // 169.254.0.0/16
  if ((host_ip & 0xFFC00000UL) == 0x64400000UL) return true;  // 100.64.0.0/10 (RFC 6598 CGNAT)
  return false;
}

static size_t WriteStunAttr(uint8_t *pkt, size_t pos, uint16_t atype, const void *val, uint16_t alen) {
  w16(pkt + pos, atype); pos += 2;
  w16(pkt + pos, alen);  pos += 2;
  if (alen > 0 && val) {
    memcpy(pkt + pos, val, alen);
    pos += alen;
  }
  while (pos & 3) pkt[pos++] = 0;
  return pos;
}

static size_t WriteXorAddrAttr(uint8_t *pkt, size_t pos, uint16_t atype, const struct sockaddr_in *sa) {
  uint8_t val[8];
  val[0] = 0x00;
  val[1] = 0x01;  // IPv4
  uint16_t xport = ntohs(sa->sin_port) ^ (uint16_t)(STUN_MAGIC_COOKIE >> 16);
  uint32_t xip   = ntohl(sa->sin_addr.s_addr) ^ STUN_MAGIC_COOKIE;
  w16(val + 2, xport);
  w32(val + 4, xip);
  return WriteStunAttr(pkt, pos, atype, val, 8);
}

static bool ParseXorAddrAttr(const uint8_t *val, uint16_t alen,
                             struct sockaddr_in *out_sa,
                             char *out_ip, size_t ip_cap, uint16_t *out_port) {
  if (alen < 8 || val[1] != 0x01) return false;
  uint16_t hport = r16(val + 2) ^ (uint16_t)(STUN_MAGIC_COOKIE >> 16);
  uint32_t hip   = r32(val + 4) ^ STUN_MAGIC_COOKIE;
  if (out_sa) {
    memset(out_sa, 0, sizeof(*out_sa));
    out_sa->sin_family = AF_INET;
    out_sa->sin_port = htons(hport);
    out_sa->sin_addr.s_addr = htonl(hip);
  }
  if (out_ip && ip_cap > 0) {
    snprintf(out_ip, ip_cap, "%u.%u.%u.%u",
             (unsigned)((hip >> 24) & 0xFF), (unsigned)((hip >> 16) & 0xFF),
             (unsigned)((hip >> 8) & 0xFF),  (unsigned)(hip & 0xFF));
  }
  if (out_port) *out_port = hport;
  return true;
}

static inline void PaceAfterSend() {
  static uint8_t s_burst_cnt = 0;
  // Smooth Wi-Fi MAC TX pacing (~90 us/pkt + brief drain every 16 pkts) prevents lwIP/Wi-Fi silent UDP drops on large motion bursts
  if ((++s_burst_cnt & 15U) == 0U) {
    esp_rom_delay_us(260);
  } else {
    esp_rom_delay_us(90);
  }
}

static bool SendDatagramLocked(SemaphoreHandle_t sock_lock, int sock, const uint8_t *data, size_t len,
                               const struct sockaddr_in *dst, bool pace) {
  if (sock < 0 || !dst || !data) return false;
  for (int attempt = 0; attempt < 64; attempt++) {
    if (sock_lock) xSemaphoreTake(sock_lock, portMAX_DELAY);
    int ret = sendto(sock, data, len, 0, (const struct sockaddr *)dst, sizeof(*dst));
    int saved_err = (ret < 0) ? errno : 0;
    if (sock_lock) xSemaphoreGive(sock_lock);

    if (ret == (int)len) {
      if (pace) PaceAfterSend();
      return true;
    }
    if (saved_err == ENOMEM || saved_err == EAGAIN || saved_err == EWOULDBLOCK) {
      if (attempt < 6) {
        esp_rom_delay_us(400);
      } else {
        vTaskDelay(1);  // Yield outside SockLock so lwIP/Wi-Fi TX ring can drain large HD/FHD IDR bursts
      }
      continue;
    }
    break;
  }
  return false;
}

static int RecvDatagramLocked(SemaphoreHandle_t sock_lock, int sock, uint8_t *buf, size_t cap, struct sockaddr_in *from) {
  if (sock < 0 || !buf || !from) return -1;
  socklen_t flen = sizeof(*from);
  if (sock_lock) xSemaphoreTake(sock_lock, portMAX_DELAY);
  int n = recvfrom(sock, buf, cap, 0, (struct sockaddr *)from, &flen);
  if (sock_lock) xSemaphoreGive(sock_lock);
  return n;
}

struct WebRtcDnsCacheEntry {
  char host[64];
  struct in_addr addr;
  uint32_t ts_ms;
  bool valid;
};

static WebRtcDnsCacheEntry s_dns_cache[3];

static bool ResolveHostCached(const char *host, uint16_t port, struct sockaddr_in *out_sa) {
  if (!host || !host[0] || !out_sa) return false;
  memset(out_sa, 0, sizeof(*out_sa));
  out_sa->sin_family = AF_INET;
  out_sa->sin_port = htons(port);

  if (inet_aton(host, &out_sa->sin_addr) != 0) {
    return true;
  }

  uint32_t now = millis();
  if (WiFi.status() == WL_CONNECTED) {
    for (int i = 0; i < 3; i++) {
      if (s_dns_cache[i].valid && (now - s_dns_cache[i].ts_ms) < 600000UL &&
          strcmp(s_dns_cache[i].host, host) == 0) {
        out_sa->sin_addr = s_dns_cache[i].addr;
        return true;
      }
    }
  }

  struct addrinfo hints = {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  struct addrinfo *res = NULL;
  char port_str[8];
  snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
  if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
    return false;
  }
  memcpy(out_sa, res->ai_addr, sizeof(*out_sa));
  freeaddrinfo(res);

  int slot = 0;
  uint32_t oldest_age = 0;
  for (int i = 0; i < 3; i++) {
    if (!s_dns_cache[i].valid || strcmp(s_dns_cache[i].host, host) == 0) {
      slot = i;
      break;
    }
    uint32_t age = now - s_dns_cache[i].ts_ms;
    if (age >= oldest_age) {
      oldest_age = age;
      slot = i;
    }
  }
  strncpy(s_dns_cache[slot].host, host, sizeof(s_dns_cache[slot].host) - 1);
  s_dns_cache[slot].host[sizeof(s_dns_cache[slot].host) - 1] = '\0';
  s_dns_cache[slot].addr = out_sa->sin_addr;
  s_dns_cache[slot].ts_ms = now;
  s_dns_cache[slot].valid = true;
  return true;
}

static void GenRandomAlnum(char *out, size_t len) {
  static const char alphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  uint8_t rnd[32];
  WebRtcCryptoRandom(rnd, len < sizeof(rnd) ? len : sizeof(rnd));
  for (size_t i = 0; i < len; i++) {
    out[i] = alphabet[rnd[i % sizeof(rnd)] % (sizeof(alphabet) - 1)];
  }
  out[len] = '\0';
}

static void WebRtcTaskEntry(void *arg) {
  WebRtcSession *sess = (WebRtcSession *)arg;
  sess->TaskLoop();
  vTaskDelete(NULL);
}

static void WebRtcTxWorkerEntry(void *arg) {
  WebRtcSession *sess = (WebRtcSession *)arg;
  sess->TxWorkerLoop();
  vTaskDelete(NULL);
}

WebRtcSession::WebRtcSession() {
  memset(&Identity, 0, sizeof(Identity));
  OfferCb = NULL;
  OfferCbCtx = NULL;
  Active = false;
  StopRequested = false;
  TaskHandle = NULL;
  Lock = NULL;
  SockLock = NULL;
  TxTaskHandle = NULL;
  TxStartSem = NULL;
  TxIdleSem = NULL;
  TxWorkerExit = false;
  TxJobBuf = NULL;
  TxJobLen = 0;
  TxJobTs90k = 0;
  TxLastOk = true;
  UdpSock = -1;
  LocalPort = 0;
  ReqId[0] = '\0';
  LocalUfrag[0] = '\0';
  LocalPwd[0] = '\0';
  RemoteUfrag[0] = '\0';
  RemotePwd[0] = '\0';
  Ssrc = 0;
  TargetFps = 12;
  TtlSec = 300;
  StartMs = 0;
  LastPeerRxMs = 0;
  LastKeepaliveTxMs = 0;
  LastSnapTeeMs = 0;
  RequestedVideoTier = 0;
  RequestedTierTurnOnly = false;
  InitialCameraVideoTier = 2;
  memset(&IceCfg, 0, sizeof(IceCfg));
  TurnSock = -1;
  memset(&TurnServerAddr, 0, sizeof(TurnServerAddr));
  TurnAllocated = false;
  RelayIp[0] = '\0';
  RelayPort = 0;
  TurnRealm[0] = '\0';
  TurnNonce[0] = '\0';
  memset(TurnKey, 0, sizeof(TurnKey));
  HasTurnKey = false;
  LastTurnRefreshMs = 0;
  TurnTxBuf = NULL;
  RemoteCandCount = 0;
  HasPeerAddr = false;
  PeerViaTurn = false;
  IceNominated = false;
  SrtpStarted = false;
  ForceIdr = true;
  YuvStarted = false;
  UseJpegDct = false;
  StreamW = 640;
  StreamH = 480;
  ActiveCfgFrameSize = 2;
  ActiveJpegQuality = 26;
  memset(&Dtls, 0, sizeof(Dtls));
  memset(&Srtp, 0, sizeof(Srtp));
  FrameIdx = 0;
  LastFrameMs = 0;
  LastStunCheckMs = 0;
  FrameBuf[0] = NULL;
  FrameBuf[1] = NULL;
  FrameBufIdx = 0;
  FrameBufCap = 0;
  DiagLog = NULL;
  DiagLogLen = 0;
}

#define WEBRTC_DIAG_LOG_CAP 4096

void WebRtcSession::LogDiag(const char *fmt, ...) {
  char line[256];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);
  if (n <= 0) return;
  Serial.print(line);
  if (DiagLog) {
    size_t sl = (size_t)n < sizeof(line) ? (size_t)n : (sizeof(line) - 1);
    char stamped[280];
    int sn = snprintf(stamped, sizeof(stamped), "[+%lums] %.*s",
                      (unsigned long)(millis() - StartMs), (int)sl, line);
    if (sn > 0) {
      size_t add = (size_t)sn < sizeof(stamped) ? (size_t)sn : (sizeof(stamped) - 1);
      if (DiagLogLen + add + 1 < WEBRTC_DIAG_LOG_CAP) {
        memcpy(DiagLog + DiagLogLen, stamped, add);
        DiagLogLen += add;
        DiagLog[DiagLogLen] = '\0';
      }
    }
  }
}

String WebRtcSession::GetDiagLog() {
  if (!DiagLog || DiagLogLen == 0) {
    return String("No WebRTC session recorded since last boot.\n");
  }
  return String(DiagLog);
}

bool WebRtcSession::HasSameSubnetHostCandidate() const {
  for (int i = 0; i < RemoteCandCount; i++) {
    if (RemoteCands[i].valid && RemoteCands[i].is_host) return true;
  }
  return false;
}

void WebRtcSession::Init(WebRtcSendOfferFn offer_cb, void *cb_ctx) {
  OfferCb = offer_cb;
  OfferCbCtx = cb_ctx;
  if (!Lock) {
    Lock = xSemaphoreCreateMutex();
  }
  if (!SockLock) {
    SockLock = xSemaphoreCreateMutex();
  }
  if (!DiagLog) {
    DiagLog = (char *)heap_caps_malloc(WEBRTC_DIAG_LOG_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (DiagLog) DiagLog[0] = '\0';
  }
  if (!Identity.initialized) {
    uint32_t t0 = millis();
    if (WebRtcCryptoInit(&Identity)) {
      Serial.printf("[WEBRTC] Identity ready in %lu ms (cert=%u B, fp=%.23s...)\n",
                    (unsigned long)(millis() - t0), (unsigned)Identity.cert_der_len, Identity.fingerprint_str);
    } else {
      Serial.println(F("[WEBRTC] Identity init FAILED!"));
    }
  }
}

void WebRtcSession::TxWorkerLoop() {
  while (true) {
    if (xSemaphoreTake(TxStartSem, portMAX_DELAY) != pdTRUE) continue;
    if (TxWorkerExit) {
      xSemaphoreGive(TxIdleSem);
      break;
    }
    if (TxJobBuf && TxJobLen > 0) {
      if (!WebRtcSrtpSendH264Frame(&Srtp, TxJobBuf, TxJobLen, TxJobTs90k, StaticSendToPeer, this)) {
        TxLastOk = false;
      }
    }
    xSemaphoreGive(TxIdleSem);
  }
}

void WebRtcSession::WaitTxIdle() {
  if (TxTaskHandle && TxIdleSem) {
    xSemaphoreTake(TxIdleSem, portMAX_DELAY);
    xSemaphoreGive(TxIdleSem);
  }
}

uint8_t WebRtcSession::ResolveTargetFrameSize() {
  uint8_t cur_cam_tier = SystemCamera.GetVideoQualityTier();
  if (RequestedVideoTier >= 1 && RequestedVideoTier <= 3) {
    if (cur_cam_tier == InitialCameraVideoTier) {
      if (!RequestedTierTurnOnly || PeerViaTurn) {
        return SystemCamera.GetWebRtcFrameSize(RequestedVideoTier);
      }
      return SystemCamera.GetWebRtcFrameSize(cur_cam_tier);
    }
    // User explicitly changed video quality mid-stream -> let the live choice win!
    RequestedVideoTier = 0;
  }
  return SystemCamera.GetWebRtcFrameSize(cur_cam_tier);
}

bool WebRtcSession::StaticSendToPeer(const uint8_t *data, size_t len, void *ctx) {
  return ((WebRtcSession *)ctx)->SendUdpToPeer(data, len);
}

bool WebRtcSession::SendUdpToPeer(const uint8_t *data, size_t len) {
  if (!HasPeerAddr) return false;
  if (PeerViaTurn) {
    return TurnSendToAddr(&PeerAddr, data, len);
  }
  return SendDatagramLocked(SockLock, UdpSock, data, len, &PeerAddr, true);
}

void WebRtcSession::ComputeTurnKey() {
  char buf[384];
  int n = snprintf(buf, sizeof(buf), "%s:%s:%s", IceCfg.turn_user, TurnRealm, IceCfg.turn_pass);
  if (n > 0 && (size_t)n < sizeof(buf)) {
    WebRtcMd5((const uint8_t *)buf, (size_t)n, TurnKey);
    HasTurnKey = true;
  }
}

size_t WebRtcSession::AppendTurnAuth(uint8_t *pkt, size_t pos) const {
  pos = WriteStunAttr(pkt, pos, STUN_ATTR_USERNAME, IceCfg.turn_user, (uint16_t)strlen(IceCfg.turn_user));
  pos = WriteStunAttr(pkt, pos, TURN_ATTR_REALM, TurnRealm, (uint16_t)strlen(TurnRealm));
  pos = WriteStunAttr(pkt, pos, TURN_ATTR_NONCE, TurnNonce, (uint16_t)strlen(TurnNonce));
  w16(pkt + 2, (uint16_t)((pos - 20) + 24));
  uint8_t hmac[20];
  WebRtcHmacSha1(TurnKey, 16, pkt, pos, hmac);
  pos = WriteStunAttr(pkt, pos, STUN_ATTR_MSG_INTEGRITY, hmac, 20);
  // Append FINGERPRINT (0x8028) to match coturn --fingerprint
  w16(pkt + 2, (uint16_t)((pos - 20) + 8));
  uint32_t fp = WebRtcCrc32(pkt, pos) ^ 0x5354554EUL;
  uint8_t fp_val[4];
  w32(fp_val, fp);
  pos = WriteStunAttr(pkt, pos, STUN_ATTR_FINGERPRINT, fp_val, 4);
  w16(pkt + 2, (uint16_t)(pos - 20));
  return pos;
}

void WebRtcSession::GatherCandidatesParallel(bool *out_has_srflx, char *srflx_ip, size_t ip_cap, uint16_t *srflx_port,
                                             bool *out_has_turn, char *turn_mapped_ip, size_t tm_cap, uint16_t *turn_mapped_port) {
  if (out_has_srflx) *out_has_srflx = false;
  if (out_has_turn) *out_has_turn = false;
  if (srflx_ip && ip_cap > 0) srflx_ip[0] = '\0';
  if (srflx_port) *srflx_port = 0;
  if (turn_mapped_ip && tm_cap > 0) turn_mapped_ip[0] = '\0';
  if (turn_mapped_port) *turn_mapped_port = 0;

  TurnAllocated = false;
  RelayIp[0] = '\0';
  RelayPort = 0;
  TurnRealm[0] = '\0';
  TurnNonce[0] = '\0';

  // 1. Prepare STUN srflx discovery on UdpSock
  struct sockaddr_in stun_addr = {};
  struct sockaddr_in stun_fb_addr = {};
  bool has_stun_fb = false;
  bool stun_done = true;
  if (!IceCfg.relay_only && UdpSock >= 0 && IceCfg.stun_host[0]) {
    if (ResolveHostCached(IceCfg.stun_host, IceCfg.stun_port ? IceCfg.stun_port : 3478, &stun_addr)) {
      stun_done = false;
      if (strcmp(IceCfg.stun_host, "stun1.l.google.com") != 0 || IceCfg.stun_port != 3478) {
        has_stun_fb = ResolveHostCached("stun1.l.google.com", 3478, &stun_fb_addr);
      }
    } else if (ResolveHostCached("stun1.l.google.com", 3478, &stun_addr)) {
      stun_done = false;
    }
  }

  // 2. Prepare RFC 5766 TURN Allocate on TurnSock
  bool turn_done = true;
  if (IceCfg.has_turn && IceCfg.turn_host[0] && IceCfg.turn_user[0]) {
    uint16_t tport = IceCfg.turn_port ? IceCfg.turn_port : 3478;
    if (ResolveHostCached(IceCfg.turn_host, tport, &TurnServerAddr)) {
      TurnSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
      if (TurnSock >= 0) {
        struct sockaddr_in bind_addr = {};
        bind_addr.sin_family = AF_INET;
        bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
        bind_addr.sin_port = htons(0);
        if (bind(TurnSock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) == 0) {
          int flags = fcntl(TurnSock, F_GETFL, 0);
          fcntl(TurnSock, F_SETFL, flags | O_NONBLOCK);
          turn_done = false;
        } else {
          close(TurnSock);
          TurnSock = -1;
        }
      }
    } else {
      Serial.printf("[WEBRTC] TURN DNS resolve failed for %s\n", IceCfg.turn_host);
    }
  }

  if (stun_done && turn_done) return;

  const uint8_t udp_proto[4] = { 17, 0, 0, 0 };  // IANA UDP = 17
  uint8_t stun_req[20];
  w16(stun_req + 0, STUN_BINDING_REQUEST);
  w16(stun_req + 2, 0);
  w32(stun_req + 4, STUN_MAGIC_COOKIE);
  WebRtcCryptoRandom(stun_req + 8, 12);

  uint8_t turn_req1[32];
  w16(turn_req1 + 0, TURN_ALLOCATE_REQUEST);
  w32(turn_req1 + 4, STUN_MAGIC_COOKIE);
  WebRtcCryptoRandom(turn_req1 + 8, 12);
  size_t pos1 = WriteStunAttr(turn_req1, 20, TURN_ATTR_REQ_TRANSPORT, udp_proto, 4);
  w16(turn_req1 + 2, (uint16_t)(pos1 - 20));

  uint8_t turn_req2[512];
  size_t pos2 = 0;

  uint32_t t_start = millis();
  uint32_t stun_tx_ms = 0;
  int stun_tries = 0;

  int turn_phase = 1;  // 1 = waiting 401 challenge, 2 = waiting authenticated 200 Allocate Response
  uint32_t turn_tx_ms = 0;
  int turn_tries = 0;
  int turn_stale_rounds = 0;

  uint8_t resp[512];
  while ((!stun_done || !turn_done) && (millis() - t_start) < 680UL) {
    uint32_t now = millis();

    // Fire / retry STUN Binding Request
    if (!stun_done && (stun_tries == 0 || (stun_tries == 1 && (now - stun_tx_ms) >= 180UL))) {
      const struct sockaddr_in *dst = (stun_tries == 1 && has_stun_fb) ? &stun_fb_addr : &stun_addr;
      SendDatagramLocked(SockLock, UdpSock, stun_req, sizeof(stun_req), dst, false);
      stun_tx_ms = now;
      stun_tries++;
    }

    // Fire / retry TURN Step-1 or Step-2 Allocate Request
    if (!turn_done) {
      if (turn_phase == 1 && (turn_tries == 0 || (turn_tries == 1 && (now - turn_tx_ms) >= 210UL))) {
        SendDatagramLocked(SockLock, TurnSock, turn_req1, pos1, &TurnServerAddr, false);
        turn_tx_ms = now;
        turn_tries++;
      } else if (turn_phase == 2 && (turn_tries == 0 || (turn_tries == 1 && (now - turn_tx_ms) >= 230UL))) {
        SendDatagramLocked(SockLock, TurnSock, turn_req2, pos2, &TurnServerAddr, false);
        turn_tx_ms = now;
        turn_tries++;
      }
    }

    // Poll STUN UdpSock
    if (!stun_done) {
      struct sockaddr_in from;
      int n = RecvDatagramLocked(SockLock, UdpSock, resp, sizeof(resp), &from);
      if (n >= 20 && r16(resp) == STUN_BINDING_RESPONSE && memcmp(resp + 8, stun_req + 8, 12) == 0) {
        uint16_t msg_len = r16(resp + 2);
        size_t off = 20;
        while (off + 4 <= (size_t)(20 + msg_len) && off + 4 <= (size_t)n) {
          uint16_t atype = r16(resp + off);
          uint16_t alen  = r16(resp + off + 2);
          off += 4;
          if (off + alen > (size_t)n) break;
          if (atype == STUN_ATTR_XOR_MAPPED && ParseXorAddrAttr(resp + off, alen, NULL, srflx_ip, ip_cap, srflx_port)) {
            if (out_has_srflx) *out_has_srflx = true;
            stun_done = true;
            break;
          }
          off += (alen + 3) & ~3;
        }
      }
    }

    // Poll TURN TurnSock
    if (!turn_done) {
      struct sockaddr_in from;
      int n = RecvDatagramLocked(SockLock, TurnSock, resp, sizeof(resp), &from);
      if (n >= 20) {
        const uint8_t *expected_tid = (turn_phase == 1) ? (turn_req1 + 8) : (turn_req2 + 8);
        if (memcmp(resp + 8, expected_tid, 12) == 0) {
          uint16_t mtype = r16(resp);
          uint16_t mlen  = r16(resp + 2);
          int err_code = 0;
          size_t off = 20;
          while (off + 4 <= (size_t)(20 + mlen) && off + 4 <= (size_t)n) {
            uint16_t atype = r16(resp + off);
            uint16_t alen  = r16(resp + off + 2);
            off += 4;
            if (off + alen > (size_t)n) break;
            if (atype == TURN_ATTR_REALM && alen < sizeof(TurnRealm)) {
              memcpy(TurnRealm, resp + off, alen); TurnRealm[alen] = '\0';
            } else if (atype == TURN_ATTR_NONCE && alen < sizeof(TurnNonce)) {
              memcpy(TurnNonce, resp + off, alen); TurnNonce[alen] = '\0';
            } else if (atype == TURN_ATTR_XOR_RELAYED) {
              ParseXorAddrAttr(resp + off, alen, NULL, RelayIp, sizeof(RelayIp), &RelayPort);
            } else if (atype == STUN_ATTR_XOR_MAPPED && turn_mapped_ip && !turn_mapped_ip[0]) {
              ParseXorAddrAttr(resp + off, alen, NULL, turn_mapped_ip, tm_cap, turn_mapped_port);
            } else if (atype == STUN_ATTR_ERROR_CODE && alen >= 4) {
              err_code = (resp[off + 2] & 0x07) * 100 + resp[off + 3];
            }
            off += (alen + 3) & ~3;
          }

          if (mtype == TURN_ALLOCATE_RESPONSE && RelayIp[0] && RelayPort != 0) {
            TurnAllocated = true;
            LastTurnRefreshMs = millis();
            if (out_has_turn) *out_has_turn = true;
            turn_done = true;
            LogDiag("[WEBRTC] TURN allocated relay=%s:%u via %s:%u in %lums (realm=%s)\n",
                    RelayIp, (unsigned)RelayPort, IceCfg.turn_host, (unsigned)IceCfg.turn_port,
                    (unsigned long)(millis() - t_start), TurnRealm);
          } else if (turn_phase == 1 && mtype == TURN_ALLOCATE_ERROR && TurnRealm[0] && TurnNonce[0]) {
            // Immediately build & transmit Step-2 Authenticated Allocate in the same tick!
            ComputeTurnKey();
            w16(turn_req2 + 0, TURN_ALLOCATE_REQUEST);
            w32(turn_req2 + 4, STUN_MAGIC_COOKIE);
            WebRtcCryptoRandom(turn_req2 + 8, 12);
            pos2 = WriteStunAttr(turn_req2, 20, TURN_ATTR_REQ_TRANSPORT, udp_proto, 4);
            uint8_t life_val[4];
            w32(life_val, 600);
            pos2 = WriteStunAttr(turn_req2, pos2, TURN_ATTR_LIFETIME, life_val, 4);
            pos2 = AppendTurnAuth(turn_req2, pos2);
            turn_phase = 2;
            turn_tries = 0;
            continue;
          } else if (turn_phase == 2 && mtype == TURN_ALLOCATE_ERROR) {
            LogDiag("[WEBRTC] TURN Allocate error code=%d\n", err_code);
            if (err_code == 438 && turn_stale_rounds == 0 && TurnNonce[0]) {
              turn_stale_rounds++;
              ComputeTurnKey();
              w16(turn_req2 + 0, TURN_ALLOCATE_REQUEST);
              w32(turn_req2 + 4, STUN_MAGIC_COOKIE);
              WebRtcCryptoRandom(turn_req2 + 8, 12);
              pos2 = WriteStunAttr(turn_req2, 20, TURN_ATTR_REQ_TRANSPORT, udp_proto, 4);
              uint8_t life_val[4];
              w32(life_val, 600);
              pos2 = WriteStunAttr(turn_req2, pos2, TURN_ATTR_LIFETIME, life_val, 4);
              pos2 = AppendTurnAuth(turn_req2, pos2);
              turn_tries = 0;
              continue;
            }
            turn_done = true;
          }
        }
      }
    }

    if (!stun_done || !turn_done) {
      vTaskDelay(pdMS_TO_TICKS(5));
    }
  }

  if (!TurnAllocated && TurnSock >= 0) {
    close(TurnSock);
    TurnSock = -1;
  }
}

bool WebRtcSession::TurnSendChannelBind(int cand_idx) {
  if (!TurnAllocated || TurnSock < 0 || !HasTurnKey) return false;
  if (cand_idx < 0 || cand_idx >= RemoteCandCount || !RemoteCands[cand_idx].valid) return false;

  uint16_t chan = (uint16_t)(0x4000 + cand_idx);
  RemoteCands[cand_idx].turn_chan = chan;
  if (RemoteCands[cand_idx].turn_bind_tries < 250) RemoteCands[cand_idx].turn_bind_tries++;
  RemoteCands[cand_idx].turn_bind_ms = millis();

  uint8_t pkt[512];
  w16(pkt + 0, TURN_CHANBIND_REQUEST);
  w32(pkt + 4, STUN_MAGIC_COOKIE);
  WebRtcCryptoRandom(pkt + 8, 12);
  pkt[8] = 0xCB;
  pkt[9] = (uint8_t)cand_idx;
  size_t pos = 20;

  uint8_t ch_val[4] = { (uint8_t)(chan >> 8), (uint8_t)(chan & 0xFF), 0, 0 };
  pos = WriteStunAttr(pkt, pos, TURN_ATTR_CHANNEL_NUM, ch_val, 4);
  pos = WriteXorAddrAttr(pkt, pos, TURN_ATTR_XOR_PEER_ADDR, &RemoteCands[cand_idx].addr);
  pos = AppendTurnAuth(pkt, pos);

  return SendDatagramLocked(SockLock, TurnSock, pkt, pos, &TurnServerAddr, false);
}

bool WebRtcSession::TurnSendRefresh(uint32_t lifetime_sec) {
  if (!TurnAllocated || TurnSock < 0 || !HasTurnKey) return false;
  uint8_t pkt[512];
  w16(pkt + 0, TURN_REFRESH_REQUEST);
  w32(pkt + 4, STUN_MAGIC_COOKIE);
  WebRtcCryptoRandom(pkt + 8, 12);
  size_t pos = 20;
  uint8_t life_val[4];
  w32(life_val, lifetime_sec);
  pos = WriteStunAttr(pkt, pos, TURN_ATTR_LIFETIME, life_val, 4);
  pos = AppendTurnAuth(pkt, pos);
  return SendDatagramLocked(SockLock, TurnSock, pkt, pos, &TurnServerAddr, false);
}

bool WebRtcSession::TurnSendToAddr(const struct sockaddr_in *dst, const uint8_t *data, size_t len) {
  if (!TurnAllocated || TurnSock < 0 || !TurnTxBuf || !dst || !data) return false;

  int cidx = FindRemoteCandidate(dst);
  bool use_chan = (cidx >= 0 && RemoteCands[cidx].turn_chan_bound && (4 + len <= TURN_TX_BUF_CAP));
  uint16_t chan_num = use_chan ? RemoteCands[cidx].turn_chan : 0;
  size_t padded_len = (len + 3) & ~3;
  if (!use_chan && (20 + 12 + 4 + padded_len > TURN_TX_BUF_CAP)) return false;

  for (int attempt = 0; attempt < 64; attempt++) {
    if (SockLock) xSemaphoreTake(SockLock, portMAX_DELAY);
    size_t tx_len = 0;
    if (use_chan) {
      w16(TurnTxBuf + 0, chan_num);
      w16(TurnTxBuf + 2, (uint16_t)len);
      memcpy(TurnTxBuf + 4, data, len);
      tx_len = 4 + len;
    } else {
      w16(TurnTxBuf + 0, TURN_SEND_INDICATION);
      w32(TurnTxBuf + 4, STUN_MAGIC_COOKIE);
      WebRtcCryptoRandom(TurnTxBuf + 8, 12);
      size_t pos = 20;
      pos = WriteXorAddrAttr(TurnTxBuf, pos, TURN_ATTR_XOR_PEER_ADDR, dst);
      pos = WriteStunAttr(TurnTxBuf, pos, TURN_ATTR_DATA, data, (uint16_t)len);
      w16(TurnTxBuf + 2, (uint16_t)(pos - 20));
      tx_len = pos;
    }
    int ret = sendto(TurnSock, TurnTxBuf, tx_len, 0, (const struct sockaddr *)&TurnServerAddr, sizeof(TurnServerAddr));
    int saved_err = (ret < 0) ? errno : 0;
    if (SockLock) xSemaphoreGive(SockLock);

    if (ret == (int)tx_len) {
      PaceAfterSend();
      return true;
    }
    if (saved_err == ENOMEM || saved_err == EAGAIN || saved_err == EWOULDBLOCK) {
      if (attempt < 6) esp_rom_delay_us(400);
      else vTaskDelay(1);
      continue;
    }
    break;
  }
  return false;
}

void WebRtcSession::HandleTurnPacket(const uint8_t *pkt, size_t len) {
  if (!pkt || len < 4) return;

  // 1. Fast path: 4-byte TURN ChannelData (0x4000..0x7FFE)
  if (pkt[0] >= 0x40 && pkt[0] <= 0x7F) {
    uint16_t chan = r16(pkt + 0);
    uint16_t clen = r16(pkt + 2);
    if (4 + (size_t)clen > len) return;
    int cidx = (int)chan - 0x4000;
    if (cidx >= 0 && cidx < RemoteCandCount && RemoteCands[cidx].valid) {
      struct sockaddr_in peer = RemoteCands[cidx].addr;
      OnPeerPayload(pkt + 4, clen, &peer, true);
    }
    return;
  }

  // 2. STUN/TURN control responses and Data Indications (0x0017)
  if (len < 20 || (pkt[0] & 0xC0) != 0x00 || r32(pkt + 4) != STUN_MAGIC_COOKIE) return;
  uint16_t mtype = r16(pkt + 0);
  uint16_t mlen  = r16(pkt + 2);

  if (mtype == TURN_DATA_INDICATION) {
    struct sockaddr_in peer = {};
    bool has_peer = false;
    const uint8_t *data_ptr = NULL;
    uint16_t data_len = 0;
    size_t off = 20;
    while (off + 4 <= (size_t)(20 + mlen) && off + 4 <= len) {
      uint16_t atype = r16(pkt + off);
      uint16_t alen  = r16(pkt + off + 2);
      off += 4;
      if (off + alen > len) break;
      if (atype == TURN_ATTR_XOR_PEER_ADDR) {
        has_peer = ParseXorAddrAttr(pkt + off, alen, &peer, NULL, 0, NULL);
      } else if (atype == TURN_ATTR_DATA) {
        data_ptr = pkt + off;
        data_len = alen;
      }
      off += (alen + 3) & ~3;
    }
    if (has_peer && data_ptr) {
      int bind_idx = -1;
      xSemaphoreTake(Lock, portMAX_DELAY);
      int cidx = EnsureRemoteCandidateUnlocked(&peer, false, false, 100);
      if (cidx >= 0 && RemoteCands[cidx].turn_bind_tries == 0 &&
          !RemoteCands[cidx].turn_bind_failed &&
          !IsNonPublicIpv4(ntohl(peer.sin_addr.s_addr))) {
        RemoteCands[cidx].turn_bind_tries = 1;
        RemoteCands[cidx].turn_bind_ms = millis();
        bind_idx = cidx;
      }
      xSemaphoreGive(Lock);
      if (bind_idx >= 0) {
        TurnSendChannelBind(bind_idx);
      }
      OnPeerPayload(data_ptr, data_len, &peer, true);
    }
    return;
  }

  if (mtype == TURN_CHANBIND_RESPONSE) {
    if (pkt[8] == 0xCB && pkt[9] < (uint8_t)RemoteCandCount) {
      int cidx = pkt[9];
      RemoteCands[cidx].turn_chan_bound = true;
      LogDiag("[WEBRTC] TURN ChannelBind 0x%04X active for cand #%d\n",
              (unsigned)RemoteCands[cidx].turn_chan, cidx + 1);
    }
    return;
  }

  if (mtype == TURN_REFRESH_RESPONSE) {
    return;
  }

  if ((mtype & 0x0110) == 0x0110) {
    int err_code = 0;
    bool realm_changed = false;
    bool nonce_updated = false;
    size_t off = 20;
    while (off + 4 <= (size_t)(20 + mlen) && off + 4 <= len) {
      uint16_t atype = r16(pkt + off);
      uint16_t alen  = r16(pkt + off + 2);
      off += 4;
      if (off + alen > len) break;
      if (atype == STUN_ATTR_ERROR_CODE && alen >= 4) {
        err_code = (pkt[off + 2] & 0x07) * 100 + pkt[off + 3];
      } else if (atype == TURN_ATTR_REALM && alen < sizeof(TurnRealm)) {
        if (strncmp(TurnRealm, (const char *)(pkt + off), alen) != 0 || TurnRealm[alen] != '\0') {
          memcpy(TurnRealm, pkt + off, alen);
          TurnRealm[alen] = '\0';
          realm_changed = true;
        }
      } else if (atype == TURN_ATTR_NONCE && alen < sizeof(TurnNonce)) {
        memcpy(TurnNonce, pkt + off, alen);
        TurnNonce[alen] = '\0';
        nonce_updated = true;
      }
      off += (alen + 3) & ~3;
    }
    LogDiag("[WEBRTC] TURN error resp type=0x%04X code=%d\n", (unsigned)mtype, err_code);
    if (mtype == TURN_CHANBIND_ERROR && err_code == 403 && pkt[8] == 0xCB && pkt[9] < (uint8_t)RemoteCandCount) {
      RemoteCands[pkt[9]].turn_bind_failed = true;
    }
    if ((err_code == 438 || err_code == 401) && nonce_updated) {
      if (realm_changed) ComputeTurnKey();
      if (mtype == TURN_REFRESH_ERROR) {
        TurnSendRefresh(600);
      } else if (mtype == TURN_CHANBIND_ERROR && pkt[8] == 0xCB && pkt[9] < (uint8_t)RemoteCandCount) {
        TurnSendChannelBind(pkt[9]);
      }
    }
  }
}

int WebRtcSession::EnsureRemoteCandidateUnlocked(const struct sockaddr_in *from, bool is_host, bool is_relay, uint32_t prio) {
  if (!from) return -1;
  int existing = FindRemoteCandidate(from);
  if (existing >= 0) return existing;
  if (RemoteCandCount >= WEBRTC_MAX_REMOTE_CANDS) return -1;

  int idx = RemoteCandCount++;
  RemoteCands[idx].addr = *from;
  RemoteCands[idx].prio = prio;
  RemoteCands[idx].is_host = is_host;
  RemoteCands[idx].is_relay = is_relay;
  RemoteCands[idx].turn_bind_tries = 0;
  RemoteCands[idx].turn_bind_ms = 0;
  RemoteCands[idx].turn_bind_failed = false;
  RemoteCands[idx].turn_chan_bound = false;
  RemoteCands[idx].turn_chan = 0;
  RemoteCands[idx].valid = true;
  return idx;
}

void WebRtcSession::AddRemoteCandidateFromLine(const char *line) {
  if (!line || RemoteCandCount >= WEBRTC_MAX_REMOTE_CANDS) return;
  const char *p = strstr(line, "candidate:");
  if (!p) return;
  p += 10;

  // Format: foundation component proto priority ip port typ type ...
  char found[32], proto[16], ip_str[48], typ_kw[8], typ[16];
  int comp = 0;
  unsigned long prio = 0;
  unsigned int port = 0;
  if (sscanf(p, "%31s %d %15s %lu %47s %u %7s %15s",
             found, &comp, proto, &prio, ip_str, &port, typ_kw, typ) < 6) {
    return;
  }
  if (comp != 1) return;
  if (strcasecmp(proto, "udp") != 0) return;

  struct in_addr inaddr;
  if (inet_aton(ip_str, &inaddr) == 0) {
    return;  // Skip IPv6 or mDNS .local hostnames
  }
  uint32_t cand_hip = ntohl(inaddr.s_addr);
  // Drop loopback (127.0.0.0/8), 0.0.0.0/8, and link-local (169.254.0.0/16)
  if ((cand_hip >> 24) == 0 || (cand_hip >> 24) == 127 || (cand_hip & 0xFFFF0000UL) == 0xA9FE0000UL) {
    return;
  }

  uint32_t local_hip = ntohl((uint32_t)WiFi.localIP());
  uint32_t mask_hip  = ntohl((uint32_t)WiFi.subnetMask());
  bool same_subnet = (mask_hip != 0) && ((cand_hip & mask_hip) == (local_hip & mask_hip));
  if (IsNonPublicIpv4(cand_hip) && !same_subnet) {
    // Private RFC1918 / CGNAT IP on a different network (e.g., phone's 10.x.x.x cellular interface) is unroutable
    LogDiag("[WEBRTC] Skipping foreign-subnet private candidate %s:%u (%s)\n", ip_str, port, typ);
    return;
  }

  struct sockaddr_in sa = {};
  sa.sin_family = AF_INET;
  sa.sin_addr = inaddr;
  sa.sin_port = htons((uint16_t)port);
  if (FindRemoteCandidate(&sa) >= 0) {
    return;
  }

  bool is_host = same_subnet && (strcasecmp(typ, "host") == 0);
  bool is_relay = (strcasecmp(typ, "relay") == 0);
  int idx = EnsureRemoteCandidateUnlocked(&sa, is_host, is_relay, (uint32_t)prio);
  if (idx >= 0) {
    LogDiag("[WEBRTC] Added remote ICE candidate #%d: %s:%u (%s, same_lan=%d, prio=%lu)\n",
            idx + 1, ip_str, port, typ, (int)is_host, prio);
  }
}

int WebRtcSession::FindRemoteCandidate(const struct sockaddr_in *from) const {
  if (!from) return -1;
  for (int i = 0; i < RemoteCandCount; i++) {
    if (RemoteCands[i].valid &&
        RemoteCands[i].addr.sin_addr.s_addr == from->sin_addr.s_addr &&
        RemoteCands[i].addr.sin_port == from->sin_port) {
      return i;
    }
  }
  return -1;
}

void WebRtcSession::SendStunBindingRequest(const struct sockaddr_in *dst, bool use_candidate, bool via_turn) {
  if (!dst || !RemoteUfrag[0] || !RemotePwd[0]) return;
  if (!via_turn && UdpSock < 0) return;
  if (via_turn && (!TurnAllocated || TurnSock < 0)) return;

  uint8_t pkt[256];
  w16(pkt + 0, STUN_BINDING_REQUEST);
  w32(pkt + 4, STUN_MAGIC_COOKIE);
  WebRtcCryptoRandom(pkt + 8, 12);
  size_t pos = 20;

  // USERNAME: remote_ufrag:local_ufrag
  char uname[64];
  int ulen = snprintf(uname, sizeof(uname), "%s:%s", RemoteUfrag, LocalUfrag);
  w16(pkt + pos, STUN_ATTR_USERNAME); pos += 2;
  w16(pkt + pos, (uint16_t)ulen); pos += 2;
  memcpy(pkt + pos, uname, ulen); pos += ulen;
  while (pos & 3) pkt[pos++] = 0;

  // PRIORITY (lower priority for relay checks than direct checks per RFC 8445)
  w16(pkt + pos, STUN_ATTR_PRIORITY); pos += 2;
  w16(pkt + pos, 4); pos += 2;
  w32(pkt + pos, via_turn ? 16777215UL : 1853824767UL); pos += 4;

  // ICE-CONTROLLING (8-byte tie-breaker)
  w16(pkt + pos, STUN_ATTR_ICE_CONTROLLING); pos += 2;
  w16(pkt + pos, 8); pos += 2;
  w32(pkt + pos, 0x11223344UL); pos += 4;
  w32(pkt + pos, 0x55667788UL); pos += 4;

  // USE-CANDIDATE
  if (use_candidate) {
    w16(pkt + pos, STUN_ATTR_USE_CANDIDATE); pos += 2;
    w16(pkt + pos, 0); pos += 2;
  }

  // MESSAGE-INTEGRITY (HMAC-SHA1 with RemotePwd)
  w16(pkt + 2, (uint16_t)((pos - 20) + 24));
  uint8_t hmac[20];
  WebRtcHmacSha1((const uint8_t *)RemotePwd, strlen(RemotePwd), pkt, pos, hmac);
  w16(pkt + pos, STUN_ATTR_MSG_INTEGRITY); pos += 2;
  w16(pkt + pos, 20); pos += 2;
  memcpy(pkt + pos, hmac, 20); pos += 20;

  // FINGERPRINT (CRC32 ^ 0x5354554E)
  w16(pkt + 2, (uint16_t)((pos - 20) + 8));
  uint32_t fp = WebRtcCrc32(pkt, pos) ^ 0x5354554EUL;
  w16(pkt + pos, STUN_ATTR_FINGERPRINT); pos += 2;
  w16(pkt + pos, 4); pos += 2;
  w32(pkt + pos, fp); pos += 4;

  if (via_turn) {
    TurnSendToAddr(dst, pkt, pos);
  } else {
    SendDatagramLocked(SockLock, UdpSock, pkt, pos, dst, false);
  }
}

void WebRtcSession::HandleStunPacket(const uint8_t *pkt, size_t len, const struct sockaddr_in *from, bool via_turn) {
  if (len < 20 || !from) return;
  uint16_t mtype = r16(pkt);
  if (mtype == STUN_BINDING_REQUEST) {
    LastPeerRxMs = millis();
    // Check whether remote peer explicitly included USE-CANDIDATE
    bool peer_use_cand = false;
    uint16_t mlen = r16(pkt + 2);
    size_t off = 20;
    while (off + 4 <= (size_t)(20 + mlen) && off + 4 <= len) {
      uint16_t atype = r16(pkt + off);
      uint16_t alen  = r16(pkt + off + 2);
      off += 4;
      if (off + alen > len) break;
      if (atype == STUN_ATTR_USE_CANDIDATE) peer_use_cand = true;
      off += (alen + 3) & ~3;
    }

    // Reply with STUN Binding Success Response + XOR-MAPPED-ADDRESS + MESSAGE-INTEGRITY + FINGERPRINT
    uint8_t resp[128];
    w16(resp + 0, STUN_BINDING_RESPONSE);
    w32(resp + 4, STUN_MAGIC_COOKIE);
    memcpy(resp + 8, pkt + 8, 12);  // Transaction ID
    size_t pos = 20;

    // XOR-MAPPED-ADDRESS
    pos = WriteXorAddrAttr(resp, pos, STUN_ATTR_XOR_MAPPED, from);

    // MESSAGE-INTEGRITY (HMAC-SHA1 with LocalPwd)
    w16(resp + 2, (uint16_t)((pos - 20) + 24));
    uint8_t hmac[20];
    WebRtcHmacSha1((const uint8_t *)LocalPwd, strlen(LocalPwd), resp, pos, hmac);
    w16(resp + pos, STUN_ATTR_MSG_INTEGRITY); pos += 2;
    w16(resp + pos, 20); pos += 2;
    memcpy(resp + pos, hmac, 20); pos += 20;

    // FINGERPRINT
    w16(resp + 2, (uint16_t)((pos - 20) + 8));
    uint32_t fp = WebRtcCrc32(resp, pos) ^ 0x5354554EUL;
    w16(resp + pos, STUN_ATTR_FINGERPRINT); pos += 2;
    w16(resp + pos, 4); pos += 2;
    w32(resp + pos, fp); pos += 4;

    if (via_turn) {
      TurnSendToAddr(from, resp, pos);
    } else {
      SendDatagramLocked(SockLock, UdpSock, resp, pos, from, false);
    }

    // Register peer-reflexive candidate if new
    int bind_idx = -1;
    xSemaphoreTake(Lock, portMAX_DELAY);
    int cidx = EnsureRemoteCandidateUnlocked(from, false, false, 100);
    if (via_turn && cidx >= 0 && RemoteCands[cidx].turn_bind_tries == 0 &&
        !RemoteCands[cidx].turn_bind_failed &&
        !IsNonPublicIpv4(ntohl(from->sin_addr.s_addr))) {
      RemoteCands[cidx].turn_bind_tries = 1;
      RemoteCands[cidx].turn_bind_ms = millis();
      bind_idx = cidx;
    }
    xSemaphoreGive(Lock);
    if (bind_idx >= 0) {
      TurnSendChannelBind(bind_idx);
    }

    char ip_buf[20];
    uint32_t ip = ntohl(from->sin_addr.s_addr);
    snprintf(ip_buf, sizeof(ip_buf), "%u.%u.%u.%u",
             (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
             (unsigned)((ip >> 8) & 0xFF),  (unsigned)(ip & 0xFF));

    if (!via_turn && !IceCfg.relay_only) {
      // Direct UDP path works! Prefer direct LAN/srflx immediately over any un-nominated TURN path
      if (!IceNominated) {
        PeerAddr = *from;
        PeerViaTurn = false;
        HasPeerAddr = true;
        LogDiag("[WEBRTC] ICE peer latched DIRECT via STUN req: %s:%u\n", ip_buf, (unsigned)ntohs(from->sin_port));
        if (RemoteUfrag[0]) {
          IceNominated = true;
          SendStunBindingRequest(from, true, false);
        }
      }
    } else if (via_turn) {
      // Relay path works! Wait 800ms if a local LAN host candidate exists, else only 250ms for direct srflx
      if (!HasPeerAddr) {
        PeerAddr = *from;
        PeerViaTurn = true;
        HasPeerAddr = true;
      }
      uint32_t grace_ms = HasSameSubnetHostCandidate() ? 800UL : 250UL;
      bool ready_to_nominate_turn = IceCfg.relay_only || peer_use_cand || ((millis() - StartMs) >= grace_ms);
      if (!IceNominated && RemoteUfrag[0] && ready_to_nominate_turn) {
        PeerAddr = *from;
        PeerViaTurn = true;
        HasPeerAddr = true;
        IceNominated = true;
        LogDiag("[WEBRTC] ICE peer NOMINATED via TURN RELAY: %s:%u\n", ip_buf, (unsigned)ntohs(from->sin_port));
        SendStunBindingRequest(from, true, true);
      }
    }
  } else if (mtype == STUN_BINDING_RESPONSE) {
    // Ignore late public STUN discovery responses (only accept known remote ICE candidates)
    int cidx = FindRemoteCandidate(from);
    if (cidx < 0) {
      return;
    }
    LastPeerRxMs = millis();
    char ip_buf[20];
    uint32_t ip = ntohl(from->sin_addr.s_addr);
    snprintf(ip_buf, sizeof(ip_buf), "%u.%u.%u.%u",
             (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
             (unsigned)((ip >> 8) & 0xFF),  (unsigned)(ip & 0xFF));

    if (!via_turn && !IceCfg.relay_only) {
      if (!IceNominated) {
        PeerAddr = *from;
        PeerViaTurn = false;
        HasPeerAddr = true;
        IceNominated = true;
        SendStunBindingRequest(&PeerAddr, true, false);
        LogDiag("[WEBRTC] ICE DIRECT check SUCCEEDED & NOMINATED %s:%u!\n",
                ip_buf, (unsigned)ntohs(from->sin_port));
      }
    } else if (via_turn) {
      if (!HasPeerAddr) {
        PeerAddr = *from;
        PeerViaTurn = true;
        HasPeerAddr = true;
      }
      uint32_t grace_ms = HasSameSubnetHostCandidate() ? 800UL : 250UL;
      if (!IceNominated && (IceCfg.relay_only || (millis() - StartMs) >= grace_ms)) {
        PeerAddr = *from;
        PeerViaTurn = true;
        HasPeerAddr = true;
        IceNominated = true;
        SendStunBindingRequest(&PeerAddr, true, true);
        LogDiag("[WEBRTC] ICE TURN RELAY check SUCCEEDED & NOMINATED %s:%u!\n",
                ip_buf, (unsigned)ntohs(from->sin_port));
      }
    }
  }
}

void WebRtcSession::OnPeerPayload(const uint8_t *pkt, size_t len, const struct sockaddr_in *from, bool via_turn) {
  if (!pkt || len == 0 || !from) return;
  uint8_t b0 = pkt[0];
  if (b0 <= 3) {
    HandleStunPacket(pkt, len, from, via_turn);
  } else if (b0 >= 20 && b0 <= 63) {
    // DTLS packet: latch PeerAddr + path (direct vs TURN) to whichever transport the peer chose for DTLS!
    if (via_turn || !IceCfg.relay_only) {
      LastPeerRxMs = millis();
      PeerAddr = *from;
      PeerViaTurn = via_turn;
      HasPeerAddr = true;
      IceNominated = true;
      WebRtcDtlsOnPacket(&Dtls, pkt, len);
    }
  } else if (b0 >= 128 && b0 <= 191 && len >= 8) {
    // RFC 3711 Compound SRTCP: verify HMAC-SHA1-80, decrypt AES-128-CTR sub-packets, serve RFC 4585 NACKs, and trigger IDR on PLI/FIR!
    bool need_idr = false;
    uint16_t nack_resent = 0;
    if (WebRtcSrtpHandleSrtcp(&Srtp, pkt, len, StaticSendToPeer, this, &need_idr, &nack_resent)) {
      LastPeerRxMs = millis();
      if (need_idr) {
        ForceIdr = true;
      }
      if (nack_resent > 0 || need_idr) {
        Serial.printf("[WEBRTC] SRTCP feedback: nack_resent=%u, force_idr=%d\n",
                      (unsigned)nack_resent, (int)need_idr);
      }
    }
  }
}

void WebRtcSession::OnRequest(const char *req_id, uint32_t fps, uint32_t ttl_sec,
                              const WebRtcIceConfig *ice_cfg, uint8_t req_video_tier,
                              bool req_tier_turn_only) {
  (void)fps;
  if (!Identity.initialized) {
    Init(OfferCb, OfferCbCtx);
  }
  if (!Identity.initialized) return;

  // Tear down any prior session
  if (Active) {
    Stop();
    uint32_t t0 = millis();
    while (Active && millis() - t0 < 500) {
      vTaskDelay(pdMS_TO_TICKS(10));
    }
  }

  xSemaphoreTake(Lock, portMAX_DELAY);
  strncpy(ReqId, req_id ? req_id : "", sizeof(ReqId) - 1); ReqId[sizeof(ReqId) - 1] = '\0';
  // Uncap beyond Prusa App's conservative 12 fps hint: target up to 30 fps on ESP32-S3 dual-core PIE
  TargetFps = 30;
  TtlSec = (ttl_sec >= 10 && ttl_sec <= 3600) ? ttl_sec : 300;
  RequestedVideoTier = (req_video_tier >= 1 && req_video_tier <= 3) ? req_video_tier : 0;
  RequestedTierTurnOnly = req_tier_turn_only;
  InitialCameraVideoTier = SystemCamera.GetVideoQualityTier();
  memset(&IceCfg, 0, sizeof(IceCfg));
  if (ice_cfg) {
    IceCfg = *ice_cfg;
  }
  if (!IceCfg.stun_host[0]) {
    strncpy(IceCfg.stun_host, "stun1.l.google.com", sizeof(IceCfg.stun_host) - 1);
    IceCfg.stun_port = 3478;
    IceCfg.has_stun = true;
  }

  GenRandomAlnum(LocalUfrag, 8);
  GenRandomAlnum(LocalPwd, 24);
  RemoteUfrag[0] = '\0';
  RemotePwd[0] = '\0';
  RemoteCandCount = 0;
  HasPeerAddr = false;
  PeerViaTurn = false;
  IceNominated = false;
  TurnAllocated = false;
  HasTurnKey = false;
  SrtpStarted = false;
  ForceIdr = true;
  YuvStarted = false;
  FrameIdx = 0;
  LastFrameMs = 0;
  LastStunCheckMs = 0;
  LastSnapTeeMs = 0;
  uint8_t ssrc_rnd[4];
  WebRtcCryptoRandom(ssrc_rnd, 4);
  Ssrc = r32(ssrc_rnd) | 0x01000000UL;
  StopRequested = false;
  Active = true;
  StartMs = millis();
  LastPeerRxMs = StartMs;
  LastKeepaliveTxMs = StartMs;
  DiagLogLen = 0;
  if (DiagLog) DiagLog[0] = '\0';
  LogDiag("[WEBRTC] OnRequest id=%s stun=%s:%u turn=%s:%u has_turn=%d user_len=%u relay_only=%d vq=%u/%u\n",
          ReqId, IceCfg.stun_host, (unsigned)IceCfg.stun_port,
          IceCfg.has_turn ? IceCfg.turn_host : "-", (unsigned)IceCfg.turn_port,
          (int)IceCfg.has_turn, (unsigned)strlen(IceCfg.turn_user), (int)IceCfg.relay_only,
          (unsigned)RequestedVideoTier, (unsigned)InitialCameraVideoTier);
  xSemaphoreGive(Lock);

  xTaskCreatePinnedToCore(WebRtcTaskEntry, "WebRtcTask", 10240, this, 2, &TaskHandle, 1);
}

void WebRtcSession::OnAnswer(const char *sdp_str) {
  if (!Active || !sdp_str) return;
  xSemaphoreTake(Lock, portMAX_DELAY);
  const char *line = sdp_str;
  while (*line) {
    const char *eol = strpbrk(line, "\r\n");
    size_t llen = eol ? (size_t)(eol - line) : strlen(line);
    char tmp[256];
    size_t cpy = (llen < sizeof(tmp) - 1) ? llen : sizeof(tmp) - 1;
    memcpy(tmp, line, cpy); tmp[cpy] = '\0';

    if (strncmp(tmp, "a=ice-ufrag:", 12) == 0) {
      strncpy(RemoteUfrag, tmp + 12, sizeof(RemoteUfrag) - 1);
      RemoteUfrag[sizeof(RemoteUfrag) - 1] = '\0';
      Serial.printf("[WEBRTC] Remote ice-ufrag='%s'\n", RemoteUfrag);
    } else if (strncmp(tmp, "a=ice-pwd:", 10) == 0) {
      strncpy(RemotePwd, tmp + 10, sizeof(RemotePwd) - 1);
      RemotePwd[sizeof(RemotePwd) - 1] = '\0';
    } else if (strncmp(tmp, "a=candidate:", 12) == 0) {
      AddRemoteCandidateFromLine(tmp);
    }

    if (!eol) break;
    line = eol;
    while (*line == '\r' || *line == '\n') line++;
  }
  LastStunCheckMs = 0;  // Trigger immediate STUN check
  xSemaphoreGive(Lock);
}

void WebRtcSession::OnRemoteCandidate(const char *cand_str) {
  if (!Active || !cand_str) return;
  xSemaphoreTake(Lock, portMAX_DELAY);
  AddRemoteCandidateFromLine(cand_str);
  LastStunCheckMs = 0;
  xSemaphoreGive(Lock);
}

void WebRtcSession::Stop() {
  StopRequested = true;
}

void WebRtcSession::TaskLoop() {
  Serial.println(F("[WEBRTC] Session task started on Core 1"));

  UdpSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (UdpSock < 0) {
    Serial.println(F("[WEBRTC] UDP socket creation failed"));
    Active = false;
    return;
  }

  struct sockaddr_in bind_addr = {};
  bind_addr.sin_family = AF_INET;
  bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  bind_addr.sin_port = htons(0);
  if (bind(UdpSock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
    Serial.println(F("[WEBRTC] UDP bind failed"));
    close(UdpSock); UdpSock = -1;
    Active = false;
    return;
  }

  struct sockaddr_in actual_addr = {};
  socklen_t alen = sizeof(actual_addr);
  getsockname(UdpSock, (struct sockaddr *)&actual_addr, &alen);
  LocalPort = ntohs(actual_addr.sin_port);

  // Non-blocking socket
  int flags = fcntl(UdpSock, F_GETFL, 0);
  fcntl(UdpSock, F_SETFL, flags | O_NONBLOCK);

  // Concurrently discover STUN srflx + allocate RFC 5766 TURN-UDP relay with 10-min DNS cache
  char srflx_ip[24] = {0};
  uint16_t srflx_port = 0;
  bool has_srflx = false;
  char turn_mapped_ip[24] = {0};
  uint16_t turn_mapped_port = 0;
  bool has_turn_relay = false;
  GatherCandidatesParallel(&has_srflx, srflx_ip, sizeof(srflx_ip), &srflx_port,
                           &has_turn_relay, turn_mapped_ip, sizeof(turn_mapped_ip), &turn_mapped_port);
  if (has_turn_relay) {
    TurnTxBuf = (uint8_t *)heap_caps_malloc(TURN_TX_BUF_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  }

  String local_ip = WiFi.localIP().toString();
  LogDiag("[WEBRTC] Local UDP %s:%u, srflx=%s:%u (ok=%d), relay=%s:%u (ok=%d, relay_only=%d)\n",
          local_ip.c_str(), (unsigned)LocalPort,
          srflx_ip, (unsigned)srflx_port, (int)has_srflx,
          RelayIp, (unsigned)RelayPort, (int)has_turn_relay, (int)IceCfg.relay_only);

  // Reset StartMs & liveness clocks after STUN/TURN allocation so timers start from actual Offer transmission
  StartMs = millis();
  LastPeerRxMs = StartMs;
  LastKeepaliveTxMs = StartMs;

  // Build SDP Offer (H.264 Constrained Baseline, video sendonly, rtcp-mux, actpass, 3-tier ICE)
  char *sdp = (char *)heap_caps_malloc(2048, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!sdp) {
    if (TurnAllocated && TurnSock >= 0) { TurnSendRefresh(0); close(TurnSock); TurnSock = -1; }
    if (TurnTxBuf) { free(TurnTxBuf); TurnTxBuf = NULL; }
    close(UdpSock); UdpSock = -1;
    Active = false;
    return;
  }
  const char *sdp_c_ip = (IceCfg.relay_only && has_turn_relay) ? RelayIp : local_ip.c_str();
  unsigned int sdp_m_port = (IceCfg.relay_only && has_turn_relay) ? (unsigned)RelayPort : (unsigned)LocalPort;
  int slen = snprintf(sdp, 2048,
    "v=0\r\n"
    "o=- %lu 2 IN IP4 %s\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "a=group:BUNDLE 0\r\n"
    "a=msid-semantic: WMS prusacam\r\n"
    "m=video %u UDP/TLS/RTP/SAVPF 96\r\n"
    "c=IN IP4 %s\r\n"
    "a=rtcp:9 IN IP4 0.0.0.0\r\n"
    "a=ice-ufrag:%s\r\n"
    "a=ice-pwd:%s\r\n"
    "a=ice-options:trickle\r\n"
    "a=fingerprint:sha-256 %s\r\n"
    "a=setup:actpass\r\n"
    "a=mid:0\r\n"
    "a=sendonly\r\n"
    "a=rtcp-mux\r\n"
    "a=rtpmap:96 H264/90000\r\n"
    "a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e028\r\n"
    "a=rtcp-fb:96 nack\r\n"
    "a=rtcp-fb:96 nack pli\r\n"
    "a=ssrc:%lu cname:prusacam\r\n"
    "a=ssrc:%lu msid:prusacam video0\r\n",
    (unsigned long)Ssrc, sdp_c_ip,
    sdp_m_port, sdp_c_ip,
    LocalUfrag, LocalPwd,
    Identity.fingerprint_str,
    (unsigned long)Ssrc, (unsigned long)Ssrc);

  if (!IceCfg.relay_only && slen > 0 && slen < 1700) {
    slen += snprintf(sdp + slen, 2048 - slen,
      "a=candidate:1 1 udp 2122260223 %s %u typ host\r\n",
      local_ip.c_str(), (unsigned)LocalPort);
  }
  if (!IceCfg.relay_only && has_srflx && slen > 0 && slen < 1800) {
    slen += snprintf(sdp + slen, 2048 - slen,
      "a=candidate:2 1 udp 1686052607 %s %u typ srflx raddr %s rport %u\r\n",
      srflx_ip, (unsigned)srflx_port, local_ip.c_str(), (unsigned)LocalPort);
  }
  if (has_turn_relay && slen > 0 && slen < 1920) {
    const char *raddr = IceCfg.relay_only ? "0.0.0.0" :
                        (turn_mapped_ip[0] ? turn_mapped_ip : (has_srflx ? srflx_ip : local_ip.c_str()));
    unsigned int rport = IceCfg.relay_only ? 0U :
                         (turn_mapped_port ? (unsigned)turn_mapped_port : (has_srflx ? (unsigned)srflx_port : (unsigned)LocalPort));
    slen += snprintf(sdp + slen, 2048 - slen,
      "a=candidate:3 1 udp 16777215 %s %u typ relay raddr %s rport %u\r\n",
      RelayIp, (unsigned)RelayPort, raddr, rport);
  }
  if (slen > 0 && slen < 2000) {
    snprintf(sdp + slen, 2048 - slen, "a=end-of-candidates\r\n");
  }

  // Initialize DTLS & FrameBuf before sending Offer
  if (!WebRtcDtlsInit(&Dtls, &Identity, StaticSendToPeer, this)) {
    free(sdp);
    if (TurnAllocated && TurnSock >= 0) { TurnSendRefresh(0); close(TurnSock); TurnSock = -1; }
    if (TurnTxBuf) { free(TurnTxBuf); TurnTxBuf = NULL; }
    close(UdpSock); UdpSock = -1;
    Active = false;
    return;
  }
  FrameBufCap = 524288;  // 2 x 512 KB double-buffer in PSRAM for high-detail QP 15-19 Core-1 encode + Core-0 async SRTP TX
  FrameBuf[0] = (uint8_t *)heap_caps_malloc(FrameBufCap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  FrameBuf[1] = (uint8_t *)heap_caps_malloc(FrameBufCap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  FrameBufIdx = 0;
  TxJobBuf = NULL;
  TxJobLen = 0;
  TxJobTs90k = 0;
  TxLastOk = true;
  TxWorkerExit = false;
  TxStartSem = xSemaphoreCreateBinary();
  TxIdleSem  = xSemaphoreCreateBinary();
  if (TxStartSem && TxIdleSem) {
    xSemaphoreGive(TxIdleSem);
    if (xTaskCreatePinnedToCore(WebRtcTxWorkerEntry, "WebRtcTxC0", 6144, this, 3, &TxTaskHandle, 0) != pdPASS) {
      TxTaskHandle = NULL;
    }
  }

  // Send SDP Offer back via Socket.IO callback
  if (OfferCb) {
    OfferCb(ReqId, sdp, OfferCbCtx);
  }
  free(sdp);

  uint8_t *rx_buf = (uint8_t *)heap_caps_malloc(2048, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  uint32_t frame_interval_ms = 1000 / TargetFps;
  uint32_t fps_window_ms = millis();
  uint32_t fps_window_frames = 0;
  uint32_t last_yield_ms = millis();

  while (!StopRequested && (millis() - StartMs) < (TtlSec * 1000UL)) {
    uint32_t now = millis();

    // 1. Open TURN permissions & 4-byte ChannelData bindings (with 400ms UDP retransmit up to 5 tries)
    if (TurnAllocated && RemoteCandCount > 0) {
      int pending_binds[WEBRTC_MAX_REMOTE_CANDS];
      int pending_cnt = 0;
      xSemaphoreTake(Lock, portMAX_DELAY);
      for (int i = 0; i < RemoteCandCount; i++) {
        if (RemoteCands[i].valid && !RemoteCands[i].turn_chan_bound && !RemoteCands[i].turn_bind_failed &&
            RemoteCands[i].turn_bind_tries < 5 &&
            (RemoteCands[i].turn_bind_tries == 0 || (now - RemoteCands[i].turn_bind_ms >= 400))) {
          uint32_t hip = ntohl(RemoteCands[i].addr.sin_addr.s_addr);
          if (IsNonPublicIpv4(hip)) {
            RemoteCands[i].turn_bind_failed = true;
          } else {
            pending_binds[pending_cnt++] = i;
          }
        }
      }
      xSemaphoreGive(Lock);
      for (int k = 0; k < pending_cnt; k++) {
        TurnSendChannelBind(pending_binds[k]);
      }
    }

    // 2. Receive all pending direct UDP packets (host + srflx)
    for (int iter = 0; iter < 8; iter++) {
      struct sockaddr_in from;
      int n = RecvDatagramLocked(SockLock, UdpSock, rx_buf, 2048, &from);
      if (n <= 0) break;
      OnPeerPayload(rx_buf, (size_t)n, &from, false);
    }

    // 3. Receive all pending TURN relay packets (ChannelData, Data Indication, ChannelBind/Refresh ACKs)
    if (TurnAllocated && TurnSock >= 0) {
      for (int iter = 0; iter < 8; iter++) {
        struct sockaddr_in from;
        int n = RecvDatagramLocked(SockLock, TurnSock, rx_buf, 2048, &from);
        if (n <= 0) break;
        HandleTurnPacket(rx_buf, (size_t)n);
      }

      // Periodic RFC 5766 TURN allocation + active channel refresh every 4 minutes (lifetime = 10 min)
      if (now - LastTurnRefreshMs >= 240000UL) {
        LastTurnRefreshMs = now;
        TurnSendRefresh(600);
        if (PeerViaTurn && HasPeerAddr) {
          int active_idx = FindRemoteCandidate(&PeerAddr);
          if (active_idx >= 0) {
            TurnSendChannelBind(active_idx);
          }
        }
      }
    }

    // 4. Periodic 3-tier ICE connectivity checks:
    //    - When same-subnet LAN host exists: Tier 1 = LAN host (0ms), Tier 2 = srflx/remote-relay (500ms), Tier 3 = TURN relay (800ms)
    //    - When remote (no same-subnet LAN host): immediately probe direct srflx/remote-relay AND TURN relay at 0ms!
    if (!IceNominated && RemoteCandCount > 0 && RemoteUfrag[0] && (now - LastStunCheckMs >= 250)) {
      xSemaphoreTake(Lock, portMAX_DELAY);
      LastStunCheckMs = now;
      bool has_lan_host = HasSameSubnetHostCandidate();
      if (!IceCfg.relay_only) {
        for (int i = 0; i < RemoteCandCount; i++) {
          if (RemoteCands[i].valid && RemoteCands[i].is_host) {
            SendStunBindingRequest(&RemoteCands[i].addr, false, false);
          }
        }
        if (!has_lan_host || (now - StartMs >= 500)) {
          for (int i = 0; i < RemoteCandCount; i++) {
            if (RemoteCands[i].valid && !RemoteCands[i].is_host) {
              SendStunBindingRequest(&RemoteCands[i].addr, false, false);
            }
          }
        }
      }
      uint32_t turn_start_ms = has_lan_host ? 800UL : 0UL;
      uint32_t turn_nom_ms   = has_lan_host ? 800UL : 250UL;
      if (TurnAllocated && (IceCfg.relay_only || (now - StartMs >= turn_start_ms))) {
        if (HasPeerAddr && PeerViaTurn && !IceNominated && (IceCfg.relay_only || (now - StartMs >= turn_nom_ms))) {
          IceNominated = true;
          SendStunBindingRequest(&PeerAddr, true, true);
          LogDiag("[WEBRTC] Nominating pre-verified TURN RELAY peer\n");
        } else {
          for (int i = 0; i < RemoteCandCount; i++) {
            if (RemoteCands[i].valid && !IsNonPublicIpv4(ntohl(RemoteCands[i].addr.sin_addr.s_addr))) {
              SendStunBindingRequest(&RemoteCands[i].addr, false, true);
            }
          }
        }
      }
      xSemaphoreGive(Lock);
    }

    // DTLS retransmission tick & handshake/close watchdogs
    WebRtcDtlsTick(&Dtls, now);
    if (Dtls.peer_closed || Dtls.state == DTLS_STATE_FAILED) {
      LogDiag("[WEBRTC] Peer closed DTLS or handshake failed (dtls_state=%d, via_turn=%d)\n",
              (int)Dtls.state, (int)PeerViaTurn);
      break;
    }
    if (!SrtpStarted && (now - StartMs) > 15000UL) {
      LogDiag("[WEBRTC] Handshake timed out after 15s (nominated=%d, via_turn=%d, dtls_state=%d, cands=%d)\n",
              (int)IceNominated, (int)PeerViaTurn, (int)Dtls.state, RemoteCandCount);
      break;
    }

    // Dead-peer zombie-stream watchdog: send STUN keepalive every 4s and close session if peer disappears for >18s
    if (SrtpStarted && HasPeerAddr) {
      if ((now - LastKeepaliveTxMs) >= 4000UL) {
        LastKeepaliveTxMs = now;
        SendStunBindingRequest(&PeerAddr, false, PeerViaTurn);
      }
      if ((now - LastPeerRxMs) > 18000UL) {
        LogDiag("[WEBRTC] Peer liveness timeout (18s without STUN/SRTCP), closing zombie session\n");
        break;
      }
    }

    // Start SRTP + camera + H.264 encoder (raw YUV422 PIE for SD 640x480; compressed-domain JPEG-DCT PIE for HD/FHD)
    if (Dtls.state == DTLS_STATE_ESTABLISHED && !SrtpStarted) {
      if (WebRtcSrtpInit(&Srtp, Dtls.srtp_server_key, Dtls.srtp_server_salt, Ssrc, 96)) {
        WebRtcSrtpInitRx(&Srtp, Dtls.srtp_client_key, Dtls.srtp_client_salt);
        ActiveCfgFrameSize = ResolveTargetFrameSize();
        uint16_t cfg_w = 1280, cfg_h = 720;
        SystemCamera.GetFrameSizeDimensions(ActiveCfgFrameSize, &cfg_w, &cfg_h);
        UseJpegDct = (cfg_w > 640 || cfg_h > 480);
        StreamW = UseJpegDct ? cfg_w : 640;
        StreamH = UseJpegDct ? cfg_h : 480;

        bool ok = false;
        uint8_t active_jq = 27;
        if (!UseJpegDct) {
          ok = SystemCamera.StartWebRtcYuv(640, 480) && Encoder.Init(640, 480);
        } else {
          framesize_t tfs = SystemCamera.TransformFrameSizeDataType(ActiveCfgFrameSize);
          bool is_fhd = ((uint32_t)StreamW * StreamH > 1280UL * 720UL);
          active_jq = is_fhd ? 17 : 12;
          // Initialize camera GDMA descriptors FIRST so contiguous internal DMA RAM is never fragmented by encoder scratch rows!
          ok = SystemCamera.StartWebRtcJpeg(tfs, active_jq) && JpegEncoder.Init(StreamW, StreamH);
        }

        if (ok) {
          int warm_frames = UseJpegDct ? 6 : 10;
          for (int w = 0; w < warm_frames; w++) {
            camera_fb_t *warm = SystemCamera.GrabWebRtcYuvFrame();
            if (warm) SystemCamera.ReturnWebRtcYuvFrame(warm);
            vTaskDelay(pdMS_TO_TICKS(55));
          }
          if (UseJpegDct) {
            bool is_fhd = ((uint32_t)StreamW * StreamH > 1280UL * 720UL);
            JpegEncoder.SetSensorGainX16(SystemCamera.UpdateWebRtcAdaptiveJpegQuality(is_fhd, &active_jq));
          } else {
            Encoder.SetSensorGainX16(SystemCamera.UpdateWebRtcAdaptiveJpegQuality(false, NULL));
          }
          ActiveJpegQuality = active_jq;
          YuvStarted = true;
          SrtpStarted = true;
          ForceIdr = true;
          LastPeerRxMs = millis();
          LastKeepaliveTxMs = LastPeerRxMs;
          LogDiag("[WEBRTC] SRTP + %s (%ux%u, via_turn=%d, async_tx=%d) READY! Streaming live camera...\n",
                  UseJpegDct ? "JPEG-DCT->H.264" : "RAW-YUV422->H.264", StreamW, StreamH, (int)PeerViaTurn, (int)(TxTaskHandle != NULL));
          continue;  // Drain any UDP/DTLS packets that arrived during camera init before sending first IDR
        } else {
          LogDiag("[WEBRTC] Failed to start camera or H264 encoder!\n");
          StopRequested = true;
        }
      }
    }

    // Support live mid-stream SD <-> HD <-> FHD resolution switching from the Prusa App / UI!
    uint8_t desired_fs = SrtpStarted ? ResolveTargetFrameSize() : ActiveCfgFrameSize;
    if (SrtpStarted && desired_fs != ActiveCfgFrameSize) {
      WaitTxIdle();
      ActiveCfgFrameSize = desired_fs;
      uint16_t new_w = 1280, new_h = 720;
      SystemCamera.GetFrameSizeDimensions(ActiveCfgFrameSize, &new_w, &new_h);
      bool new_jpeg = (new_w > 640 || new_h > 480);
      uint16_t target_w = new_jpeg ? new_w : 640;
      uint16_t target_h = new_jpeg ? new_h : 480;
      if (target_w != StreamW || target_h != StreamH || new_jpeg != UseJpegDct) {
        Serial.printf("[WEBRTC] Live resolution switch %ux%u -> %ux%u (%s)\n",
                      StreamW, StreamH, target_w, target_h, new_jpeg ? "JPEG-DCT" : "YUV422");
        Encoder.Free();
        JpegEncoder.Free();
        UseJpegDct = new_jpeg;
        StreamW = target_w;
        StreamH = target_h;
        bool ok = false;
        if (!UseJpegDct) {
          ok = SystemCamera.StartWebRtcYuv(640, 480) && Encoder.Init(640, 480);
        } else {
          framesize_t tfs = SystemCamera.TransformFrameSizeDataType(ActiveCfgFrameSize);
          bool is_fhd = ((uint32_t)StreamW * StreamH > 1280UL * 720UL);
          ActiveJpegQuality = is_fhd ? 17 : 12;
          ok = SystemCamera.StartWebRtcJpeg(tfs, ActiveJpegQuality) && JpegEncoder.Init(StreamW, StreamH);
        }
        if (!ok) {
          StopRequested = true;
          continue;
        }
        for (int w = 0; w < 6; w++) {
          camera_fb_t *warm = SystemCamera.GrabWebRtcYuvFrame();
          if (warm) SystemCamera.ReturnWebRtcYuvFrame(warm);
          vTaskDelay(pdMS_TO_TICKS(50));
        }
        if (UseJpegDct) {
          bool is_fhd = ((uint32_t)StreamW * StreamH > 1280UL * 720UL);
          JpegEncoder.SetSensorGainX16(SystemCamera.UpdateWebRtcAdaptiveJpegQuality(is_fhd, &ActiveJpegQuality));
        } else {
          Encoder.SetSensorGainX16(SystemCamera.UpdateWebRtcAdaptiveJpegQuality(false, NULL));
        }
        ForceIdr = true;
        LastPeerRxMs = millis();
        fps_window_ms = millis();
        fps_window_frames = 0;
        continue;
      }
    }

    // Grab frame from OV3660, encode/transcode to H.264, and hand off to Core-0 async SRTP TX worker
    bool did_frame = false;
    uint8_t *cur_frame_buf = FrameBuf[FrameBufIdx];
    if (SrtpStarted && cur_frame_buf && (now - LastFrameMs >= frame_interval_ms)) {
      camera_fb_t *fb = SystemCamera.GrabWebRtcYuvFrame();
      if (fb) {
        did_frame = true;
        LastFrameMs = now;
        H264PieStats st = {};
        size_t flen = 0;
        if (!TxLastOk) {
          TxLastOk = true;
          ForceIdr = true;
        }
        bool send_idr = ForceIdr || (FrameIdx == 10);
        if (!UseJpegDct) {
          if (fb->len >= 640 * 480 * 2) {
            flen = Encoder.EncodeYuyvFrame(fb->buf, cur_frame_buf, FrameBufCap, send_idr, &st);
            if (flen > 0) ForceIdr = false;
            else ForceIdr = true;
          }
        } else {
          if (fb->len >= 256) {
            // Dynamic JFIFO safety valve: if an ultra-textured PEI print bed exceeds 110 KB (FHD) / 78 KB (HD),
            // nudge qs up by +2 so OV3660 never hits its ~125 KB JFIFO VSYNC-drop cliff.
            bool is_fhd_cur = ((uint32_t)StreamW * StreamH > 1280UL * 720UL);
            size_t jfifo_soft_cap = is_fhd_cur ? 110000U : 78000U;
            uint8_t jq_safety_max = is_fhd_cur ? 26 : 18;
            if (fb->len > jfifo_soft_cap && ActiveJpegQuality < jq_safety_max) {
              ActiveJpegQuality = (uint8_t)((ActiveJpegQuality + 2 <= jq_safety_max) ? (ActiveJpegQuality + 2) : jq_safety_max);
              sensor_t *s = esp_camera_sensor_get();
              if (s && s->set_quality) s->set_quality(s, ActiveJpegQuality);
            }
            if (LastSnapTeeMs == 0 || (now - LastSnapTeeMs) >= 4000UL) {
              SystemCamera.UpdateWebRtcSnapshot(fb->buf, fb->len, StreamW, StreamH);
              LastSnapTeeMs = now;
            }
            flen = JpegEncoder.EncodeJpegFrame(fb->buf, fb->len, cur_frame_buf, FrameBufCap, send_idr, &st);
            if (flen > 0) {
              ForceIdr = false;
            } else {
              // Frame failed/overflowed after updating internal signatures/borders -> force IDR on next frame to prevent decoder desync!
              ForceIdr = true;
            }
          }
        }
        SystemCamera.ReturnWebRtcYuvFrame(fb);

        if (flen > 0) {
          uint32_t ts_90khz = (uint32_t)((uint64_t)(millis() - StartMs) * 90ULL);
          if (TxTaskHandle && TxStartSem && TxIdleSem) {
            xSemaphoreTake(TxIdleSem, portMAX_DELAY);
            if (!TxLastOk) {
              TxLastOk = true;
              ForceIdr = true;
            }
            TxJobBuf = cur_frame_buf;
            TxJobLen = flen;
            TxJobTs90k = ts_90khz;
            FrameBufIdx ^= 1U;
            xSemaphoreGive(TxStartSem);
          } else {
            if (!WebRtcSrtpSendH264Frame(&Srtp, cur_frame_buf, flen, ts_90khz, StaticSendToPeer, this)) {
              ForceIdr = true;
            }
          }
          fps_window_frames++;
          if (st.is_idr || fps_window_frames >= 30) {
            uint32_t win_dt = millis() - fps_window_ms;
            float live_fps = (win_dt > 0 && fps_window_frames > 1) ? (fps_window_frames * 1000.0f / win_dt) : 0.0f;
            Serial.printf("[WEBRTC] Frame #%lu %s (%ux%u): %u B, enc=%.1f ms, live=%.1f fps, skip=%u/%u (%u%%), QP=%u\n",
                          (unsigned long)FrameIdx, st.is_idr ? "IDR" : "P  ",
                          StreamW, StreamH,
                          (unsigned)flen, st.encode_us / 1000.0f, live_fps,
                          (unsigned)st.skipped_mbs, (unsigned)st.total_mbs,
                          (unsigned)((st.skipped_mbs * 100U) / (st.total_mbs ? st.total_mbs : 1)),
                          (unsigned)st.qp_used);
            if (fps_window_frames >= 30) {
              if (UseJpegDct) {
                bool is_fhd = ((uint32_t)StreamW * StreamH > 1280UL * 720UL);
                JpegEncoder.SetSensorGainX16(SystemCamera.UpdateWebRtcAdaptiveJpegQuality(is_fhd, &ActiveJpegQuality));
              } else {
                Encoder.SetSensorGainX16(SystemCamera.UpdateWebRtcAdaptiveJpegQuality(false, NULL));
              }
              fps_window_ms = millis();
              fps_window_frames = 0;
            }
          }
          FrameIdx++;
        }
      }
    }

    if (!did_frame || (millis() - last_yield_ms >= 80UL)) {
      vTaskDelay(1);
      last_yield_ms = millis();
    }
  }

  LogDiag("[WEBRTC] Session ended (stop=%d), restoring JPEG camera mode\n", (int)StopRequested);
  if (TxTaskHandle && TxStartSem && TxIdleSem) {
    xSemaphoreTake(TxIdleSem, portMAX_DELAY);
    TxWorkerExit = true;
    xSemaphoreGive(TxStartSem);
    xSemaphoreTake(TxIdleSem, pdMS_TO_TICKS(500));
    TxTaskHandle = NULL;
  }
  if (TxStartSem) { vSemaphoreDelete(TxStartSem); TxStartSem = NULL; }
  if (TxIdleSem)  { vSemaphoreDelete(TxIdleSem);  TxIdleSem = NULL; }
  if (YuvStarted) {
    SystemCamera.StopWebRtcYuv();
    YuvStarted = false;
  }
  Encoder.Free();
  JpegEncoder.Free();
  if (rx_buf) free(rx_buf);
  if (FrameBuf[0]) { free(FrameBuf[0]); FrameBuf[0] = NULL; }
  if (FrameBuf[1]) { free(FrameBuf[1]); FrameBuf[1] = NULL; }
  WebRtcSrtpFree(&Srtp);
  WebRtcDtlsFree(&Dtls);
  if (TurnAllocated && TurnSock >= 0) {
    TurnSendRefresh(0);  // Explicitly release relay port on Prusa TURN server
  }
  if (TurnSock >= 0) { close(TurnSock); TurnSock = -1; }
  TurnAllocated = false;
  if (TurnTxBuf) { free(TurnTxBuf); TurnTxBuf = NULL; }
  if (UdpSock >= 0) { close(UdpSock); UdpSock = -1; }
  Active = false;
  TaskHandle = NULL;
}
