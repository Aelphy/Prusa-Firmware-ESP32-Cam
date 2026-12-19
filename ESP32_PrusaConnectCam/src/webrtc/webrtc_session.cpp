#include "webrtc_session.h"
#include "../camera/camera.h"

#include <WiFi.h>
#include <lwip/netdb.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <esp_heap_caps.h>

WebRtcSession SystemWebRtc;

#define STUN_MAGIC_COOKIE       0x2112A442UL
#define STUN_BINDING_REQUEST    0x0001
#define STUN_BINDING_RESPONSE   0x0101
#define STUN_ATTR_MAPPED_ADDR   0x0001
#define STUN_ATTR_USERNAME      0x0006
#define STUN_ATTR_MSG_INTEGRITY 0x0008
#define STUN_ATTR_XOR_MAPPED    0x0020
#define STUN_ATTR_PRIORITY      0x0024
#define STUN_ATTR_USE_CANDIDATE 0x0025
#define STUN_ATTR_FINGERPRINT   0x8028
#define STUN_ATTR_ICE_CONTROLLING 0x802A

static inline uint16_t r16(const uint8_t *p) { return ((uint16_t)p[0] << 8) | p[1]; }
static inline uint32_t r32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void w16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xFF); }
static inline void w32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v & 0xFF);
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

WebRtcSession::WebRtcSession() {
  memset(&Identity, 0, sizeof(Identity));
  OfferCb = NULL;
  OfferCbCtx = NULL;
  Active = false;
  StopRequested = false;
  TaskHandle = NULL;
  Lock = NULL;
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
  StunHost[0] = '\0';
  StunPort = 3478;
  RemoteCandCount = 0;
  HasPeerAddr = false;
  IceNominated = false;
  SrtpStarted = false;
  ForceIdr = true;
  YuvStarted = false;
  UseJpegDct = false;
  StreamW = 640;
  StreamH = 480;
  ActiveCfgFrameSize = 2;
  memset(&Dtls, 0, sizeof(Dtls));
  memset(&Srtp, 0, sizeof(Srtp));
  FrameIdx = 0;
  LastFrameMs = 0;
  LastStunCheckMs = 0;
  FrameBuf = NULL;
  FrameBufCap = 0;
}

void WebRtcSession::Init(WebRtcSendOfferFn offer_cb, void *cb_ctx) {
  OfferCb = offer_cb;
  OfferCbCtx = cb_ctx;
  if (!Lock) {
    Lock = xSemaphoreCreateMutex();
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

bool WebRtcSession::StaticSendToPeer(const uint8_t *data, size_t len, void *ctx) {
  return ((WebRtcSession *)ctx)->SendUdpToPeer(data, len);
}

bool WebRtcSession::SendUdpToPeer(const uint8_t *data, size_t len) {
  if (UdpSock < 0 || !HasPeerAddr) return false;
  for (int attempt = 0; attempt < 32; attempt++) {
    int ret = sendto(UdpSock, data, len, 0, (struct sockaddr *)&PeerAddr, sizeof(PeerAddr));
    if (ret == (int)len) {
      esp_rom_delay_us(80);   // Gentle Wi-Fi MAC TX pacing for multi-packet FU-A bursts
      return true;
    }
    if (errno == ENOMEM || errno == EAGAIN || errno == EWOULDBLOCK) {
      if (attempt < 6) {
        esp_rom_delay_us(400);
      } else {
        vTaskDelay(1);        // Yield so lwIP/Wi-Fi TX ring can drain large HD/FHD IDR bursts
      }
      continue;
    }
    break;
  }
  return false;
}

bool WebRtcSession::DiscoverSrflx(const char *stun_host, uint16_t stun_port,
                                  char *out_ip, size_t ip_cap, uint16_t *out_port) {
  if (!stun_host || !stun_host[0] || UdpSock < 0) return false;

  struct addrinfo hints = {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  struct addrinfo *res = NULL;
  char port_str[8];
  snprintf(port_str, sizeof(port_str), "%u", (unsigned)stun_port);
  if (getaddrinfo(stun_host, port_str, &hints, &res) != 0 || !res) {
    return false;
  }
  struct sockaddr_in stun_addr;
  memcpy(&stun_addr, res->ai_addr, sizeof(stun_addr));
  freeaddrinfo(res);

  uint8_t req[20];
  w16(req + 0, STUN_BINDING_REQUEST);
  w16(req + 2, 0);
  w32(req + 4, STUN_MAGIC_COOKIE);
  WebRtcCryptoRandom(req + 8, 12);

  sendto(UdpSock, req, sizeof(req), 0, (struct sockaddr *)&stun_addr, sizeof(stun_addr));

  uint8_t resp[256];
  uint32_t t0 = millis();
  while (millis() - t0 < 400) {
    struct sockaddr_in from;
    socklen_t flen = sizeof(from);
    int n = recvfrom(UdpSock, resp, sizeof(resp), 0, (struct sockaddr *)&from, &flen);
    if (n >= 20 && r16(resp) == STUN_BINDING_RESPONSE && memcmp(resp + 8, req + 8, 12) == 0) {
      uint16_t msg_len = r16(resp + 2);
      size_t off = 20;
      while (off + 4 <= (size_t)(20 + msg_len) && off + 4 <= (size_t)n) {
        uint16_t atype = r16(resp + off);
        uint16_t alen  = r16(resp + off + 2);
        off += 4;
        if (off + alen > (size_t)n) break;
        if (atype == STUN_ATTR_XOR_MAPPED && alen >= 8 && resp[off + 1] == 0x01) {
          uint16_t xport = r16(resp + off + 2) ^ (uint16_t)(STUN_MAGIC_COOKIE >> 16);
          uint32_t xip   = r32(resp + off + 4) ^ STUN_MAGIC_COOKIE;
          snprintf(out_ip, ip_cap, "%u.%u.%u.%u",
                   (unsigned)((xip >> 24) & 0xFF), (unsigned)((xip >> 16) & 0xFF),
                   (unsigned)((xip >> 8) & 0xFF),  (unsigned)(xip & 0xFF));
          *out_port = xport;
          return true;
        }
        off += (alen + 3) & ~3;
      }
    }
    vTaskDelay(pdMS_TO_TICKS(10));
  }
  return false;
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

  // Deduplicate
  for (int i = 0; i < RemoteCandCount; i++) {
    if (RemoteCands[i].addr.sin_addr.s_addr == inaddr.s_addr &&
        ntohs(RemoteCands[i].addr.sin_port) == port) {
      return;
    }
  }

  struct sockaddr_in sa = {};
  sa.sin_family = AF_INET;
  sa.sin_addr = inaddr;
  sa.sin_port = htons((uint16_t)port);
  RemoteCands[RemoteCandCount].addr = sa;
  RemoteCands[RemoteCandCount].prio = (uint32_t)prio;
  RemoteCands[RemoteCandCount].is_host = (strcasecmp(typ, "host") == 0);
  RemoteCands[RemoteCandCount].valid = true;
  RemoteCandCount++;
  Serial.printf("[WEBRTC] Added remote ICE candidate #%d: %s:%u (%s, prio=%lu)\n",
                RemoteCandCount, ip_str, port, typ, prio);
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

void WebRtcSession::SendStunBindingRequest(const struct sockaddr_in *dst, bool use_candidate) {
  if (UdpSock < 0 || !dst || !RemoteUfrag[0] || !RemotePwd[0]) return;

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

  // PRIORITY
  w16(pkt + pos, STUN_ATTR_PRIORITY); pos += 2;
  w16(pkt + pos, 4); pos += 2;
  w32(pkt + pos, 1853824767UL); pos += 4;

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

  sendto(UdpSock, pkt, pos, 0, (const struct sockaddr *)dst, sizeof(*dst));
}

void WebRtcSession::HandleStunPacket(const uint8_t *pkt, size_t len, const struct sockaddr_in *from) {
  if (len < 20) return;
  uint16_t mtype = r16(pkt);
  if (mtype == STUN_BINDING_REQUEST) {
    // Reply with STUN Binding Success Response + XOR-MAPPED-ADDRESS + MESSAGE-INTEGRITY + FINGERPRINT
    uint8_t resp[128];
    w16(resp + 0, STUN_BINDING_RESPONSE);
    w32(resp + 4, STUN_MAGIC_COOKIE);
    memcpy(resp + 8, pkt + 8, 12);  // Transaction ID
    size_t pos = 20;

    // XOR-MAPPED-ADDRESS
    w16(resp + pos, STUN_ATTR_XOR_MAPPED); pos += 2;
    w16(resp + pos, 8); pos += 2;
    resp[pos++] = 0x00;
    resp[pos++] = 0x01;  // IPv4
    uint16_t xport = ntohs(from->sin_port) ^ (uint16_t)(STUN_MAGIC_COOKIE >> 16);
    uint32_t xip   = ntohl(from->sin_addr.s_addr) ^ STUN_MAGIC_COOKIE;
    w16(resp + pos, xport); pos += 2;
    w32(resp + pos, xip);   pos += 4;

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

    sendto(UdpSock, resp, pos, 0, (const struct sockaddr *)from, sizeof(*from));

    if (!IceNominated) {
      PeerAddr = *from;
      HasPeerAddr = true;
      char ip_buf[20];
      uint32_t ip = ntohl(from->sin_addr.s_addr);
      snprintf(ip_buf, sizeof(ip_buf), "%u.%u.%u.%u",
               (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
               (unsigned)((ip >> 8) & 0xFF),  (unsigned)(ip & 0xFF));
      Serial.printf("[WEBRTC] ICE peer latched via STUN req: %s:%u\n", ip_buf, (unsigned)ntohs(from->sin_port));
      if (RemoteUfrag[0]) {
        IceNominated = true;
        SendStunBindingRequest(from, true);
      }
    }
  } else if (mtype == STUN_BINDING_RESPONSE) {
    // Ignore late public STUN discovery responses (only accept known remote ICE candidates)
    int cidx = FindRemoteCandidate(from);
    if (cidx < 0) {
      return;
    }
    if (!IceNominated) {
      PeerAddr = *from;
      HasPeerAddr = true;
      IceNominated = true;
      SendStunBindingRequest(&PeerAddr, true);  // Regular nomination of ONLY this single winning pair
      char ip_buf[20];
      uint32_t ip = ntohl(from->sin_addr.s_addr);
      snprintf(ip_buf, sizeof(ip_buf), "%u.%u.%u.%u",
               (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
               (unsigned)((ip >> 8) & 0xFF),  (unsigned)(ip & 0xFF));
      Serial.printf("[WEBRTC] ICE connectivity check SUCCEEDED & NOMINATED %s:%u!\n",
                    ip_buf, (unsigned)ntohs(from->sin_port));
    }
  }
}

void WebRtcSession::OnRequest(const char *req_id, uint32_t fps, uint32_t ttl_sec,
                              const char *stun_host, uint16_t stun_port) {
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
  strncpy(StunHost, (stun_host && stun_host[0]) ? stun_host : "stun1.l.google.com", sizeof(StunHost) - 1);
  StunHost[sizeof(StunHost) - 1] = '\0';
  StunPort = (stun_port != 0) ? stun_port : 3478;

  GenRandomAlnum(LocalUfrag, 8);
  GenRandomAlnum(LocalPwd, 24);
  RemoteUfrag[0] = '\0';
  RemotePwd[0] = '\0';
  RemoteCandCount = 0;
  HasPeerAddr = false;
  IceNominated = false;
  SrtpStarted = false;
  ForceIdr = true;
  YuvStarted = false;
  FrameIdx = 0;
  LastFrameMs = 0;
  LastStunCheckMs = 0;
  uint8_t ssrc_rnd[4];
  WebRtcCryptoRandom(ssrc_rnd, 4);
  Ssrc = r32(ssrc_rnd) | 0x01000000UL;
  StopRequested = false;
  Active = true;
  StartMs = millis();
  xSemaphoreGive(Lock);

  xTaskCreatePinnedToCore(WebRtcTaskEntry, "WebRtcTask", 10240, this, 5, &TaskHandle, 1);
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

  // Discover srflx candidate via STUN
  char srflx_ip[24] = {0};
  uint16_t srflx_port = 0;
  bool has_srflx = DiscoverSrflx(StunHost, StunPort, srflx_ip, sizeof(srflx_ip), &srflx_port);
  String local_ip = WiFi.localIP().toString();
  Serial.printf("[WEBRTC] Local UDP %s:%u, srflx=%s:%u (ok=%d)\n",
                local_ip.c_str(), (unsigned)LocalPort, srflx_ip, (unsigned)srflx_port, (int)has_srflx);

  // Build SDP Offer (H.264 Constrained Baseline Level 3.0, video sendonly, rtcp-mux, actpass)
  char *sdp = (char *)heap_caps_malloc(2048, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!sdp) {
    close(UdpSock); UdpSock = -1;
    Active = false;
    return;
  }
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
    "a=ssrc:%lu msid:prusacam video0\r\n"
    "a=candidate:1 1 udp 2122260223 %s %u typ host\r\n",
    (unsigned long)Ssrc, local_ip.c_str(),
    (unsigned)LocalPort, local_ip.c_str(),
    LocalUfrag, LocalPwd,
    Identity.fingerprint_str,
    (unsigned long)Ssrc, (unsigned long)Ssrc,
    local_ip.c_str(), (unsigned)LocalPort);

  if (has_srflx && slen > 0 && slen < 1800) {
    slen += snprintf(sdp + slen, 2048 - slen,
      "a=candidate:2 1 udp 1686052607 %s %u typ srflx raddr %s rport %u\r\n",
      srflx_ip, (unsigned)srflx_port, local_ip.c_str(), (unsigned)LocalPort);
  }
  if (slen > 0 && slen < 2000) {
    snprintf(sdp + slen, 2048 - slen, "a=end-of-candidates\r\n");
  }

  // Initialize DTLS & FrameBuf before sending Offer
  if (!WebRtcDtlsInit(&Dtls, &Identity, StaticSendToPeer, this)) {
    free(sdp);
    close(UdpSock); UdpSock = -1;
    Active = false;
    return;
  }
  FrameBufCap = 229376;  // 224 KB supports SD, HD (720p), and FHD (1080p) IDR keyframes
  FrameBuf = (uint8_t *)heap_caps_malloc(FrameBufCap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);

  // Send SDP Offer back via Socket.IO callback
  if (OfferCb) {
    OfferCb(ReqId, sdp, OfferCbCtx);
  }
  free(sdp);

  uint8_t *rx_buf = (uint8_t *)heap_caps_malloc(2048, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  uint32_t frame_interval_ms = 1000 / TargetFps;
  uint32_t fps_window_ms = millis();
  uint32_t fps_window_frames = 0;

  while (!StopRequested && (millis() - StartMs) < (TtlSec * 1000UL)) {
    uint32_t now = millis();

    // Receive all pending UDP packets
    for (int iter = 0; iter < 8; iter++) {
      struct sockaddr_in from;
      socklen_t flen = sizeof(from);
      int n = recvfrom(UdpSock, rx_buf, 2048, 0, (struct sockaddr *)&from, &flen);
      if (n <= 0) break;

      uint8_t b0 = rx_buf[0];
      if (b0 <= 3) {
        // STUN packet (RFC 7983)
        HandleStunPacket(rx_buf, (size_t)n, &from);
      } else if (b0 >= 20 && b0 <= 63) {
        // DTLS packet: always latch PeerAddr to the address actively sending DTLS!
        PeerAddr = from;
        HasPeerAddr = true;
        IceNominated = true;
        WebRtcDtlsOnPacket(&Dtls, rx_buf, (size_t)n);
      } else if (b0 >= 128 && b0 <= 191 && n >= 8) {
        // RTCP/SRTCP: check for PLI (PT=206, FMT=1) or FIR (PT=206, FMT=4) -> force immediate IDR
        uint8_t pt = rx_buf[1];
        uint8_t fmt = b0 & 0x1F;
        if (pt == 206 && (fmt == 1 || fmt == 4)) {
          ForceIdr = true;
        }
      }
    }

    // Periodic ICE connectivity checks (regular nomination: check first without USE-CANDIDATE, prefer host)
    if (!IceNominated && RemoteCandCount > 0 && RemoteUfrag[0] && (now - LastStunCheckMs >= 300)) {
      xSemaphoreTake(Lock, portMAX_DELAY);
      LastStunCheckMs = now;
      // Check host candidates first; only probe non-host after 900 ms if host hasn't answered
      bool has_host = false;
      for (int i = 0; i < RemoteCandCount; i++) {
        if (RemoteCands[i].valid && RemoteCands[i].is_host) {
          has_host = true;
          SendStunBindingRequest(&RemoteCands[i].addr, false);
        }
      }
      if (!has_host || (now - StartMs >= 900)) {
        for (int i = 0; i < RemoteCandCount; i++) {
          if (RemoteCands[i].valid && !RemoteCands[i].is_host) {
            SendStunBindingRequest(&RemoteCands[i].addr, false);
          }
        }
      }
      xSemaphoreGive(Lock);
    }

    // DTLS retransmission tick & handshake/close watchdogs
    WebRtcDtlsTick(&Dtls, now);
    if (Dtls.peer_closed || Dtls.state == DTLS_STATE_FAILED) {
      Serial.println(F("[WEBRTC] Peer closed DTLS or handshake failed -> ending session"));
      break;
    }
    if (!SrtpStarted && (now - StartMs) > 15000UL) {
      Serial.println(F("[WEBRTC] Handshake timed out after 15s -> ending session"));
      break;
    }

    // Start SRTP + camera + H.264 encoder (raw YUV422 PIE for SD 640x480; compressed-domain JPEG-DCT PIE for HD/FHD)
    if (Dtls.state == DTLS_STATE_ESTABLISHED && !SrtpStarted) {
      if (WebRtcSrtpInit(&Srtp, Dtls.srtp_server_key, Dtls.srtp_server_salt, Ssrc, 96)) {
        ActiveCfgFrameSize = SystemCamera.GetFrameSize();
        uint16_t cfg_w = SystemCamera.GetFrameSizeWidth();
        uint16_t cfg_h = SystemCamera.GetFrameSizeHeight();
        UseJpegDct = (cfg_w > 640 || cfg_h > 480);
        StreamW = UseJpegDct ? cfg_w : 640;
        StreamH = UseJpegDct ? cfg_h : 480;

        bool ok = false;
        if (!UseJpegDct) {
          ok = Encoder.Init(640, 480) && SystemCamera.StartWebRtcYuv(640, 480);
        } else {
          framesize_t tfs = SystemCamera.TransformFrameSizeDataType(ActiveCfgFrameSize);
          uint8_t jq = ((uint32_t)StreamW * StreamH > 1280UL * 720UL) ? 50 : 35;
          ok = JpegEncoder.Init(StreamW, StreamH) && SystemCamera.StartWebRtcJpeg(tfs, jq);
        }

        if (ok) {
          int warm_frames = UseJpegDct ? 6 : 10;
          for (int w = 0; w < warm_frames; w++) {
            camera_fb_t *warm = SystemCamera.GrabWebRtcYuvFrame();
            if (warm) SystemCamera.ReturnWebRtcYuvFrame(warm);
            vTaskDelay(pdMS_TO_TICKS(55));
          }
          YuvStarted = true;
          SrtpStarted = true;
          ForceIdr = true;
          Serial.printf("[WEBRTC] SRTP + %s (%ux%u) READY! Streaming live camera...\n",
                        UseJpegDct ? "JPEG-DCT->H.264" : "RAW-YUV422->H.264", StreamW, StreamH);
          continue;  // Drain any UDP/DTLS packets that arrived during camera init before sending first IDR
        } else {
          Serial.println(F("[WEBRTC] Failed to start camera or H264 encoder!"));
          StopRequested = true;
        }
      }
    }

    // Support live mid-stream SD <-> HD <-> FHD resolution switching from the Prusa App / UI!
    if (SrtpStarted && SystemCamera.GetFrameSize() != ActiveCfgFrameSize) {
      ActiveCfgFrameSize = SystemCamera.GetFrameSize();
      uint16_t new_w = SystemCamera.GetFrameSizeWidth();
      uint16_t new_h = SystemCamera.GetFrameSizeHeight();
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
          ok = Encoder.Init(640, 480) && SystemCamera.StartWebRtcYuv(640, 480);
        } else {
          framesize_t tfs = SystemCamera.TransformFrameSizeDataType(ActiveCfgFrameSize);
          uint8_t jq = ((uint32_t)StreamW * StreamH > 1280UL * 720UL) ? 50 : 35;
          ok = JpegEncoder.Init(StreamW, StreamH) && SystemCamera.StartWebRtcJpeg(tfs, jq);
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
        ForceIdr = true;
        fps_window_ms = millis();
        fps_window_frames = 0;
        continue;
      }
    }

    // Grab frame from OV3660, encode/transcode to H.264, and send over SRTP
    bool did_frame = false;
    if (SrtpStarted && FrameBuf && (now - LastFrameMs >= frame_interval_ms)) {
      camera_fb_t *fb = SystemCamera.GrabWebRtcYuvFrame();
      if (fb) {
        did_frame = true;
        LastFrameMs = now;
        H264PieStats st = {};
        size_t flen = 0;
        bool send_idr = ForceIdr || (FrameIdx == 10);
        if (!UseJpegDct) {
          if (fb->len >= 640 * 480 * 2) {
            flen = Encoder.EncodeYuyvFrame(fb->buf, FrameBuf, FrameBufCap, send_idr, &st);
            ForceIdr = false;
          }
        } else {
          if (fb->len >= 256) {
            flen = JpegEncoder.EncodeJpegFrame(fb->buf, fb->len, FrameBuf, FrameBufCap, send_idr, &st);
            if (flen > 0) ForceIdr = false;
          }
        }
        SystemCamera.ReturnWebRtcYuvFrame(fb);

        if (flen > 0) {
          uint32_t ts_90khz = (uint32_t)((uint64_t)(millis() - StartMs) * 90ULL);
          WebRtcSrtpSendH264Frame(&Srtp, FrameBuf, flen, ts_90khz, StaticSendToPeer, this);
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
              fps_window_ms = millis();
              fps_window_frames = 0;
            }
          }
          FrameIdx++;
        }
      }
    }

    if (!did_frame) {
      vTaskDelay(1);
    }
  }

  Serial.println(F("[WEBRTC] Session ended, restoring JPEG camera mode"));
  if (YuvStarted) {
    SystemCamera.StopWebRtcYuv();
    YuvStarted = false;
  }
  Encoder.Free();
  JpegEncoder.Free();
  if (rx_buf) free(rx_buf);
  if (FrameBuf) { free(FrameBuf); FrameBuf = NULL; }
  WebRtcDtlsFree(&Dtls);
  if (UdpSock >= 0) { close(UdpSock); UdpSock = -1; }
  Active = false;
  TaskHandle = NULL;
}
