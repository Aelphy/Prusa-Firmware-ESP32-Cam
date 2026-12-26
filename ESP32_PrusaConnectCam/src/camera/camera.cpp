/**
   @file camera.cpp

   @brief Library for working with a camera

   @author Miroslav Pivovarsky
   Contact: miroslav.pivovarsky@gmail.com

   https://github.com/espressif/esp32-camera


   @bug: no know bug
*/
#include "camera.h"

/* SCCB_Write16() from the esp32-camera driver (private sccb.h). The driver of the MEGA_CCM sensor has no set_reg() */
extern "C" int SCCB_Write16(uint8_t slv_addr, uint16_t reg, uint8_t data);

Camera SystemCamera(&SystemConfig, &SystemLog, FLASH_GPIO_NUM);

/**
   @brief Init camera constructor
   @param Configuration* - pointer to Configuration class
   @param Logs* - pointer to Logs class
   @param uint8_t - flash pin
   @return none
*/
Camera::Camera(Configuration* i_conf, Logs* i_log, int8_t i_FlashPin) {
  config = i_conf;
  log = i_log;

  CameraFlashPin = i_FlashPin;
  StreamOnOff = false;
  WebRtcYuvMode = false;
  SensorStandby = false;
  KeepAwakeUntilMs = 0;
  FocusHoldCleared = false;
  VideoQualityTier = 2;
  memset(&WebRtcSnapFb, 0, sizeof(WebRtcSnapFb));
  WebRtcSnapBuf[0] = WebRtcSnapBuf[1] = NULL;
  WebRtcSnapLen[0] = WebRtcSnapLen[1] = 0;
  WebRtcSnapW[0] = WebRtcSnapW[1] = 0;
  WebRtcSnapH[0] = WebRtcSnapH[1] = 0;
  WebRtcSnapLatestIdx = -1;
  WebRtcSnapPinnedIdx = -1;
  FrameBufferHeld = false;
  MegaCcmSensor = false;
  FrameSizeSupported = 0x1FF;  /* all frame sizes from the web, until the sensor is detected */
  frameBufferSemaphore = xSemaphoreCreateMutex();

  /* Allocate memory for the frame buffer */
  FrameBufferDuplicate = (camera_fb_t*)heap_caps_malloc(sizeof(camera_fb_t), MALLOC_CAP_SPIRAM);
  if (FrameBufferDuplicate != NULL) {
    memset(FrameBufferDuplicate, 0, sizeof(camera_fb_t)); 
    FrameBufferDuplicate->buf = NULL;
  }
  /* Allocate memory for the frame buffer */
  FrameBufferExif = (camera_fb_t*)heap_caps_malloc(sizeof(camera_fb_t), MALLOC_CAP_SPIRAM);
  if (FrameBufferExif != NULL) {
    memset(FrameBufferExif, 0, sizeof(camera_fb_t)); 
    FrameBufferExif->buf = NULL;
  }
  StreamSendingPhoto = false;

  PhotoExifData.header = NULL;
  PhotoExifData.len = 0;
  PhotoExifData.offset = 0;
  PhotoSending = false;
  ReinitRequest = false;
  CaptureRequest = false;
  CameraCaptureFailedCounter = 0;
}

/**
   @brief Init the camera module and set the camera configuration
   @param none
   @return none
*/
void Camera::Init() {
  log->AddEvent(LogLevel_Info, F("Init camera lib"));

#if (true == ENABLE_CAMERA_FLASH)
  log->AddEvent(LogLevel_Info, F("Init GPIO"));
#if (true == CAMERA_FLASH_PWM_CTRL)
  ledcAttach(FLASH_GPIO_NUM, FLASH_PWM_FREQ, FLASH_PWM_RESOLUTION);

#elif (true == CAMERA_FLASH_DIGITAL_CTRL)
  pinMode(FLASH_GPIO_NUM, OUTPUT);
  digitalWrite(FLASH_GPIO_NUM, LOW);
#endif
  SetFlashStatus(false);
#endif

  InitCameraModule();
  ApplyCameraCfg();
  GetCameraModel();
}

/**
   @brief Init the camera module
   @param none
   @return none
*/
void Camera::InitCameraModule() {
  log->AddEvent(LogLevel_Info, F("Init camera module"));
  /* Turn-off the 'brownout detector' */
#if (true == ENABLE_BROWN_OUT_DETECTION)
  WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);
#endif
  esp_err_t err;

  CameraConfig.ledc_channel = LEDC_CHANNEL_0;
  CameraConfig.ledc_timer = LEDC_TIMER_0;
  CameraConfig.pin_d0 = Y2_GPIO_NUM;
  CameraConfig.pin_d1 = Y3_GPIO_NUM;
  CameraConfig.pin_d2 = Y4_GPIO_NUM;
  CameraConfig.pin_d3 = Y5_GPIO_NUM;
  CameraConfig.pin_d4 = Y6_GPIO_NUM;
  CameraConfig.pin_d5 = Y7_GPIO_NUM;
  CameraConfig.pin_d6 = Y8_GPIO_NUM;
  CameraConfig.pin_d7 = Y9_GPIO_NUM;
  CameraConfig.pin_xclk = XCLK_GPIO_NUM;
  CameraConfig.pin_pclk = PCLK_GPIO_NUM;
  CameraConfig.pin_vsync = VSYNC_GPIO_NUM;
  CameraConfig.pin_href = HREF_GPIO_NUM;
  CameraConfig.pin_sccb_sda = SIOD_GPIO_NUM;
  CameraConfig.pin_sccb_scl = SIOC_GPIO_NUM;
  CameraConfig.pin_pwdn = PWDN_GPIO_NUM;
  CameraConfig.pin_reset = RESET_GPIO_NUM;
  CameraConfig.xclk_freq_hz = 20000000;       // 20 MHz required by OV3660 (and standard for OV2640)
  CameraConfig.pixel_format = PIXFORMAT_JPEG; /* YUV422,GRAYSCALE,RGB565,JPEG */

  /* OV2640
    FRAMESIZE_QVGA (320 x 240)
    FRAMESIZE_CIF (352 x 288)
    FRAMESIZE_VGA (640 x 480)
    FRAMESIZE_SVGA (800 x 600)
    FRAMESIZE_XGA (1024 x 768)
    FRAMESIZE_SXGA (1280 x 1024)
    FRAMESIZE_UXGA (1600 x 1200)

    CAMERA_GRAB_WHEN_EMPTY - Fills buffers when they are empty. Less resources but first 'fb_count' frames might be old
    CAMERA_GRAB_LATEST     - Except when 1 frame buffer is used, queue will always contain the last 'fb_count' frames
  */

  CameraConfig.frame_size = TFrameSize;             /* FRAMESIZE_ + QVGA|CIF|VGA|SVGA|XGA|HD|SXGA|UXGA|FHD */
  CameraConfig.jpeg_quality = PhotoQuality;         /* 10-63 lower number means higher quality */
  CameraConfig.fb_count = 1;                        /* picture frame buffer alocation */
  CameraConfig.grab_mode = CAMERA_GRAB_LATEST;      /* CAMERA_GRAB_WHEN_EMPTY or CAMERA_GRAB_LATEST */
#if (true == ENABLE_PSRAM)
  CameraConfig.fb_location = CAMERA_FB_IN_PSRAM;    /* CAMERA_FB_IN_PSRAM or CAMERA_FB_IN_DRAM  */
#else
  CameraConfig.fb_location = CAMERA_FB_IN_DRAM;     /* CAMERA_FB_IN_PSRAM or CAMERA_FB_IN_DRAM  */
#endif
  
  if (CameraConfig.fb_location == CAMERA_FB_IN_DRAM) {
    log->AddEvent(LogLevel_Verbose, F("Camera frame buffer location: DRAM"));
  } else if (CameraConfig.fb_location == CAMERA_FB_IN_PSRAM) {
    log->AddEvent(LogLevel_Verbose, F("Camera frame buffer location: PSRAM"));
  } else {
    log->AddEvent(LogLevel_Verbose, F("Camera frame buffer location: Unknown"));
  }

  /* MEGA_CCM sends bigger JPEG frames than the driver buffer for the frame size (width * height / 5) and the photo is lost (cam_hal: FB-OVF).
     JPEG buffer 1 B per pixel, the JPEG from the sensor has up to ~0.7 B per pixel. The M5Stack demo uses buffer 2592 * 1944 for 5MP */
  if (true == MegaCcmSensor) {
    CameraConfig.jpeg_buffer_size = resolution[TFrameSize].width * resolution[TFrameSize].height;
  }

  /* Camera init */
  err = esp_camera_init(&CameraConfig);

  /* OV2640 sometimes does not acknowledge the register write after the register 0x39 (SCCB_Write Failed, ret 259 or 264): in set_framesize() of the driver
     (ESP_ERR_CAMERA_FAILED_TO_SET_FRAME_SIZE) or in the software reset of the sensor in the probe (Camera probe failed, ESP_FAIL).
     The next init with the same frame size usually works, esp_camera_init() calls esp_camera_deinit() after the error */
  for (uint8_t i = 1; ((err == ESP_ERR_CAMERA_FAILED_TO_SET_FRAME_SIZE) || (err == ESP_FAIL)) && (i < CAMERA_INIT_ATTEMPTS); i++) {
    log->AddEvent(LogLevel_Warning, "Camera init failed. Error: " + String(err, HEX) + ", init again. Attempt: " + String(i + 1));
    delay(CAMERA_INIT_RETRY_DELAY);
    err = esp_camera_init(&CameraConfig);
  }

  /* the sensor does not support the frame size from the configuration (MEGA_CCM supports only some of them). Use the factory frame size, otherwise the MCU restarts after every start */
  if ((err == ESP_ERR_CAMERA_FAILED_TO_SET_FRAME_SIZE) && (FrameSize != FACTORY_CFG_FRAME_SIZE)) {
    log->AddEvent(LogLevel_Warning, F("Camera does not support frame size: "), String(FrameSize));
    FrameSize = FACTORY_CFG_FRAME_SIZE;
    TFrameSize = TransformFrameSizeDataType(FrameSize);
    config->SaveFrameSize(FrameSize);
    CameraConfig.frame_size = TFrameSize;
    err = esp_camera_init(&CameraConfig);
  }

  /* first init with the MEGA_CCM sensor: init again with the bigger JPEG buffer */
  if ((err == ESP_OK) && (false == MegaCcmSensor) && (MEGA_CCM_PID == esp_camera_sensor_get()->id.PID)) {
    MegaCcmSensor = true;
    esp_camera_deinit();
    CameraConfig.jpeg_buffer_size = resolution[TFrameSize].width * resolution[TFrameSize].height;
    log->AddEvent(LogLevel_Info, F("Camera MEGA_CCM: init with JPEG buffer: "), String(CameraConfig.jpeg_buffer_size));
    err = esp_camera_init(&CameraConfig);
  }

  if (err != ESP_OK) {
    log->AddEvent(LogLevel_Warning, F("Camera init failed. Error: "), String(err, HEX));
    log->AddEvent(LogLevel_Warning, F("Reset ESP32-cam!"));
    log->LoggerFlush(LOGS_RESTART_FLUSH_TIMEOUT);
    ESP.restart();
  } 

  if (true == MegaCcmSensor) {
    MegaCcmSetup();
  }
  SensorStandby = false;
}

/**
   @brief Setup of the MEGA_CCM sensor (PY260, M5Stack Unit CamS3 5MP) after the driver init, same as the M5Stack demo for the sensor.
          Software reset with the delay, without the delay the old hardware version of the sensor does not send frames.
          The reset sets the default resolution 320x240, the resolution from the configuration is set in the sensor again.
          The sensor supports only 320x240, 640x480, 1280x720, 1600x1200 and 1920x1080 from the web.
   @param none
   @return none
*/
void Camera::MegaCcmSetup() {
  uint8_t slv_addr = esp_camera_sensor_get()->slv_addr;
  uint8_t resolution_reg = 0x01;  /* RESOLUTION_REG: 0x01 - 320x240, 0x02 - 640x480, 0x03 - 1280x720, 0x04 - 1600x1200, 0x05 - 1920x1080 */

  if (FRAMESIZE_VGA == TFrameSize) {
    resolution_reg = 0x02;
  } else if (FRAMESIZE_HD == TFrameSize) {
    resolution_reg = 0x03;
  } else if (FRAMESIZE_UXGA == TFrameSize) {
    resolution_reg = 0x04;
  } else if (FRAMESIZE_FHD == TFrameSize) {
    resolution_reg = 0x05;
  } else if (FRAMESIZE_QVGA != TFrameSize) {
    /* factory frame size is 320x240 */
    log->AddEvent(LogLevel_Warning, F("Camera does not support frame size: "), String(FrameSize));
    FrameSize = FACTORY_CFG_FRAME_SIZE;
    TFrameSize = TransformFrameSizeDataType(FrameSize);
    config->SaveFrameSize(FrameSize);
  }

  /* CAMERA_RST_REG 0x0102: 0, 100 ms, 1, 1 s for the sensor init. The reset sets the default values */
  int ret = SCCB_Write16(slv_addr, 0x0102, 0x00);
  delay(100);
  ret += SCCB_Write16(slv_addr, 0x0102, 0x01);
  delay(1000);
  ret += SCCB_Write16(slv_addr, 0x0120, 0x01);            /* PIXEL_FMT_REG: JPEG */
  ret += SCCB_Write16(slv_addr, 0x0121, resolution_reg);  /* RESOLUTION_REG */
  log->AddEvent(LogLevel_Info, F("Camera MEGA_CCM setup. Ret: "), String(ret));
}

/**
   @brief Load camera CFG from EEPROM
   @param none
   @return none
*/
void Camera::LoadCameraCfgFromEeprom() {
  log->AddEvent(LogLevel_Info, F("Load camera CFG from EEPROM"));
  PhotoQuality = config->LoadPhotoQuality();
  FrameSize = config->LoadFrameSize();
  TFrameSize = TransformFrameSizeDataType(config->LoadFrameSize());
  uint8_t saved_vq = EEPROM.read(EEPROM_ADDR_VIDEO_QUALITY_START);
  if (saved_vq >= 1 && saved_vq <= 3) {
    VideoQualityTier = saved_vq;
  } else {
    VideoQualityTier = (FrameSize == 8) ? 3 : 2;
  }
  brightness = config->LoadBrightness();
  contrast = config->LoadContrast();
  saturation = config->LoadSaturation();
  awb = config->LoadAwb();
  awb_gain = config->LoadAwbGain();
  wb_mode = config->LoadAwbMode();
  aec2 = config->LoadAec2();
  ae_level = config->LoadAeLevel();
  aec_value = config->LoadAecValue();
  gain_ctrl = config->LoadGainCtrl();
  agc_gain = config->LoadAgcGain();
  bpc = config->LoadBpc();
  wpc = config->LoadWpc();
  raw_gama = config->LoadRawGama();
  hmirror = config->LoadHmirror();
  vflip = config->LoadVflip();
  lensc = config->LoadLensCorrect();
  exposure_ctrl = config->LoadExposureCtrl();
  CameraFlashEnable = config->LoadCameraFlashEnable();
  CameraFlashTime = config->LoadCameraFlashTime();
  imageExifRotation = config->LoadCameraImageExifRotation();
}

/**
   @brief transform uint8_t from web interface to framesize_t
   @param uint8_t - int value from web
   @return framesize_t
*/
framesize_t Camera::TransformFrameSizeDataType(uint8_t i_data) {
  framesize_t ret = FRAMESIZE_QVGA;
  switch (i_data) {
    case 0:
      ret = FRAMESIZE_QVGA;
      break;
    case 1:
      ret = FRAMESIZE_CIF;
      break;
    case 2:
      ret = FRAMESIZE_VGA;
      break;
    case 3:
      ret = FRAMESIZE_SVGA;
      break;
    case 4:
      ret = FRAMESIZE_XGA;
      break;
    case 5:
      ret = FRAMESIZE_SXGA;
      break;
    case 6:
      ret = FRAMESIZE_UXGA;
      break;
    case 7:
      ret = FRAMESIZE_HD;
      break;
    case 8:
      ret = FRAMESIZE_FHD;
      break;
    default:
      ret = FRAMESIZE_QVGA;
      log->AddEvent(LogLevel_Warning, F("Bad frame size. Set default value. "), String(i_data));
      break;
  }

  return ret;
}

/**
   @brief Function set photo sending status
   @param bool i_data - true = on, false = off
   @return none
*/
void Camera::SetPhotoSending(bool i_data) {
  PhotoSending = i_data;
}

/**
   @brief Function set flash status
   @param bool i_data - true = on, false = off
   @return none
*/
void Camera::SetFlashStatus(bool i_data) {
#if (true == ENABLE_CAMERA_FLASH)
/* PWM control of the FLASH */
#if (true == CAMERA_FLASH_PWM_CTRL)
  if (true == i_data) {
    ledcWrite(FLASH_GPIO_NUM, FLASH_ON_STATUS);
  } else if (false == i_data) {
    ledcWrite(FLASH_GPIO_NUM, FLASH_OFF_STATUS);
  }

/* Digital control of the FLASH */
#elif (true == CAMERA_FLASH_DIGITAL_CTRL)
  if (true == i_data) {
    digitalWrite(FLASH_GPIO_NUM, HIGH);
  } else if (false == i_data) {
    digitalWrite(FLASH_GPIO_NUM, LOW);
  }
#endif

/* rgbLedWrite control of the FLASH */
#if (true == CAMERA_FLASH_NEOPIXEL)
  if (true == i_data) {
    rgbLedWrite(FLASH_NEOPIXEL_LED_PIN, RGB_BRIGHTNESS, RGB_BRIGHTNESS, RGB_BRIGHTNESS);
  } else if (false == i_data) {
    rgbLedWrite(FLASH_NEOPIXEL_LED_PIN, 0, 0, 0);
  }
#endif
#endif
}

/**
   @brief Function get flash status
   @param none
   @return bool - true = on, false = off
*/
bool Camera::GetFlashStatus() {
#if (true == ENABLE_CAMERA_FLASH)
#if (true == CAMERA_FLASH_PWM_CTRL)
  if (ledcRead(FLASH_GPIO_NUM) == FLASH_OFF_STATUS) {
    return false;
  } else if (ledcRead(FLASH_GPIO_NUM) == FLASH_ON_STATUS) {
    return true;
  }

#elif (true == CAMERA_FLASH_DIGITAL_CTRL)
  if (digitalRead(FLASH_GPIO_NUM) == LOW) {
    return false;
  } else if (digitalRead(FLASH_GPIO_NUM) == HIGH) {
    return true;
  }
#endif
#endif
  return false;
}

/**
   @brief Function set camer acfg
   @param none
   @return none
*/
void Camera::ApplyCameraCfg() {
  log->AddEvent(LogLevel_Info, F("Set camera CFG"));

  /* sensor configuration */
  sensor = esp_camera_sensor_get();

  /* NULL without the initialized camera driver, e.g. a setting from the web during ReinitCameraModule() in the photo task */
  if (NULL == sensor) {
    log->AddEvent(LogLevel_Error, F("Camera sensor is NULL. Skip camera CFG"));
    return;
  }

  bool was_standby = SensorStandby;
  if (was_standby && OV3660_PID == sensor->id.PID && sensor->set_reg) {
    sensor->set_reg(sensor, 0x3008, 0x40, 0x00);
    SensorStandby = false;
    delay(10);
  }

  /* MEGA_CCM: levels are 0-based with the neutral value in the middle (brightness 4, contrast 3, saturation 3), JPEG quality only 0 - high, 1 - default, 2 - low.
     Exposure and gain are automatic in the sensor, the manual settings of the driver (aec_value, agc_gain) are not used. Other settings are not supported by the sensor */
  if (true == MegaCcmSensor) {
    sensor->set_brightness(sensor, brightness + 4);
    sensor->set_contrast(sensor, contrast + 3);
    sensor->set_saturation(sensor, saturation + 3);
    sensor->set_special_effect(sensor, 0);
    sensor->set_wb_mode(sensor, wb_mode);
    sensor->set_hmirror(sensor, hmirror);
    sensor->set_vflip(sensor, vflip);
    sensor->set_quality(sensor, (PhotoQuality <= 20) ? 0 : ((PhotoQuality <= 40) ? 1 : 2));
    return;
  }

  sensor->set_brightness(sensor, brightness);         // -2 to 2
  sensor->set_contrast(sensor, contrast);             // -2 to 2
  sensor->set_saturation(sensor, saturation);         // -2 to 2
  sensor->set_special_effect(sensor, 0);              // 0 to 6 (0 - No Effect, 1 - Negative, 2 - Grayscale, 3 - Red Tint, 4 - Green Tint, 5 - Blue Tint, 6 - Sepia)
  sensor->set_whitebal(sensor, awb);                  // automatic white balancing 0 = disable , 1 = enable
  sensor->set_awb_gain(sensor, awb_gain);             // automatic white balancing gain 0 = disable , 1 = enable
  sensor->set_wb_mode(sensor, wb_mode);               // white balancing mode 0 to 4 - if awb_gain enabled (0 - Auto, 1 - Sunny, 2 - Cloudy, 3 - Office, 4 - Home)
  sensor->set_exposure_ctrl(sensor, exposure_ctrl);   // exposition controll 0 = disable , 1 = enable
  sensor->set_aec2(sensor, aec2);                     // enable exposition controll 0 = disable , 1 = enable
  sensor->set_ae_level(sensor, ae_level);             // automatic exposition level -2 to 2
  if ((OV3660_PID != sensor->id.PID) || (0 == exposure_ctrl)) {
    sensor->set_aec_value(sensor, aec_value);         // expozition time - 0 to 1200
  }
  sensor->set_gain_ctrl(sensor, gain_ctrl);           // automatic gain controll 0 = disable , 1 = enable
  if ((OV3660_PID != sensor->id.PID) || (0 == gain_ctrl)) {
    sensor->set_agc_gain(sensor, agc_gain);           // automatic gain controll level 0 to 30
  }
  if (OV3660_PID != sensor->id.PID) {
    sensor->set_gainceiling(sensor, (gainceiling_t)0); // maximum gain 0 to 6 (on OV3660, 0 writes 0x0000 to 0x3A18/0x3A19 -> 0x gain / black image)
  } else if (sensor->set_reg) {
    // OV3660 10-bit thermometer AGC ceiling (0x3A18:0x3A19): write 0x007F (15.5x pure analog gain, zero digital gain bits!)
    // directly via set_reg, avoiding sensor_t::gainceiling uint8_t truncation and preventing 32x-64x warm-CMOS purple noise storms.
    sensor->set_reg(sensor, 0x3A18, 0x03, 0x00);
    sensor->set_reg(sensor, 0x3A19, 0xFF, 0x7F);
  }
  sensor->set_bpc(sensor, bpc);                       // bad pixel correction 0 = disable , 1 = enable
  sensor->set_wpc(sensor, wpc);                       // white pixel correction 0 = disable , 1 = enable
  sensor->set_raw_gma(sensor, raw_gama);              // raw gama correction 0 = disable , 1 = enable
  sensor->set_lenc(sensor, lensc);                    // lens correction 0 = disable , 1 = enable
  sensor->set_hmirror(sensor, hmirror);               // horizontal mirror 0 = disable , 1 = enable
  sensor->set_vflip(sensor, vflip);                   // vertical flip 0 = disable , 1 = enable
  sensor->set_dcw(sensor, 1);                         // 0 = disable , 1 = enable
  sensor->set_colorbar(sensor, 0);                    // external collor lines, 0 = disable , 1 = enable
  if (OV3660_PID == sensor->id.PID && sensor->set_reg) {
    // Keep OV3660 ISP in Gain-Adaptive Auto-Denoise + Auto-Sharpness mode (0x5308[6,4] = 0),
    // crisp low-gain auto-sharpness upper limit (0x5302 = 0x12) with low high-gain floor (0x5303 = 0x04 so analog gain never sharpens grain!),
    // and strong low-light bilateral denoise slope (0x5304/0x5305):
    sensor->set_reg(sensor, 0x5308, 0x50, 0x00);
    sensor->set_reg(sensor, 0x5302, 0xFF, 0x12);
    sensor->set_reg(sensor, 0x5303, 0xFF, 0x04);
    sensor->set_reg(sensor, 0x5304, 0xFF, 0x0C);
    sensor->set_reg(sensor, 0x5305, 0xFF, 0x44);
    if (was_standby && !WebRtcYuvMode && !StreamOnOff) {
      sensor->set_reg(sensor, 0x3008, 0x40, 0x40);
      SensorStandby = true;
    }
  }
}

/**
   @brief Function for reinit camera module. Under frameBufferSemaphore: deinit frees the queues and frame buffers of the driver,
          esp_camera_fb_get() in another task (photo, stream, web) would use them (assert in xQueueReceive).
          The caller must not hold frameBufferSemaphore, it is not recursive.
   @param none
   @return none
*/
void Camera::ReinitCameraModule() {
  if (true == WebRtcYuvMode) {
    return;
  }
  xSemaphoreTake(frameBufferSemaphore, portMAX_DELAY);
  WakeSensorLocked(false);
  esp_err_t err = esp_camera_deinit();
  if (err != ESP_OK) {
    log->AddEvent(LogLevel_Warning, F("Camera error deinit camera module. Error: "), String(err, HEX));
  }
  /* deinit released the frame buffers of the driver */
  FrameBufferHeld = false;
  delay(100);
  InitCameraModule();
  ApplyCameraCfg();
  xSemaphoreGive(frameBufferSemaphore);
}

/**
   @brief Reinit the camera module after the change of the frame size or the photo quality (web, serial console). Called by the photo task
          before sending the photo. The photo task sends the photo to Prusa Connect and saves it to the SD card from the frame buffer
          of the driver without frameBufferSemaphore, the reinit from the web (async_tcp) released the frame buffer during it (crash in SavePhotoToSdCard()).
   @param none
   @return none
*/
void Camera::ProcessReinitRequest() {
  if (true == WebRtcYuvMode) {
    return;  // Defer camera reinit while WebRTC owns the sensor; StopWebRtcYuv() applies updated TFrameSize
  }
  if (true == ReinitRequest) {
    ReinitRequest = false;
    log->AddEvent(LogLevel_Info, F("Reinit camera module, new frame size or photo quality"));
    ReinitCameraModule();
  }
}

/**
   @brief Request the photo from the web (Refresh Snapshot), the photo task captures it (ProcessCaptureRequest()).
          The capture in the web server (async_tcp) during sending the photo of the photo task cleared CameraCaptureSuccess (the photo was not sent),
          and the reinit after the failed captures released the frame buffer used by the photo task
   @param none
   @return none
*/
void Camera::SetCaptureRequest() {
  CaptureRequest = true;
}

/**
   @brief Capture the photo requested from the web. Called by the photo task, not during sending and saving the photo
   @param none
   @return none
*/
void Camera::ProcessCaptureRequest() {
  if (true == CaptureRequest) {
    CaptureRequest = false;
    log->AddEvent(LogLevel_Verbose, F("Capture photo requested from the web"));
    CapturePhoto();
  }
}

/**
   @brief Function for get camera model and type
   @param void
   @return none
*/
void Camera::GetCameraModel() {
  log->AddEvent(LogLevel_Info, F("Get camera model and type"));
  if (sensor == NULL) {
    log->AddEvent(LogLevel_Error, F("Camera sensor is NULL"));
    return;
  } 
  
  camera_sensor_info_t *info = esp_camera_sensor_get_info(&sensor->id);
  if (info == NULL) {
    log->AddEvent(LogLevel_Error, F("Camera sensor info is NULL"));
    return;
  }

  CameraType = (camera_pid_t) sensor->id.PID;
  CameraName = info->name;

  /* frame sizes from the web supported by the sensor, the same rule as in the driver: frame size <= max_size of the sensor.
     MEGA_CCM supports only 320x240, 640x480, 1280x720, 1600x1200 and 1920x1080 (MegaCcmSetup()) */
  if (true == MegaCcmSensor) {
    FrameSizeSupported = (1 << 0) | (1 << 2) | (1 << 6) | (1 << 7) | (1 << 8);
  } else {
    FrameSizeSupported = 0;
    for (uint8_t i = 0; i <= 8; i++) {
      if (TransformFrameSizeDataType(i) <= info->max_size) {
        FrameSizeSupported |= (1 << i);
      }
    }
  }

  /* EXIF make and model from the detected sensor. Make is known only for OmniVision (OV) and GalaxyCore (GC) sensors */
  const char *make = "";
  if (0 == strncmp(info->name, "OV", 2)) {
    make = "OmniVision";
  } else if (0 == strncmp(info->name, "GC", 2)) {
    make = "GalaxyCore";
  }
  update_exif_camera(make, info->name);

  log->AddEvent(LogLevel_Info, F("Camera type: "), String(CameraType));
  log->AddEvent(LogLevel_Info, F("Camera name: "), String(CameraName));
  log->AddEvent(LogLevel_Info, F("Camera model: "), String(info->model));
  log->AddEvent(LogLevel_Info, F("Camera PID: "), String(info->pid));
  log->AddEvent(LogLevel_Info, F("Camera MAX framesize: "), String(info->max_size));
  log->AddEvent(LogLevel_Info, F("Camera supported framesizes: "), String(FrameSizeSupported, BIN));
  log->AddEvent(LogLevel_Info, F("Camera support jpeg: "), String(info->support_jpeg));
}

/**
   @brief Capture Photo and Save it to string array
   @param none
   @return none
*/
void Camera::CapturePhoto() {

  /* While WebRTC owns the camera, serve the latest zero-glitch JPEG frame teed from HD/FHD WebRTC streaming */
  if (true == WebRtcYuvMode) {
    if (true == PhotoSending) {
      return;
    }
    if (xSemaphoreTake(frameBufferSemaphore, pdMS_TO_TICKS(100))) {
      ReturnFrameBufferToDriver();
      if (WebRtcSnapLatestIdx >= 0 && WebRtcSnapBuf[WebRtcSnapLatestIdx] != NULL && WebRtcSnapLen[WebRtcSnapLatestIdx] > 100) {
        int idx = WebRtcSnapLatestIdx;
        WebRtcSnapPinnedIdx = (int8_t)idx;
        WebRtcSnapFb.buf = WebRtcSnapBuf[idx];
        WebRtcSnapFb.len = WebRtcSnapLen[idx];
        WebRtcSnapFb.width = WebRtcSnapW[idx];
        WebRtcSnapFb.height = WebRtcSnapH[idx];
        WebRtcSnapFb.format = PIXFORMAT_JPEG;
        FrameBuffer = &WebRtcSnapFb;
        FrameBufferHeld = false;
        update_exif_from_cfg(imageExifRotation);
        get_exif_header(FrameBuffer, &PhotoExifData.header, &PhotoExifData.len);
        PhotoExifData.offset = get_jpeg_data_offset(FrameBuffer);
        CameraCaptureSuccess = true;
        CameraCaptureFailedCounter = 0;
      } else {
        CameraCaptureSuccess = false;
      }
      xSemaphoreGive(frameBufferSemaphore);
    }
    return;
  }

  /* Check if photo is already sending */
  if (true == PhotoSending) {
    log->AddEvent(LogLevel_Info, F("Sending photo"));
    return;
  }

  /* Check if stream is on */
  if (false == StreamOnOff) {
    if (!xSemaphoreTake(frameBufferSemaphore, portMAX_DELAY)) {
      log->AddEvent(LogLevel_Error, F("Failed to take frame buffer semaphore"));
      return;
    }

    CameraCaptureSuccess = false;
    /* check flash, and enable FLASH LED */
    if (true == CameraFlashEnable) {
      SetFlashStatus(true);
      delay(CameraFlashTime);
    }

    /* return the photo from the previous cycle, only when it is still held */
    ReturnFrameBufferToDriver();
    FocusHoldCleared = false;
    WakeSensorLocked(true);

    /* Capturing a training photo. Without this sequence, the camera will not obtain the current photo but photo from the previous cycle. */
    FrameBuffer = esp_camera_fb_get();
    FrameBufferHeld = (NULL != FrameBuffer);
    if (FrameBuffer) {
      ReturnFrameBufferToDriver();
      log->AddEvent(LogLevel_Verbose, F("Camera capture training photo"));
    } else {
      esp_camera_fb_return(FrameBuffer);
      log->AddEvent(LogLevel_Error, F("Camera capture failed training photo"));
      //ReinitCameraModule();
    }

    int attempts = 0;
    const int maxAttempts = 5;
    PhotoExifData.header = NULL;
    do {
      /* return invalid frame buffer from the previous attempt to the camera driver. Camera has only one frame buffer */
      if ((attempts > 0) && (FrameBuffer != NULL)) {
        ReturnFrameBufferToDriver();
        FrameBuffer = NULL;
      }

      log->AddEvent(LogLevel_Info, F("Taking photo..."));

      FrameBuffer = esp_camera_fb_get();
      FrameBufferHeld = (NULL != FrameBuffer);
      if (!FrameBuffer) {
        CameraCaptureFailedCounter++;
        log->AddEvent(LogLevel_Error, F("Camera capture failed! photo. Attempt: "), String(CameraCaptureFailedCounter));
        /* without return: below is disabled flash, released semaphore and checked counter for reinit camera module */
        break;
      }

      char buf[150] = { '\0' };
      uint8_t ControlFlag = (uint8_t)FrameBuffer->buf[15];
      sprintf(buf, "The picture has been saved. Size: %d bytes, Photo resolution: %zu x %zu", FrameBuffer->len, FrameBuffer->width, FrameBuffer->height);
      log->AddEvent(LogLevel_Info, buf);

      if (ControlFlag != 0x00) {
        log->AddEvent(LogLevel_Error, "Camera capture failed! flag: " + String(ControlFlag, HEX));
        FrameBuffer->len = 0;

      } else {
        log->AddEvent(LogLevel_Info, F("Photo OK! "), String(ControlFlag, HEX));
        CameraCaptureFailedCounter = 0;

        /* generate exif header */
        update_exif_from_cfg(imageExifRotation);
        get_exif_header(FrameBuffer, &PhotoExifData.header, &PhotoExifData.len);
        PhotoExifData.offset = get_jpeg_data_offset(FrameBuffer);
        CameraCaptureSuccess = true;
        
        if (PhotoExifData.header != NULL) {
          log->AddEvent(LogLevel_Info, F("Exif header OK! Len: "), String(PhotoExifData.len));
        } else {
          log->AddEvent(LogLevel_Error, F("Exif header failed! "), String(PhotoExifData.len));
        }
      }

      attempts++;
      if (attempts >= maxAttempts) {
        log->AddEvent(LogLevel_Error, F("Failed to capture a valid photo after max attempts"));
        break;
      }
    } while (!(FrameBuffer->len > 100));

    /* Disable flash */
    if (true == CameraFlashEnable) {
      SetFlashStatus(false);
    }
    /* Put OV3660 back into <3 mW software standby between periodic snapshots so the sensor stays cool 24/7 */
    EnterSensorStandbyLocked();
    xSemaphoreGive(frameBufferSemaphore);

  } else {
    /* Stream is on, set flag for sending photo */
    if (xSemaphoreTake(frameBufferSemaphore, portMAX_DELAY)) {
      StreamSendingPhoto = true;
      xSemaphoreGive(frameBufferSemaphore);
    }
  }

  /* Reinit camera module if photo capture failed */
  if (CameraCaptureFailedCounter > CAMERA_MAX_FAIL_CAPTURE) { 
    log->AddEvent(LogLevel_Error, F("Camera capture failed! photo max attempts"));
    CameraCaptureFailedCounter = 0;
    ReinitCameraModule();
  }
}

/**
   @brief Capture Stream
   @param camera_fb_t * - pointer to camera_fb_t
   @return bool - true = frame captured, false = capture failed
*/
bool Camera::CaptureStream(camera_fb_t* i_buf) {
  if (true == WebRtcYuvMode) {
    return false;
  }
  if (xSemaphoreTake(frameBufferSemaphore, portMAX_DELAY)) {
    if (SensorStandby) {
      ReturnFrameBufferToDriver();
      WakeSensorLocked(true);
    }
    int attempts = 0;
    const int maxAttempts = 5;
    do {
      /* return invalid frame buffer from the previous attempt to the camera driver. Camera has only one frame buffer */
      if ((attempts > 0) && (FrameBuffer != NULL)) {
        ReturnFrameBufferToDriver();
        FrameBuffer = NULL;
      }

      /* capture final photo */
      FrameBuffer = esp_camera_fb_get();
      FrameBufferHeld = (NULL != FrameBuffer);
      if (!FrameBuffer) {
        log->AddEvent(LogLevel_Error, F("Camera capture failed! stream"));
        xSemaphoreGive(frameBufferSemaphore);  // Release semaphore before returning
        return false;
      }

      attempts++;
      if ((FrameBuffer->len <= 100) && (attempts >= maxAttempts)) {
        log->AddEvent(LogLevel_Error, F("Failed to capture a valid stream frame after max attempts"));
        ReturnFrameBufferToDriver();
        FrameBuffer = NULL;
        xSemaphoreGive(frameBufferSemaphore);  // Release semaphore before returning
        return false;
      }

      /* check if photo is correctly saved */
    } while (!(FrameBuffer->len > 100));

    /* check if the photo is rotated */
    bool ExifStatus = false;

#if (true == CAMERA_EXIF_ROTATION_STREAM)
    if (1 != imageExifRotation) { /* 1 = image rotation 0 degree */
      /* generate exif header */
      update_exif_from_cfg(imageExifRotation);
      get_exif_header(FrameBuffer, &PhotoExifData.header, &PhotoExifData.len);
      PhotoExifData.offset = get_jpeg_data_offset(FrameBuffer);
      if (PhotoExifData.header != NULL) {
        /* memory allocation release */
        if (FrameBufferExif != NULL) {
          if (FrameBufferExif->buf != NULL) {
            free(FrameBufferExif->buf);
            FrameBufferExif->buf = NULL; /* Set to NULL after freeing */
          }

          free(FrameBufferExif);
          FrameBufferExif = NULL; /* Set to NULL after freeing */
        }

        /* Allocate memory for the duplicate frame structure */
        FrameBufferExif = (camera_fb_t*)heap_caps_malloc(sizeof(camera_fb_t), MALLOC_CAP_SPIRAM);

        /* Calculate the total size of the buffer */
        size_t totalSize = PhotoExifData.len + FrameBuffer->len - PhotoExifData.offset;

        /* Allocate memory for the image data */
        FrameBufferExif->buf = (uint8_t*)heap_caps_malloc(totalSize, MALLOC_CAP_SPIRAM);
        if (FrameBufferExif->buf == NULL) {
          log->AddEvent(LogLevel_Error, F("Failed to allocate memory for EXIF buffer"));
          xSemaphoreGive(frameBufferSemaphore);  // Release semaphore before returning
          return false;
        }

        /* copy the EXIF data to the buffer */
        memcpy(FrameBufferExif->buf, PhotoExifData.header, PhotoExifData.len);

        /* copy the image data to the buffer */
        memcpy(FrameBufferExif->buf + PhotoExifData.len, FrameBuffer->buf + PhotoExifData.offset, FrameBuffer->len - PhotoExifData.offset);

        /* Set the length of the buffer */
        FrameBufferExif->len = totalSize;

        *i_buf = *FrameBufferExif;
        ExifStatus = true;
        
      } else {
        /* copy the frame buffer to the buffer */
        *i_buf = *FrameBuffer;
      }

    } else {
      /* copy the frame buffer to the buffer */
      *i_buf = *FrameBuffer;
    }
#else
    *i_buf = *FrameBuffer;
#endif

    /* copy the frame buffer to the duplicate frame buffer. For sending photo to Prusa Connect */
    if (false == StreamSendingPhoto) {
      /* memory allocation release */
      if (FrameBufferDuplicate != NULL) {
        if (FrameBufferDuplicate->buf != NULL) {
          free(FrameBufferDuplicate->buf);
          FrameBufferDuplicate->buf = NULL; /* Set to NULL after freeing */
        }

        free(FrameBufferDuplicate);
        FrameBufferDuplicate = NULL; /* Set to NULL after freeing */
      }
      
      /* Allocate memory for the duplicate frame structure */
      FrameBufferDuplicate = (camera_fb_t*)heap_caps_malloc(sizeof(camera_fb_t), MALLOC_CAP_SPIRAM);

      /* Copy the metadata */
      if (true == ExifStatus) {
        memcpy(FrameBufferDuplicate, FrameBufferExif, sizeof(camera_fb_t));
      } else {
        memcpy(FrameBufferDuplicate, FrameBuffer, sizeof(camera_fb_t));
      }

      /* Allocate memory for the image data */
      if (true == ExifStatus) {
        FrameBufferDuplicate->buf = (uint8_t*)heap_caps_malloc(FrameBufferExif->len, MALLOC_CAP_SPIRAM);
      } else {
        FrameBufferDuplicate->buf = (uint8_t*)heap_caps_malloc(FrameBuffer->len, MALLOC_CAP_SPIRAM);
      }

      /* Check if memory allocation was successful */
      if (!FrameBufferDuplicate->buf) {
        /* Handle error */
        free(FrameBufferDuplicate);
        FrameBufferDuplicate = NULL; /* Set to NULL after freeing */
        Serial.println("Failed to allocate memory for the duplicate frame buffer");
      } else {
        /* Copy the image data */
        if (true == ExifStatus) {
          memcpy(FrameBufferDuplicate->buf, FrameBufferExif->buf, FrameBufferExif->len);
          
        } else {
          memcpy(FrameBufferDuplicate->buf, FrameBuffer->buf, FrameBuffer->len);
        }
      }
    }

    xSemaphoreGive(frameBufferSemaphore);
    return true;
  }

  return false;
}

/**
   @brief Capture Return Frame Buffer
   @param none
   @return none
*/
void Camera::CaptureReturnFrameBuffer() {
  xSemaphoreTake(frameBufferSemaphore, portMAX_DELAY);
  CameraCaptureSuccess = false;
  ReturnFrameBufferToDriver();
  xSemaphoreGive(frameBufferSemaphore);
}

/**
   @brief Return the frame buffer to the camera driver, only when it is held (taken by esp_camera_fb_get() and not returned yet).
          The driver marks a returned buffer as free and writes the next frame into it. When a buffer, which is not held, is returned
          again, the driver overwrites the frame waiting in its queue, and the next esp_camera_fb_get() gets a corrupted frame
          (camera has only one frame buffer). Call with frameBufferSemaphore taken.
   @param none
   @return none
*/
void Camera::ReturnFrameBufferToDriver() {
  if ((true == FrameBufferHeld) && (NULL != FrameBuffer)) {
    esp_camera_fb_return(FrameBuffer);
  }
  FrameBufferHeld = false;
}

/**
   @brief Set Stream Status
   @param bool - true = on, false = off
   @return none
*/
void Camera::SetStreamStatus(bool i_status) {
  xSemaphoreTake(frameBufferSemaphore, portMAX_DELAY);
  StreamOnOff = i_status;
  ReturnFrameBufferToDriver();
  if (true == StreamOnOff) {
    WakeSensorLocked(true);
  } else {
    EnterSensorStandbyLocked();
  }
  xSemaphoreGive(frameBufferSemaphore);
  log->AddEvent(LogLevel_Info, F("Camera video stream: "), String(StreamOnOff));
}

/**
   @brief Get Stream Status
   @param none
   @return bool - true = on, false = off
*/
bool Camera::GetStreamStatus() {
  return StreamOnOff;
}

bool Camera::GetCameraCaptureSuccess() {
  return CameraCaptureSuccess;
}

/**
   @brief Set Frame Size
   @param uint16_t - frame size
   @return none
*/
void Camera::StreamSetFrameSize(uint16_t i_data) {
  StreamAverageSize = (StreamAverageSize + i_data) / 2;
}

/**
   @brief Set average Frame Fps
   @param float - frame fps
   @return none
*/
void Camera::StreamSetFrameFps(float i_data) {
  StreamAverageFps = (StreamAverageFps + i_data) / 2.0;
}

/**
   @brief Get average stream Frame Size
   @param none
   @return uint16_t - frame size
*/
uint16_t Camera::StreamGetFrameAverageSize() {
  return StreamAverageSize;
}

/**
   @brief Get average stream Frame Fps
   @param none
   @return float - frame fps
*/
float Camera::StreamGetFrameAverageFps() {
  return StreamAverageFps;
}

/**
   @brief Clear Frame Data
   @param none
   @return none
*/
void Camera::StreamClearFrameData() {
  StreamAverageFps = 0.0;
  StreamAverageSize = 0;
}

/**
   @brief Set Sending Photo for Stream
   @param bool - sending photo
   @return none
*/
void Camera::StreamSetSendingPhoto(bool i_data) {
  StreamSendingPhoto = i_data;
}

/**
   @brief Get Photo
   @param none
   @return String - photo
*/
String Camera::GetPhoto() {
  Photo = "";
  for (size_t i = 0; i < FrameBuffer->len; i++) {
    Photo += (char)FrameBuffer->buf[i];
  }
  return Photo;
}

/**
   @brief Get Photo Frame Buffer
   @param none
   @return camera_fb_t* - photo frame buffer
*/
camera_fb_t* Camera::GetPhotoFb() {
  return FrameBuffer;
}

/**
   @brief Get Photo Frame Buffer Duplicate
   @param none
   @return camera_fb_t* - photo frame buffer duplicate
*/
camera_fb_t* Camera::GetPhotoFbDuplicate() {
  return FrameBufferDuplicate;
}

/**
   @brief Get Photo Exif Data
   @param none
   @return PhotoExifData_t* - photo exif data
*/
PhotoExifData_t* Camera::GetPhotoExifData() {
  return &PhotoExifData;
}

/**
   @brief Copy Photo
   @param camera_fb_t* - pointer to camera_fb_t
   @return none
*/
void Camera::CopyPhoto(camera_fb_t* i_data) {
  *i_data = *FrameBuffer;
}

/**
   @brief Copy the last photo (EXIF header + JPEG data) to PSRAM under the frame buffer semaphore.
          The copy is sent by the web server, the photo task can capture a new photo during sending
   @param uint8_t ** - pointer to the copy of the photo. The caller releases it with heap_caps_free()
   @param size_t * - length of the copy
   @param uint32_t - maximum waiting for the frame buffer semaphore [ms]
   @return bool - true = copy created
*/
bool Camera::CopyPhoto(uint8_t **o_buf, size_t *o_len, uint32_t i_timeout) {
  *o_buf = NULL;
  *o_len = 0;

  if (pdTRUE != xSemaphoreTake(frameBufferSemaphore, pdMS_TO_TICKS(i_timeout))) {
    return false;
  }

  /* only a held frame buffer (or pinned WebRTC snapshot tee buffer), a returned one is overwritten by the camera driver */
  if ((true == CameraCaptureSuccess) && ((true == FrameBufferHeld) || (FrameBuffer == &WebRtcSnapFb)) && (NULL != FrameBuffer) && (NULL != FrameBuffer->buf) && (FrameBuffer->len > 0)) {
    /* EXIF header replaces the beginning of the JPEG data (up to offset) */
    bool exif = ((NULL != PhotoExifData.header) && (PhotoExifData.offset <= FrameBuffer->len));
    size_t exif_len = (true == exif) ? PhotoExifData.len : 0;
    size_t jpeg_offset = (true == exif) ? PhotoExifData.offset : 0;
    size_t len = exif_len + FrameBuffer->len - jpeg_offset;

    uint8_t *buf = (uint8_t *)heap_caps_malloc(len, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (NULL != buf) {
      if (true == exif) {
        memcpy(buf, PhotoExifData.header, exif_len);
      }
      memcpy(buf + exif_len, FrameBuffer->buf + jpeg_offset, FrameBuffer->len - jpeg_offset);
      *o_buf = buf;
      *o_len = len;
    }
  }

  xSemaphoreGive(frameBufferSemaphore);
  return (NULL != *o_buf);
}

/**
   @brief Copy Photo
   @param String* - pointer to string
   @return none
*/
void Camera::CopyPhoto(String* i_data) {
  Photo = "";
  for (size_t i = 0; i < FrameBuffer->len; i++) {
    Photo += (char)FrameBuffer->buf[i];
  }
  *i_data = Photo;
}

/**
 * @brief Copy photo from frame buffer to string array with range
 * 
 * @param i_data - pointer to string 
 * @param i_from - start index
 * @param i_to - end index
 */
void Camera::CopyPhoto(String* i_data, int i_from, int i_to) {
  *i_data = "";

  for (int i = i_from; i < i_to; i++) {
    *i_data += (char)FrameBuffer->buf[i];
  }
}

/**
 * @brief Copy photo from frame buffer to char array with range
 * 
 * @param i_data - pointer to char array
 * @param i_from - start index
 * @param i_to - end index
 */
void Camera::CopyPhoto(char* i_data, int i_from, int i_to) {
  int length = i_to - i_from;
  memcpy(i_data, FrameBuffer->buf + i_from, length);
  i_data[length + 1] = '\0';
}

/**
 * @brief Get Photo Size
 * 
 * @return int - photo size
 */
int Camera::GetPhotoSize() {
  log->AddEvent(LogLevel_Verbose, F("Photo size: "), String(FrameBuffer->len));
  return (int)FrameBuffer->len;
}

/**
   @brief Set Photo Quality. The camera module is reinitialized by the photo task (ProcessReinitRequest())
   @param uint8_t - photo quality
   @return none
*/
void Camera::SetPhotoQuality(uint8_t i_data) {
  config->SavePhotoQuality(i_data);
  PhotoQuality = i_data;
  ReinitRequest = true;
}

/**
   @brief Set Frame Size. The camera module is reinitialized by the photo task (ProcessReinitRequest())
   @param uint8_t - frame size
   @return none
*/
void Camera::SetFrameSize(uint8_t i_data) {
  config->SaveFrameSize(i_data);
  FrameSize = i_data;
  TFrameSize = TransformFrameSizeDataType(i_data);
  ReinitRequest = true;
}

/**
   @brief Set Brightness
   @param int8_t - brightness
   @return none
*/
void Camera::SetBrightness(int8_t i_data) {
  config->SaveBrightness(i_data);
  brightness = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set Contrast
   @param int8_t - contrast
   @return none
*/
void Camera::SetContrast(int8_t i_data) {
  config->SaveContrast(i_data);
  contrast = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set Saturation
   @param int8_t - saturation
   @return none
*/
void Camera::SetSaturation(int8_t i_data) {
  config->SaveSaturation(i_data);
  saturation = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set automatic white balance
   @param bool - automatic white balance
   @return none
*/
void Camera::SetAwb(bool i_data) {
  config->SaveAwb(i_data);
  awb = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set automatic white balance gain
   @param bool - automatic white balance gain
   @return none
*/
void Camera::SetAwbGain(bool i_data) {
  config->SaveAwbGain(i_data);
  awb_gain = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set automatic white balance mode
   @param uint8_t - automatic white balance mode
   @return none
*/
void Camera::SetAwbMode(uint8_t i_data) {
  config->SaveAwbMode(i_data);
  wb_mode = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set automatic exposure control 2
   @param bool - automatic exposure control 2
   @return none
*/
void Camera::SetAec2(bool i_data) {
  config->SaveAec2(i_data);
  aec2 = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set automatic exposure level
   @param int8_t - automatic exposure level
   @return none
*/
void Camera::SetAeLevel(int8_t i_data) {
  config->SaveAeLevel(i_data);
  ae_level = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set automatic exposition control value
   @param uint16_t - automatic exposure control value
   @return none
*/
void Camera::SetAecValue(uint16_t i_data) {
  config->SaveAecValue(i_data);
  aec_value = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set Gain Ctrl
   @param bool - gain ctrl
   @return none
*/
void Camera::SetGainCtrl(bool i_data) {
  config->SaveGainCtrl(i_data);
  gain_ctrl = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set automatic gain control gain
   @param uint8_t - automatic gain control gain
   @return none
*/
void Camera::SetAgcGain(uint8_t i_data) {
  config->SaveAgcGain(i_data);
  agc_gain = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set bad pixel correction
   @param bool - bad pixel correction
   @return none
*/
void Camera::SetBpc(bool i_data) {
  config->SaveBpc(i_data);
  bpc = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set white pixel correction
   @param bool - white pixel correction
   @return none
*/
void Camera::SetWpc(bool i_data) {
  config->SaveWpc(i_data);
  wpc = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set Raw Gama
   @param bool - raw gama
   @return none
*/
void Camera::SetRawGama(bool i_data) {
  config->SaveRawGama(i_data);
  raw_gama = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set horizontal Mirror
   @param bool - horizontal mirror
   @return none
*/
void Camera::SetHMirror(bool i_data) {
  config->SaveHmirror(i_data);
  hmirror = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set V Flip
   @param bool - vflip
   @return none
*/
void Camera::SetVFlip(bool i_data) {
  config->SaveVflip(i_data);
  vflip = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set Lens correction
   @param bool - lens correction
   @return none
*/
void Camera::SetLensC(bool i_data) {
  config->SaveLensCorrect(i_data);
  lensc = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set Exposure Ctrl
   @param bool - exposure ctrl
   @return none
*/
void Camera::SetExposureCtrl(bool i_data) {
  config->SaveExposureCtrl(i_data);
  exposure_ctrl = i_data;
  ApplyCameraCfg();
}

/**
   @brief Set Camera Flash Enable
   @param bool - flash enable/disable
   @return none
*/
void Camera::SetCameraFlashEnable(bool i_data) {
  config->SaveCameraFlashEnable(i_data);
  CameraFlashEnable = i_data;
}

/**
   @brief Set Camera Flash Time
   @param uint16_t - flash time
   @return none
*/
void Camera::SetCameraFlashTime(uint16_t i_data) {
  config->SaveCameraFlashTime(i_data);
  CameraFlashTime = i_data;
}

void Camera::SetCameraImageRotation(uint8_t i_data) {
  config->SaveCameraImageExifRotation(i_data);
  imageExifRotation = i_data;
}

/**
   @brief Get Photo Quality
   @param none
   @return uint8_t - photo quality
*/
uint8_t Camera::GetPhotoQuality() {
  return PhotoQuality;
}

/**
   @brief Get Frame Size
   @param none
   @return uint8_t - frame size
*/
uint8_t Camera::GetFrameSize() {
  return FrameSize;
}

/**
   @brief Get frame sizes supported by the sensor
   @param none
   @return uint16_t - bit mask, bit = frame size value from the web (0 - 320x240, ..., 8 - 1920x1080)
*/
uint16_t Camera::GetFrameSizeSupported() {
  return FrameSizeSupported;
}

/**
   @brief Get support of all camera settings by the sensor. MEGA_CCM supports only some of them (ApplyCameraCfg())
   @param none
   @return bool - true = all settings supported
*/
bool Camera::GetFullCfgSupported() {
  return !MegaCcmSensor;
}

/**
 * @brief transform framesize_t to uint16_t width
 * 
    FRAMESIZE_QVGA (320 x 240)
    FRAMESIZE_CIF (352 x 288)
    FRAMESIZE_VGA (640 x 480)
    FRAMESIZE_SVGA (800 x 600)
    FRAMESIZE_XGA (1024 x 768)
    FRAMESIZE_SXGA (1280 x 1024)
    FRAMESIZE_UXGA (1600 x 1200)
    FRAMESIZE_HD (1280 x 720)
    FRAMESIZE_FHD (1920 x 1080)
 * 
 * @return uint16_t 
 */
uint16_t Camera::GetFrameSizeWidth() {
  uint16_t ret = 0;

  switch (FrameSize) {
    case 0:
      ret = 320;
      break;
    case 1:
      ret = 352;
      break;
    case 2:
      ret = 640;
      break;
    case 3:
      ret = 800;
      break;
    case 4:
      ret = 1024;
      break;
    case 5:
      ret = 1280;
      break;
    case 6:
      ret = 1600;
      break;
    case 7:
      ret = 1280;
      break;
    case 8:
      ret = 1920;
      break;
    default:
      ret = 320;
      break;
  }

  return ret;
}

/**
 * @brief transform framesize_t to uint16_t height
 * 
    FRAMESIZE_QVGA (320 x 240)
    FRAMESIZE_CIF (352 x 288)
    FRAMESIZE_VGA (640 x 480)
    FRAMESIZE_SVGA (800 x 600)
    FRAMESIZE_XGA (1024 x 768)
    FRAMESIZE_SXGA (1280 x 1024)
    FRAMESIZE_UXGA (1600 x 1200)
    FRAMESIZE_HD (1280 x 720)
    FRAMESIZE_FHD (1920 x 1080)
 * 
 * @return uint16_t 
 */
uint16_t Camera::GetFrameSizeHeight() {
  uint16_t ret = 0;
  switch (FrameSize) {
    case 0:
      ret = 240;
      break;
    case 1:
      ret = 288;
      break;
    case 2:
      ret = 480;
      break;
    case 3:
      ret = 600;
      break;
    case 4:
      ret = 768;
      break;
    case 5:
      ret = 1024;
      break;
    case 6:
      ret = 1200;
      break;
    case 7:
      ret = 720;
      break;
    case 8:
      ret = 1080;
      break;
    default:
      ret = 240;
      break;
  }

  return ret;
}

/**
   @brief Get Brightness
   @param none
   @return int8_t - brightness
*/
int8_t Camera::GetBrightness() {
  return brightness;
}

/**
   @brief Get Contrast
   @param none
   @return int8_t - contrast
*/
int8_t Camera::GetContrast() {
  return contrast;
}

/**
   @brief Get Saturation
   @param none
   @return int8_t - saturation
*/
int8_t Camera::GetSaturation() {
  return saturation;
}

/**
   @brief Get Auto white balance status
   @param none
   @return bool - Auto white balance status
*/
bool Camera::GetAwb() {
  return awb;
}

/**
   @brief Get Auto white balance gain status
   @param none
   @return bool -  Auto white balance gain status
*/
bool Camera::GetAwbGain() {
  return awb_gain;
}

/**
   @brief Get Auto white balance mode
   @param none
   @return uint8_t - Auto white balance mode
*/
uint8_t Camera::GetAwbMode() {
  return wb_mode;
}

/**
   @brief Get automatic exposure control 2 status
   @param none
   @return bool - Automatic exposure control 2 status
*/
bool Camera::GetAec2() {
  return aec2;
}

/**
   @brief Get automatic exposure level
   @param none
   @return int8_t - Automatic exposure level
*/
int8_t Camera::GetAeLevel() {
  return ae_level;
}

/**
   @brief Get automatic exposure control value
   @param none
   @return uint16_t - Automatic exposure control value
*/
uint16_t Camera::GetAecValue() {
  return aec_value;
}

/**
   @brief Get Gain Ctrl status
   @param none
   @return bool - Gain control status
*/
bool Camera::GetGainCtrl() {
  return gain_ctrl;
}

/**
   @brief Get Agc Gaint
   @param none
   @return uint8_t - agc gain
*/
uint8_t Camera::GetAgcGaint() {
  return agc_gain;
}

/**
   @brief Get Bpc
   @param none
   @return bool - bpc status
*/
bool Camera::GetBpc() {
  return bpc;
}

/**
   @brief Get Wpc
   @param none
   @return bool - wpc status
*/
bool Camera::GetWpc() {
  return wpc;
}

/**
   @brief Get Raw Gama value
   @param none
   @return bool - raw gamma value
*/
bool Camera::GetRawGama() {
  return raw_gama;
}

/**
   @brief Get horizontal Mirror status
   @param none
   @return bool - horizontal mirror status
*/
bool Camera::GetHMirror() {
  return hmirror;
}

/**
   @brief Get vertical Flip status
   @param none
   @return bool - vertical flip status
*/
bool Camera::GetVFlip() {
  return vflip;
}

/**
   @brief Get Lens correction status
   @param none
   @return bool - lens correction status
*/
bool Camera::GetLensC() {
  return lensc;
}

/**
   @brief Get exposure control status
   @param none
   @return bool - exposure control status
*/
bool Camera::GetExposureCtrl() {
  return exposure_ctrl;
}

/**
   @brief Get Camera Flash Enable status
   @param none
   @return bool - camera flash enable status
*/
bool Camera::GetCameraFlashEnable() {
  return CameraFlashEnable;
}

/**
 * @brief Get camera flash time
 * @param none
 * @return uint16_t - camera flash time
 */
uint16_t Camera::GetCameraFlashTime() {
  return CameraFlashTime;
}

uint8_t Camera::GetCameraImageRotation() {
  return imageExifRotation;
}

bool Camera::StartWebRtcYuv(uint16_t width, uint16_t height) {
  (void)width;
  (void)height;
  xSemaphoreTake(frameBufferSemaphore, portMAX_DELAY);
  CameraCaptureSuccess = false;
  ReturnFrameBufferToDriver();
  WakeSensorLocked(false);
  esp_camera_deinit();
  FrameBufferHeld = false;
  SensorStandby = false;
  delay(50);

  camera_config_t yuv_cfg = CameraConfig;
  yuv_cfg.xclk_freq_hz = 20000000;
  yuv_cfg.pixel_format = PIXFORMAT_YUV422;
  yuv_cfg.frame_size = FRAMESIZE_VGA;  // 640x480
  yuv_cfg.fb_count = 3;                // Triple-buffered GDMA in 8MB PSRAM for zero dropped VSYNCs
  yuv_cfg.grab_mode = CAMERA_GRAB_LATEST;
  yuv_cfg.fb_location = CAMERA_FB_IN_PSRAM;
  yuv_cfg.jpeg_buffer_size = 0;

  esp_err_t err = esp_camera_init(&yuv_cfg);
  for (uint8_t i = 1; err != ESP_OK && i < CAMERA_INIT_ATTEMPTS; i++) {
    delay(CAMERA_INIT_RETRY_DELAY);
    err = esp_camera_init(&yuv_cfg);
  }
  if (err != ESP_OK) {
    log->AddEvent(LogLevel_Error, F("WebRTC YUV422 camera init failed: "), String(err, HEX));
    InitCameraModule();
    ApplyCameraCfg();
    WebRtcYuvMode = false;
    xSemaphoreGive(frameBufferSemaphore);
    return false;
  }

  ApplyCameraCfg();
  sensor_t *s = esp_camera_sensor_get();
  if (s && s->id.PID == OV3660_PID) {
    if (s->set_reg) {
      s->set_reg(s, 0x3A18, 0x03, 0x00);
      s->set_reg(s, 0x3A19, 0xFF, 0x7F);  // 15.5x pure analog gain cap (zero digital gain)
    }
    if (s->set_pll) {
      // Override esp32-camera's legacy 4.44-fps classic-ESP32 YUV422 PLL throttle:
      // 20 MHz XCLK -> VCO=300 MHz, PLLCLK=120 MHz, SYSCLK=30 MHz (~16.7 fps), PCLK=20 MHz (glitch-free DVP)
      s->set_pll(s, 0, 15, 1, 0, 0, 3, 1, 3);
    }
  }
  WebRtcYuvMode = true;
  xSemaphoreGive(frameBufferSemaphore);
  return true;
}

bool Camera::StartWebRtcJpeg(framesize_t fs, uint8_t jpeg_quality, uint32_t xclk_hz) {
  xSemaphoreTake(frameBufferSemaphore, portMAX_DELAY);
  CameraCaptureSuccess = false;
  ReturnFrameBufferToDriver();
  WakeSensorLocked(false);
  esp_camera_deinit();
  FrameBufferHeld = false;
  SensorStandby = false;
  delay(50);

  camera_config_t jpg_cfg = CameraConfig;
  jpg_cfg.xclk_freq_hz = (int)((xclk_hz >= 10000000UL && xclk_hz <= 27000000UL) ? xclk_hz : 20000000UL);
  jpg_cfg.pixel_format = PIXFORMAT_JPEG;
  jpg_cfg.frame_size = fs;
  jpg_cfg.jpeg_quality = jpeg_quality;
  jpg_cfg.fb_count = 3;
  jpg_cfg.grab_mode = CAMERA_GRAB_LATEST;
  jpg_cfg.fb_location = CAMERA_FB_IN_PSRAM;
  if (true == MegaCcmSensor) {
    jpg_cfg.jpeg_buffer_size = resolution[fs].width * resolution[fs].height;
  }

  esp_err_t err = esp_camera_init(&jpg_cfg);
  for (uint8_t i = 1; err != ESP_OK && i < CAMERA_INIT_ATTEMPTS; i++) {
    delay(CAMERA_INIT_RETRY_DELAY);
    err = esp_camera_init(&jpg_cfg);
  }
  if (err != ESP_OK) {
    log->AddEvent(LogLevel_Error, F("WebRTC JPEG camera init failed: "), String(err, HEX));
    InitCameraModule();
    ApplyCameraCfg();
    WebRtcYuvMode = false;
    xSemaphoreGive(frameBufferSemaphore);
    return false;
  }

  if (true == MegaCcmSensor) {
    framesize_t saved_fs = TFrameSize;
    TFrameSize = fs;
    MegaCcmSetup();
    TFrameSize = saved_fs;
  }
  ApplyCameraCfg();
  sensor_t *s = esp_camera_sensor_get();
  if (s && s->id.PID == OV3660_PID) {
    // Note: do NOT force set_aec2(1) here — on OV3660, 0x3A00[2] enables night-mode dummy-line insertion (dropping 21.77 fps -> 8.77 fps)!
    if (s->set_reg) {
      s->set_reg(s, 0x3A18, 0x03, 0x00);
      s->set_reg(s, 0x3A19, 0xFF, 0x7F);  // 15.5x pure analog gain cap (zero digital gain snow on warm sensor)
    }
    // For 16:9 HD/FHD (1092 active rows, default VTS=1322 with 230 blanking lines), trim VTS to 1124 (0x0464)
    // for +18% faster readout (~21.2-21.7 fps max in lit scenes) while keeping stock rock-solid JPEG PLL:
    if ((fs == FRAMESIZE_HD || fs == FRAMESIZE_FHD) && s->set_reg) {
      s->set_reg(s, 0x380E, 0xFF, 0x04);
      s->set_reg(s, 0x380F, 0xFF, 0x64);
    }
  }
  WebRtcYuvMode = true;
  xSemaphoreGive(frameBufferSemaphore);
  return true;
}

uint8_t Camera::UpdateWebRtcAdaptiveJpegQuality(bool is_fhd, uint8_t *io_cur_jq) {
  sensor_t *s = esp_camera_sensor_get();
  if (!s || s->id.PID != OV3660_PID || !s->get_reg) {
    return 16;
  }
  int hi = s->get_reg(s, 0x350A, 0x03);
  int raw = s->get_reg(s, 0x350B, 0xFF);
  if (raw < 0) return 16;

  // OV3660 10-bit gain (0x350A[1:0]:0x350B[7:0]): 6 thermometer 2x steps + 4-bit fine (1 + fine/16) -> 16 = 1.0x gain
  uint32_t mult = 1U;
  if (raw & 0x10) mult <<= 1;
  if (raw & 0x20) mult <<= 1;
  if (raw & 0x40) mult <<= 1;
  if (raw & 0x80) mult <<= 1;
  if (hi > 0 && (hi & 0x01)) mult <<= 1;
  if (hi > 0 && (hi & 0x02)) mult <<= 1;
  uint32_t gain_x16 = mult * (16U + (uint32_t)(raw & 0x0F));

  uint8_t target_jq;
  if (gain_x16 <= 32U) {
    target_jq = is_fhd ? 14 : 10;  // Bright LED / daylight (<= 2.0x gain): near-lossless 8x8 JPEG DCT blocks
  } else if (gain_x16 <= 72U) {
    target_jq = is_fhd ? 16 : 11;  // Well-lit indoor (<= 4.5x gain)
  } else if (gain_x16 <= 144U) {
    target_jq = is_fhd ? 18 : 13;  // Moderate indoor (<= 9.0x gain)
  } else {
    target_jq = is_fhd ? 20 : 14;  // Dim / shadow (> 9.0x gain): ~2x finer DCT detail within ~2-2.5 fps budget
  }

  if (io_cur_jq && *io_cur_jq != target_jq && s->set_quality) {
    s->set_quality(s, target_jq);
    *io_cur_jq = target_jq;
  }
  return (uint8_t)(gain_x16 > 255U ? 255U : gain_x16);
}

void Camera::StopWebRtcYuv() {
  xSemaphoreTake(frameBufferSemaphore, portMAX_DELAY);
  if (true == WebRtcYuvMode) {
    WebRtcYuvMode = false;
    SensorStandby = false;
    WebRtcSnapLatestIdx = -1;
    ReinitRequest = false;
    esp_camera_deinit();
    FrameBufferHeld = false;
    delay(50);
    InitCameraModule();
    ApplyCameraCfg();
    CaptureRequest = true;
  }
  xSemaphoreGive(frameBufferSemaphore);
}

void Camera::EnterSensorStandbyLocked() {
  if (SensorStandby || WebRtcYuvMode || StreamOnOff) return;
  if (KeepAwakeUntilMs != 0 && (int32_t)(millis() - KeepAwakeUntilMs) < 0) return;
  sensor_t *s = esp_camera_sensor_get();
  if (s && s->id.PID == OV3660_PID && s->set_reg) {
    s->set_reg(s, 0x3008, 0x40, 0x40);  // OV3660 software power-down (<3 mW, preserves all SCCB registers)
    SensorStandby = true;
  }
}

void Camera::WakeSensorLocked(bool settle_ae) {
  if (!SensorStandby) return;
  sensor_t *s = esp_camera_sensor_get();
  if (s && s->id.PID == OV3660_PID && s->set_reg) {
    s->set_reg(s, 0x3008, 0x40, 0x00);
  }
  SensorStandby = false;
  if (settle_ae) {
    delay(60);
    if (!FrameBufferHeld) {
      // With fb_count=1, cam_hal stops DMA once the single buffer fills; cycle 2 frames so BLC/AEC/AWB settle across live VSYNCs
      for (int i = 0; i < 2; i++) {
        camera_fb_t *stale = esp_camera_fb_get();
        if (stale) esp_camera_fb_return(stale);
        delay(35);
      }
    } else {
      delay(120);
    }
  } else {
    delay(20);
  }
}

void Camera::CheckIdleStandby() {
  if (SensorStandby || WebRtcYuvMode || StreamOnOff || PhotoSending || CaptureRequest || ReinitRequest) return;
  if (KeepAwakeUntilMs != 0 && (int32_t)(millis() - KeepAwakeUntilMs) < 0) return;
  if (FocusHoldCleared) {
    FocusHoldCleared = false;
    CaptureRequest = true;  // Capture 1 fresh held /saved-photo.jpg and then sleep immediately
    return;
  }
  if (xSemaphoreTake(frameBufferSemaphore, pdMS_TO_TICKS(40)) == pdTRUE) {
    EnterSensorStandbyLocked();
    xSemaphoreGive(frameBufferSemaphore);
  }
}

bool Camera::CaptureFocusFrame(uint8_t **o_buf, size_t *o_len, uint8_t *o_gx16) {
  *o_buf = NULL;
  *o_len = 0;
  if (o_gx16) *o_gx16 = 16;
  if (WebRtcYuvMode || StreamOnOff || PhotoSending) return false;
  if (xSemaphoreTake(frameBufferSemaphore, pdMS_TO_TICKS(300)) != pdTRUE) return false;
  if (WebRtcYuvMode || StreamOnOff || PhotoSending) {
    xSemaphoreGive(frameBufferSemaphore);
    return false;
  }

  KeepAwakeUntilMs = millis() + 5000UL;
  CameraCaptureSuccess = false;
  FocusHoldCleared = true;
  ReturnFrameBufferToDriver();

  if (SensorStandby) {
    WakeSensorLocked(true);
  } else {
    camera_fb_t *stale = esp_camera_fb_get();
    if (stale) esp_camera_fb_return(stale);
  }

  camera_fb_t *fb = esp_camera_fb_get();
  if (fb && fb->buf && fb->len > 128 && fb->buf[0] == 0xFF && fb->buf[1] == 0xD8) {
    uint8_t *copy = (uint8_t *)heap_caps_malloc(fb->len, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (copy) {
      memcpy(copy, fb->buf, fb->len);
      *o_buf = copy;
      *o_len = fb->len;
    }
  }
  if (fb) {
    esp_camera_fb_return(fb);
  }
  if (o_gx16) {
    *o_gx16 = UpdateWebRtcAdaptiveJpegQuality(false, NULL);
  }
  xSemaphoreGive(frameBufferSemaphore);
  return (*o_buf != NULL);
}

void Camera::UpdateWebRtcSnapshot(const uint8_t *jpg, size_t len, uint16_t w, uint16_t h) {
  if (!jpg || len <= 128 || len > WEBRTC_SNAP_BUF_CAP || PhotoSending) return;
  if (xSemaphoreTake(frameBufferSemaphore, pdMS_TO_TICKS(5)) != pdTRUE) return;
  if (!PhotoSending) {
    int write_idx = (WebRtcSnapPinnedIdx == 0) ? 1 : ((WebRtcSnapPinnedIdx == 1) ? 0 : ((WebRtcSnapLatestIdx == 0) ? 1 : 0));
    if (!WebRtcSnapBuf[write_idx]) {
      WebRtcSnapBuf[write_idx] = (uint8_t *)heap_caps_malloc(WEBRTC_SNAP_BUF_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    if (WebRtcSnapBuf[write_idx]) {
      memcpy(WebRtcSnapBuf[write_idx], jpg, len);
      WebRtcSnapLen[write_idx] = len;
      WebRtcSnapW[write_idx] = w;
      WebRtcSnapH[write_idx] = h;
      WebRtcSnapLatestIdx = (int8_t)write_idx;
    }
  }
  xSemaphoreGive(frameBufferSemaphore);
}

void Camera::SetVideoQualityTier(uint8_t tier) {
  if (tier < 1 || tier > 3) return;
  if (VideoQualityTier != tier || EEPROM.read(EEPROM_ADDR_VIDEO_QUALITY_START) != tier) {
    VideoQualityTier = tier;
    EEPROM.write(EEPROM_ADDR_VIDEO_QUALITY_START, tier);
    EEPROM.commit();
    log->AddEvent(LogLevel_Info, F("Set WebRTC video quality tier: "), String(tier));
  }
}

uint8_t Camera::GetVideoQualityTier() {
  return (VideoQualityTier >= 1 && VideoQualityTier <= 3) ? VideoQualityTier : 2;
}

uint8_t Camera::GetWebRtcFrameSize(uint8_t override_tier) {
  uint8_t tier = (override_tier >= 1 && override_tier <= 3) ? override_tier : GetVideoQualityTier();
  if (tier == 1) return 2;  // 640x480 VGA (SD)
  if (tier == 2 && (FrameSizeSupported & (1U << 7))) return 7;  // 1280x720 HD
  if (tier == 3 && (FrameSizeSupported & (1U << 8))) return 8;  // 1920x1080 FHD
  if (FrameSizeSupported & (1U << 8)) return 8;
  if (FrameSizeSupported & (1U << 6)) return 6;
  if (FrameSizeSupported & (1U << 7)) return 7;
  return 2;
}

void Camera::GetFrameSizeDimensions(uint8_t fs, uint16_t *out_w, uint16_t *out_h) {
  framesize_t tfs = TransformFrameSizeDataType(fs);
  if (out_w) *out_w = resolution[tfs].width;
  if (out_h) *out_h = resolution[tfs].height;
}

camera_fb_t *Camera::GrabWebRtcYuvFrame() {
  if (false == WebRtcYuvMode) return NULL;
  camera_fb_t *fb = NULL;
  if (xSemaphoreTake(frameBufferSemaphore, pdMS_TO_TICKS(100))) {
    if (true == WebRtcYuvMode) {
      fb = esp_camera_fb_get();
    }
    xSemaphoreGive(frameBufferSemaphore);
  }
  return fb;
}

void Camera::ReturnWebRtcYuvFrame(camera_fb_t *fb) {
  if (!fb) return;
  if (xSemaphoreTake(frameBufferSemaphore, pdMS_TO_TICKS(100))) {
    esp_camera_fb_return(fb);
    xSemaphoreGive(frameBufferSemaphore);
  }
}

/* EOF */