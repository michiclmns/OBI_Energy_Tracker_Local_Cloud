// Caps the WiFi driver's dynamic buffers on the stock OBI gateway (ESP32-C3).
//
// Arduino-ESP32 2.x initialises WiFi with 32 dynamic RX and 32 dynamic TX buffers (~1.6 KB each). With
// the Bluetooth proxy running the C3 has ~35 KB free, so a burst of incoming packets (broadcast or
// multicast floods on the LAN) can take all of it in a few milliseconds: observed on a live gateway as
// minimum free heap 3-4 KB, "ALLOC FAILED 2312 B in wifi", dropped TCP sessions and, before the TLS
// guard, a dead network. With fewer buffers the driver drops the excess packets instead (TCP resends
// them) and the rest of the firmware keeps its memory.
//
// Arduino gives no hook into that config, so esp_wifi_init is wrapped at link time
// (-Wl,--wrap=esp_wifi_init in platformio.ini); only builds that set OBI_WIFI_RX_LIMIT compile this.
#ifdef OBI_WIFI_RX_LIMIT
#include <esp_wifi.h>

#ifndef OBI_WIFI_DYNAMIC_RX
#define OBI_WIFI_DYNAMIC_RX 6    // up to 2312 B each (largest 802.11 frame): ~14 KB worst case
#endif
#ifndef OBI_WIFI_DYNAMIC_TX
#define OBI_WIFI_DYNAMIC_TX 8
#endif

extern "C" esp_err_t __real_esp_wifi_init(const wifi_init_config_t *config);

extern "C" esp_err_t __wrap_esp_wifi_init(const wifi_init_config_t *config) {
  wifi_init_config_t cfg = *config;
  if (cfg.dynamic_rx_buf_num > OBI_WIFI_DYNAMIC_RX) cfg.dynamic_rx_buf_num = OBI_WIFI_DYNAMIC_RX;
  if (cfg.dynamic_tx_buf_num > OBI_WIFI_DYNAMIC_TX) cfg.dynamic_tx_buf_num = OBI_WIFI_DYNAMIC_TX;
  if (cfg.rx_ba_win > cfg.dynamic_rx_buf_num / 2) cfg.rx_ba_win = cfg.dynamic_rx_buf_num / 2;
  return __real_esp_wifi_init(&cfg);
}
#endif
