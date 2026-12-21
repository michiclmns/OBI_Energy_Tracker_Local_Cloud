// ble_proxy.h — Home Assistant Bluetooth proxy (ESPHome native API on TCP 6053).
// ----------------------------------------------------------------------------------------------------
// Three modes, stored in NVS ("obiproxy"/"mode"), set from Settings → Home Assistant:
//   0  off (default)  -- no Bluetooth scanning, no port 6053
//   1  passive        -- forwards every BLE advertisement it hears; Home Assistant uses them for its
//                        Bluetooth integrations (BTHome/Xiaomi/Govee thermometers, presence, ...)
//   2  active (exp.)  -- passive + active scanning (scan responses) + GATT connections on Home
//                        Assistant's behalf (e.g. SwitchBot, locks, plant sensors), up to
//                        CONFIG_BT_NIMBLE_MAX_CONNECTIONS at a time
// Home Assistant finds it through mDNS (_esphomelib._tcp) or by adding the ESPHome integration with the
// gateway's IP and port 6053. The API is plaintext (no encryption key), like an ESPHome node without
// `api: encryption:` -- it only ever carries what the radio hears anyway, and it cannot change settings.
//
// The protocol itself lives in esphome_api.{h,cpp} (portable, tested natively against aioesphomeapi);
// this module owns the radio, the TCP server task and the settings route. Needs OBI_BTHOME (NimBLE).
#pragma once
#include <stdint.h>

class WebServer;

#if defined(OBI_BLE_PROXY)
#if !defined(OBI_BTHOME)
#error "OBI_BLE_PROXY needs the NimBLE stack that OBI_BTHOME links in"
#endif
void ble_proxy_init(WebServer *server);   // load the mode, bring Bluetooth up if needed; before bthome_init()
bool ble_proxy_needs_ble();               // a mode other than off is stored -- keep Bluetooth's RAM
void ble_proxy_web_service(bool wifiUp);  // mDNS upkeep; call about once a second from the web task
void ble_proxy_web_heartbeat();           // every web-task loop: lets the guard timer see the task is alive
void ble_proxy_status();                  // GET  /api/bleproxy
void ble_proxy_configure();               // POST /api/bleproxy  mode=0|1|2
void ble_proxy_log();                     // GET  /api/bleproxy/log  (text; survives crashes)
void ble_proxy_reset();                   // factory reset: back to off
// Firmware update: close port 6053, drop Home Assistant, stop scanning and GATT links, so their buffers
// are free before the flash write starts (blocks until the proxy task has done it, at most ~1 s).
// pause(false) after a failed update brings everything back; a successful one reboots anyway.
void ble_proxy_pause(bool paused);
#else
inline void ble_proxy_init(WebServer *) {}
inline bool ble_proxy_needs_ble() { return false; }
inline void ble_proxy_web_service(bool) {}
inline void ble_proxy_web_heartbeat() {}
inline void ble_proxy_reset() {}
inline void ble_proxy_pause(bool) {}
#endif
