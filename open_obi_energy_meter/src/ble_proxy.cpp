// ble_proxy.cpp — see include/ble_proxy.h.
//
// Threads:
//   NimBLE host task  -- scan results and GAP events; only copies data into the ring / event queue
//   "bleproxy" task   -- owns every Session, the TCP server, the scanner state and all GATT operations
//   web task          -- /api/bleproxy and the mDNS record; only reads counters and sets the mode
// Priority 2: above the web task (1), far below LoRa (20), so a reader's OTA window is never at risk.
#if defined(OBI_BLE_PROXY)

#include "ble_proxy.h"
#include "bthome_ble.h"
#include "ecotracker.h"
#include "esphome_api.h"
#include "fw_version.h"
#include "gateway_web.h"

#include <Arduino.h>
#include <ESPmDNS.h>
#include <NimBLEDevice.h>
#include <Preferences.h>
#include <WebServer.h>
#include <WiFi.h>
#include <esp_attr.h>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <esp_mac.h>
#include <esp_system.h>
#include <stdarg.h>
#include <mdns.h>

#include "nimble/nimble/host/include/host/ble_att.h"
#include "nimble/nimble/host/include/host/ble_gap.h"
#include "nimble/nimble/host/include/host/ble_gatt.h"
#include "nimble/nimble/host/include/host/ble_hs.h"
#include "nimble/nimble/host/include/host/ble_hs_mbuf.h"
#include "nimble/porting/nimble/include/os/os_mbuf.h"

#include <memory>

// Active mode needs NimBLE's central role (GATT client). A build that leaves the role out
// (CONFIG_BT_NIMBLE_ROLE_CENTRAL_DISABLED, e.g. to save ~65 KB of flash) offers passive only.
#if CONFIG_BT_NIMBLE_ROLE_CENTRAL
#define OBI_PROXY_ACTIVE 1
#else
#define OBI_PROXY_ACTIVE 0
#endif

using namespace esphome_api;

namespace {

constexpr uint16_t API_PORT = 6053;
constexpr int MAX_CLIENTS = 2;                       // Home Assistant + one CLI/debug client
constexpr int RING = 24;                             // advertisements buffered between flushes (none dropped
                                                     // at 10 % listening time on the live gateway)
constexpr uint32_t FLUSH_MS = 100;
constexpr uint32_t CLIENT_SILENCE_MS = 150000;       // HA pings every 60 s; 2.5 missed pings = gone
constexpr size_t OUT_LIMIT = 4 * 1024;               // a client this far behind gets no more adverts
constexpr size_t OUT_HARD_LIMIT = 12 * 1024;         // ... and this far behind it is dropped: replies and
                                                     // notifications are never discarded one by one, so a
                                                     // stalled socket would otherwise eat the whole heap
constexpr uint32_t MIN_HEAP_FOR_ADVERTS = 24000;     // below this, advertisements are dropped, not queued
constexpr uint32_t GATT_TIMEOUT_MS = 10000;
constexpr uint32_t CONNECT_TIMEOUT_MS = 20000;
constexpr uint32_t MIN_HEAP_FOR_CONNECT = 28000;     // one GATT connection + discovery, measured with margin
#if !OBI_PROXY_ACTIVE
constexpr int MAX_CONN = 0;
#elif defined(CONFIG_BT_NIMBLE_MAX_CONNECTIONS)
constexpr int MAX_CONN = CONFIG_BT_NIMBLE_MAX_CONNECTIONS;
#else
constexpr int MAX_CONN = 3;
#endif

// ------------------------------------------------------------------------------------------- state
volatile uint8_t g_mode = 0;                         // configured mode (0 off, 1 passive, 2 active)
// Share of the time the radio listens (NVS "obiproxy"/"duty"). The C3 has one 2.4 GHz radio for WiFi and
// Bluetooth; the coexistence scheduler hands it to WiFi whenever WiFi needs it, so a longer window costs
// WiFi throughput, not WiFi connectivity. Short windows miss most packets of devices that advertise
// rarely -- Home Assistant then sees them seldom and with stale, mostly weak readings.
struct ScanTiming { uint16_t windowMs, intervalMs; };
constexpr ScanTiming SCAN_TIMING[3] = {
  {30, 320},       // 0  ~9 %:  ESPHome's tracker default, leaves the radio to WiFi -- default here
  {160, 320},      // 1  50 %:  ~5x the advertisements -> ~5x the short-lived NimBLE allocations;
                   //           on the C3 this was followed by heap starvation within minutes to an hour
  {1100, 1100},    // 2  100 %: what ESPHome's ready-made Bluetooth proxy firmware uses
};
volatile uint8_t g_duty = 0;
volatile bool g_paused = false, g_pauseDone = false;   // firmware update in progress, see ble_proxy_pause()

// ---- event log that survives a crash ------------------------------------------------------------------
// The sealed C3 has no reachable serial console, so "did it crash, and doing what?" needs its own record.
// RTC_NOINIT memory keeps its content through a panic, watchdog or software reset (not a power cut), so
// after an unexpected reboot /api/bleproxy/log still shows the last events of the previous run, next to
// the reason the chip gives for that reboot.
struct LogEntry { uint32_t boot, ms, heap, low; char text[44]; };
struct ProxyLog {
  uint32_t magic, boot;
  uint16_t head, count;
  LogEntry e[24];
};
RTC_NOINIT_ATTR ProxyLog g_log;
constexpr uint32_t LOG_MAGIC = 0x0B1B7E58;
// Lowest free heap since the previous log line, sampled every 5 ms: shows in which step a short dip
// happens (connect, discovery, disconnect ...) -- the IDF minimum only says that one happened.
volatile uint32_t g_winLow = UINT32_MAX;
esp_timer_handle_t g_sampler = nullptr;
void heapSample(void *) { uint32_t h = esp_get_free_heap_size(); if (h < g_winLow) g_winLow = h; }
portMUX_TYPE g_logMux = portMUX_INITIALIZER_UNLOCKED;

void plog(const char *fmt, ...) {
  LogEntry e;
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(e.text, sizeof e.text, fmt, ap);
  va_end(ap);
  e.ms = millis(); e.heap = ESP.getFreeHeap(); e.low = g_winLow; g_winLow = UINT32_MAX;
  if (e.low > e.heap) e.low = e.heap;
  portENTER_CRITICAL(&g_logMux);
  if (g_log.magic == LOG_MAGIC) {
    e.boot = g_log.boot;
    g_log.e[g_log.head] = e;
    g_log.head = (g_log.head + 1) % (sizeof g_log.e / sizeof g_log.e[0]);
    if (g_log.count < sizeof g_log.e / sizeof g_log.e[0]) ++g_log.count;
  }
  portEXIT_CRITICAL(&g_logMux);
}

// ---- self-healing --------------------------------------------------------------------------------------
// A gateway that drops off WiFi and never comes back (observed: >6 min, no ping, no reboot) cannot be
// diagnosed or used. Panics and stuck tasks already reboot via the IDF watchdogs; these two cover the
// quiet failures they do not see. Both run on the proxy task, independent of the web task that normally
// does the WiFi retries, and both leave a line in the log before restarting.
// Failed allocations, recorded by the IDF hook (any task, any size) and logged later by the proxy task --
// the hook itself only stores numbers, it runs inside the allocator's failure path.
volatile uint32_t g_allocFails = 0, g_allocFailSize = 0;
char g_allocFailTask[16] = "";
void onAllocFailed(size_t size, uint32_t caps, const char *) {
  ++g_allocFails;
  g_allocFailSize = size;
  const char *n = pcTaskGetName(nullptr);
  strncpy(g_allocFailTask, n ? n : "?", sizeof g_allocFailTask - 1);
}

constexpr uint32_t WIFI_DOWN_RESTART_MS = 5UL * 60 * 1000;
constexpr uint32_t LOW_HEAP_BYTES = 10000;
constexpr uint32_t LOW_HEAP_RESTART_MS = 30UL * 1000;
constexpr uint32_t PROXY_STALL_MS = 2UL * 60 * 1000;   // its longest legit block: a 10 s GATT op / socket write
constexpr uint32_t WEB_STALL_MS = 5UL * 60 * 1000;     // the web task legitimately blocks for the 3-min WiFi
                                                       // portal and a GitHub OTA download
volatile uint32_t g_proxyBeat = 0, g_webBeat = 0;
esp_timer_handle_t g_guard = nullptr;

// Runs once a second in the esp_timer task -- not in the proxy or web task, so it still acts when either
// of them (or both) is stuck, which is exactly the case the IDF watchdogs miss: tasks blocked, idle task
// happy, no network. Observed on the gateway: >10 min dark with an in-task watchdog that never fired.
void guardTick(void *) {
  static uint32_t wifiDownSince = 0, lowHeapSince = 0, lastAlive = 0, loggedMin = 16384, loggedFails = 0;
  uint32_t t = millis();
  // A firmware update owns the device -- but only for so long: an upload that dies half-way (client gone,
  // network starved) never calls pause(false), and a guard that stays quiet forever is no guard.
  static uint32_t pausedSince = 0;
  if (g_paused) {
    if (!pausedSince) pausedSince = t ? t : 1;
    if (t - pausedSince < 3UL * 60 * 1000) { wifiDownSince = lowHeapSince = 0; return; }
  } else pausedSince = 0;
  if (WiFi.status() == WL_CONNECTED) wifiDownSince = 0;
  else if (!wifiDownSince) wifiDownSince = t ? t : 1;
  uint32_t heap = ESP.getFreeHeap();
  if (heap >= LOW_HEAP_BYTES) lowHeapSince = 0;
  else if (!lowHeapSince) { lowHeapSince = t ? t : 1; plog("low heap %u", (unsigned)heap); }
  uint32_t minHeap = esp_get_minimum_free_heap_size();
  if (minHeap + 512 < loggedMin) { loggedMin = minHeap; plog("new heap low %u", (unsigned)minHeap); }
  if (g_allocFails != loggedFails) {
    loggedFails = g_allocFails;
    plog("ALLOC FAILED %u B in %s (#%u)", (unsigned)g_allocFailSize, g_allocFailTask, (unsigned)loggedFails);
  }
  if (t - lastAlive >= 60UL * 60 * 1000) { lastAlive = t; plog("alive: min heap since boot %u", (unsigned)minHeap); }
  const char *why = nullptr;
  if (pausedSince && t - pausedSince > 4UL * 60 * 1000) why = "firmware update stuck 4 min";
  else if (wifiDownSince && t - wifiDownSince > WIFI_DOWN_RESTART_MS) why = "wifi down 5 min";
  else if (lowHeapSince && t - lowHeapSince > LOW_HEAP_RESTART_MS) why = "heap < 10 KB for 30 s";
  else if (g_proxyBeat && t - g_proxyBeat > PROXY_STALL_MS) why = "proxy task stalled 2 min";
  else if (g_webBeat && t - g_webBeat > WEB_STALL_MS) why = "web task stalled 5 min";
  if (why) {
    plog("WATCHDOG restart: %s", why);
    esp_restart();
  }
}

const char *resetReasonText(esp_reset_reason_t r) {
  switch (r) {
    case ESP_RST_POWERON: return "power-on";
    case ESP_RST_SW: return "software restart";
    case ESP_RST_PANIC: return "CRASH (panic)";
    case ESP_RST_INT_WDT: return "CRASH (interrupt watchdog)";
    case ESP_RST_TASK_WDT: return "CRASH (task watchdog)";
    case ESP_RST_WDT: return "CRASH (watchdog)";
    case ESP_RST_BROWNOUT: return "brownout (supply voltage dip)";
    case ESP_RST_DEEPSLEEP: return "deep sleep";
    case ESP_RST_EXT: return "external reset";
    default: return "unknown";
  }
}
uint8_t g_appliedDuty = 0xFF;                        // task only
uint8_t g_appliedMode = 0;                           // what the task last set up (task only)
bool g_bleReady = false;
const char *g_error = "";
WebServer *g_server = nullptr;
TaskHandle_t g_task = nullptr;

DeviceInfo g_info;                                   // task only (copied into status via the volatile fields)
volatile uint32_t g_advTotal = 0, g_advDropped = 0;
volatile uint8_t g_clients = 0, g_subscribers = 0, g_connUsed = 0;
volatile bool g_scanning = false;
uint32_t g_rateMark = 0, g_rateCount = 0;            // status rate window (web task)
volatile uint32_t g_rate = 0;
char g_clientNames[96] = "";                         // "Home Assistant 2026.12.0", for the settings page
portMUX_TYPE g_infoMux = portMUX_INITIALIZER_UNLOCKED;   // guards g_clientNames between the two tasks

// advertisement ring: NimBLE host task writes, proxy task reads
RawAdvertisement *g_ring = nullptr;                  // heap, allocated when the proxy is first switched on
uint16_t g_head = 0, g_tail = 0;
portMUX_TYPE g_ringMux = portMUX_INITIALIZER_UNLOCKED;

uint64_t addrToInt(const uint8_t *val) {             // NimBLE stores addresses little-endian
  uint64_t a = 0;
  for (int i = 5; i >= 0; --i) a = (a << 8) | val[i];
  return a;
}
void intToAddr(uint64_t a, uint8_t *val) { for (int i = 0; i < 6; ++i) { val[i] = uint8_t(a); a >>= 8; } }

class ScanCallbacks : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice *d) override {
    if (!g_ring) return;
    RawAdvertisement a;
    a.address = addrToInt(d->getAddress().getVal());
    a.addressType = d->getAddressType();
    a.rssi = d->getRSSI();
    const std::vector<uint8_t> &p = d->getPayload();
    a.size = uint8_t(p.size() < sizeof a.data ? p.size() : sizeof a.data);
    memcpy(a.data, p.data(), a.size);
    portENTER_CRITICAL(&g_ringMux);
    uint16_t next = (g_head + 1) % RING;
    if (next == g_tail) { g_tail = (g_tail + 1) % RING; ++g_advDropped; }   // overwrite the oldest
    g_ring[g_head] = a;
    g_head = next;
    ++g_advTotal;
    portEXIT_CRITICAL(&g_ringMux);
  }
  void onScanEnd(const NimBLEScanResults &, int) override { g_scanning = false; }
};
ScanCallbacks g_scanCallbacks;

#if OBI_PROXY_ACTIVE
// ------------------------------------------------------------------------------------ connections
enum ConnState : uint8_t { C_FREE, C_CONNECTING, C_MTU, C_CONNECTED, C_DISCONNECTING };
struct Conn {
  ConnState state = C_FREE;
  uint64_t address = 0;
  uint8_t addressType = 0;
  uint16_t handle = BLE_HS_CONN_HANDLE_NONE;
  uint16_t mtu = 23;
  uint32_t gen = 0;                                  // tags GAP events, so a reused slot ignores old ones
  Session *owner = nullptr;
};
Conn g_conns[MAX_CONN];
uint32_t g_connGen = 1;

enum EvKind : uint8_t { EV_CONNECTED, EV_CONNECT_FAILED, EV_DISCONNECTED, EV_NOTIFY, EV_MTU };
struct Event {
  EvKind kind;
  uint8_t slot;
  uint32_t gen;
  uint16_t connHandle, attr;
  int32_t status;
  uint16_t size;
  uint8_t *data;                                     // malloc'd notification payload, freed by the task
};
QueueHandle_t g_events = nullptr;

void *slotArg(int slot) { return reinterpret_cast<void *>(uintptr_t((g_conns[slot].gen << 4) | slot)); }
bool argSlot(void *arg, int &slot, uint32_t &gen) {
  uintptr_t v = reinterpret_cast<uintptr_t>(arg);
  slot = int(v & 0xF); gen = uint32_t(v >> 4);
  return slot < MAX_CONN;
}
void post(const Event &e) {
  if (!g_events || xQueueSend(g_events, &e, 0) != pdTRUE) { if (e.data) free(e.data); }
}

int gapEvent(ble_gap_event *event, void *arg) {
  int slot; uint32_t gen;
  if (!argSlot(arg, slot, gen)) return 0;
  Event e = {};
  e.slot = uint8_t(slot); e.gen = gen;
  switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
      e.kind = event->connect.status == 0 ? EV_CONNECTED : EV_CONNECT_FAILED;
      e.connHandle = event->connect.conn_handle; e.status = event->connect.status;
      post(e); break;
    case BLE_GAP_EVENT_DISCONNECT:
      e.kind = EV_DISCONNECTED; e.connHandle = event->disconnect.conn.conn_handle;
      e.status = event->disconnect.reason; post(e); break;
    case BLE_GAP_EVENT_NOTIFY_RX: {
      e.kind = EV_NOTIFY; e.connHandle = event->notify_rx.conn_handle; e.attr = event->notify_rx.attr_handle;
      uint16_t len = OS_MBUF_PKTLEN(event->notify_rx.om);
      e.data = static_cast<uint8_t *>(malloc(len ? len : 1));
      if (!e.data) break;
      os_mbuf_copydata(event->notify_rx.om, 0, len, e.data);
      e.size = len; post(e); break;
    }
    case BLE_GAP_EVENT_MTU:
      e.kind = EV_MTU; e.connHandle = event->mtu.conn_handle; e.status = event->mtu.value; post(e); break;
    default: break;
  }
  return 0;
}

// NimBLE status -> what an ESPHome proxy reports: the ATT error code for ATT errors, the HCI reason for
// link errors, else NimBLE's own code. Home Assistant only logs these.
int32_t errorCode(int status) {
  if (status >= BLE_HS_ERR_ATT_BASE && status < BLE_HS_ERR_ATT_BASE + 0x100) return status - BLE_HS_ERR_ATT_BASE;
  if (status >= BLE_HS_ERR_HCI_BASE && status < BLE_HS_ERR_HCI_BASE + 0x100) return status - BLE_HS_ERR_HCI_BASE;
  return status;
}

Conn *findConn(uint64_t address) {
  for (Conn &c : g_conns) if (c.state != C_FREE && c.address == address) return &c;
  return nullptr;
}

// ----------------------------------------------------------- synchronous GATT on the proxy task
// One operation at a time; the callbacks run on the NimBLE host task while this task waits.
struct Op {
  SemaphoreHandle_t done = nullptr;
  volatile uint32_t gen = 0;
  int status = 0;
  std::string data;
  std::vector<ble_gatt_svc> services;
  std::vector<ble_gatt_chr> chars;
  std::vector<std::pair<uint16_t, ble_uuid_any_t>> dscs;
} g_op;

void *opArg() { return reinterpret_cast<void *>(uintptr_t(g_op.gen)); }
bool opCurrent(void *arg) { return uint32_t(reinterpret_cast<uintptr_t>(arg)) == g_op.gen; }
void opFinish(int status) { g_op.status = status; xSemaphoreGive(g_op.done); }
void opBegin() {
  ++g_op.gen; g_op.status = 0; g_op.data.clear();
  g_op.services.clear(); g_op.chars.clear(); g_op.dscs.clear();
  xSemaphoreTake(g_op.done, 0);
}
int opWait() {
  if (xSemaphoreTake(g_op.done, pdMS_TO_TICKS(GATT_TIMEOUT_MS)) != pdTRUE) { ++g_op.gen; return BLE_HS_ETIMEOUT; }
  return g_op.status;
}

int readCb(uint16_t, const ble_gatt_error *error, ble_gatt_attr *attr, void *arg) {
  if (!opCurrent(arg)) return 0;
  if (error->status == 0 && attr) {
    uint16_t len = OS_MBUF_PKTLEN(attr->om);
    size_t at = g_op.data.size();
    g_op.data.resize(at + len);
    os_mbuf_copydata(attr->om, 0, len, &g_op.data[at]);
    return 0;
  }
  opFinish(error->status == BLE_HS_EDONE ? 0 : error->status);
  return 0;
}
int writeCb(uint16_t, const ble_gatt_error *error, ble_gatt_attr *, void *arg) {
  if (opCurrent(arg)) opFinish(error->status);
  return 0;
}
int svcCb(uint16_t, const ble_gatt_error *error, const ble_gatt_svc *svc, void *arg) {
  if (!opCurrent(arg)) return 0;
  if (error->status == 0 && svc) { g_op.services.push_back(*svc); return 0; }
  opFinish(error->status == BLE_HS_EDONE ? 0 : error->status);
  return 0;
}
int chrCb(uint16_t, const ble_gatt_error *error, const ble_gatt_chr *chr, void *arg) {
  if (!opCurrent(arg)) return 0;
  if (error->status == 0 && chr) { g_op.chars.push_back(*chr); return 0; }
  opFinish(error->status == BLE_HS_EDONE ? 0 : error->status);
  return 0;
}
int dscCb(uint16_t, const ble_gatt_error *error, uint16_t, const ble_gatt_dsc *dsc, void *arg) {
  if (!opCurrent(arg)) return 0;
  if (error->status == 0 && dsc) { g_op.dscs.push_back({dsc->handle, dsc->uuid}); return 0; }
  opFinish(error->status == BLE_HS_EDONE ? 0 : error->status);
  return 0;
}
int mtuCb(uint16_t conn, const ble_gatt_error *error, uint16_t mtu, void *arg) {
  int slot; uint32_t gen;
  if (!argSlot(arg, slot, gen)) return 0;
  Event e = {};
  e.kind = EV_MTU; e.slot = uint8_t(slot); e.gen = gen; e.connHandle = conn;
  e.status = error->status == 0 ? mtu : ble_att_mtu(conn);
  post(e);
  return 0;
}

Uuid toUuid(const ble_uuid_any_t &u) {
  Uuid out;
  if (u.u.type == BLE_UUID_TYPE_16) out.shortUuid = u.u16.value;
  else if (u.u.type == BLE_UUID_TYPE_32) out.shortUuid = u.u32.value;
  else {
    for (int i = 15; i >= 8; --i) out.high = (out.high << 8) | u.u128.value[i];
    for (int i = 7; i >= 0; --i) out.low = (out.low << 8) | u.u128.value[i];
  }
  return out;
}

#else
struct Event { uint8_t *data; };   // the queue still exists; nothing ever posts to it
QueueHandle_t g_events = nullptr;
#endif  // OBI_PROXY_ACTIVE

// ------------------------------------------------------------------------------------- scanning
void scanner(bool want) {
  NimBLEScan *scan = NimBLEDevice::getScan();
  bool running = scan->isScanning();
  if (want == running) { g_scanning = running; return; }
  if (!want) { scan->stop(); g_scanning = false; plog("scan off"); return; }
  scan->setScanCallbacks(&g_scanCallbacks, true);     // every advertisement, not just the first per device
  scan->setMaxResults(0);                              // keep nothing: forward and forget
  scan->setActiveScan(g_appliedMode == 2);
  g_appliedDuty = g_duty;
  scan->setInterval(SCAN_TIMING[g_appliedDuty].intervalMs);
  scan->setWindow(SCAN_TIMING[g_appliedDuty].windowMs);
  g_scanning = scan->start(0, false, true);
  plog("scan %s", g_scanning ? "on" : "start failed");
}

// ------------------------------------------------------------------------------------- backend
class Radio : public Backend {
 public:
  void broadcastFree();
#if !OBI_PROXY_ACTIVE
  // Session never calls these unless DeviceInfo advertised active connections, which this build cannot.
  void connectionsFree(Session &s) override { s.sendConnectionsFree(0, 0, nullptr, 0); }
  void deviceRequest(Session &s, uint64_t a, uint32_t, uint32_t) override { s.sendConnection(a, false, 0, -1); }
  void getServices(Session &s, uint64_t a) override { s.sendGattError(a, 0, -1); }
  void read(Session &s, uint64_t a, uint16_t h) override { s.sendGattError(a, h, -1); }
  void write(Session &s, uint64_t a, uint16_t h, bool, const uint8_t *, size_t) override { s.sendGattError(a, h, -1); }
  void readDescriptor(Session &s, uint64_t a, uint16_t h) override { s.sendGattError(a, h, -1); }
  void writeDescriptor(Session &s, uint64_t a, uint16_t h, const uint8_t *, size_t) override { s.sendGattError(a, h, -1); }
  void notify(Session &s, uint64_t a, uint16_t h, bool) override { s.sendGattError(a, h, -1); }
  void advertisementsSubscribed(Session &, bool) override {}
  void closed(Session &) override {}
#else
  void connectionsFree(Session &s) override {
    uint64_t used[MAX_CONN];
    size_t n = 0;
    for (Conn &c : g_conns) if (c.state != C_FREE) used[n++] = c.address;
    s.sendConnectionsFree(uint32_t(MAX_CONN - n), MAX_CONN, used, n);
  }

  void deviceRequest(Session &s, uint64_t address, uint32_t request, uint32_t addressType) override {
    Conn *c = findConn(address);
    switch (request) {
      case REQUEST_CONNECT_V3_WITH_CACHE:
      case REQUEST_CONNECT_V3_WITHOUT_CACHE: {
        if (c && c->state == C_CONNECTED) { c->owner = &s; s.sendConnection(address, true, c->mtu, 0); return; }
        if (c) { c->owner = &s; return; }            // already on its way; the result goes to this session
        int slot = -1;
        for (int i = 0; i < MAX_CONN; ++i) if (g_conns[i].state == C_FREE) { slot = i; break; }
        if (slot < 0) { s.sendConnection(address, false, 0, BLE_HS_ENOMEM); return; }
        if (ESP.getFreeHeap() < MIN_HEAP_FOR_CONNECT) { s.sendConnection(address, false, 0, BLE_HS_ENOMEM); return; }
        Conn &n = g_conns[slot];
        n = Conn();
        n.state = C_CONNECTING; n.address = address; n.addressType = uint8_t(addressType); n.owner = &s;
        n.gen = (g_connGen++) & 0x0FFFFFFF;
        scanner(false);                                // the controller cannot scan and initiate at once
        ble_addr_t peer;
        peer.type = n.addressType;
        intToAddr(address, peer.val);
        plog("connect %s", formatMac(address).c_str());
        int rc = ble_gap_connect(BLE_OWN_ADDR_PUBLIC, &peer, CONNECT_TIMEOUT_MS, nullptr, gapEvent, slotArg(slot));
        if (rc) {
          n.state = C_FREE; n.owner = nullptr;
          s.sendConnection(address, false, 0, errorCode(rc));
          return;
        }
        broadcastFree();
        return;
      }
      case REQUEST_DISCONNECT:
        plog("disconnect req %s", formatMac(address).c_str());
        if (!c) { s.sendConnection(address, false, 0, 0); return; }
        c->owner = &s;
        if (c->state == C_CONNECTING) { ble_gap_conn_cancel(); return; }   // answered by EV_CONNECT_FAILED
        if (c->state != C_DISCONNECTING) { c->state = C_DISCONNECTING; ble_gap_terminate(c->handle, BLE_ERR_REM_USER_CONN_TERM); }
        return;
      default:                                         // pairing / cache clearing are not offered
        s.sendConnection(address, c && c->state == C_CONNECTED, c ? c->mtu : 0, BLE_HS_ENOTSUP);
        return;
    }
  }

  Conn *ready(Session &s, uint64_t address, uint16_t handle) {
    Conn *c = findConn(address);
    if (!c || c->state != C_CONNECTED) { s.sendGattError(address, handle, BLE_HS_ENOTCONN); return nullptr; }
    return c;
  }

  void getServices(Session &s, uint64_t address) override {
    Conn *c = ready(s, address, 0);
    if (!c) return;
    plog("services %s", formatMac(address).c_str());
    opBegin();
    int rc = ble_gattc_disc_all_svcs(c->handle, svcCb, opArg());
    if (!rc) rc = opWait();
    if (rc) { s.sendGattError(address, 0, errorCode(rc)); return; }
    std::vector<ble_gatt_svc> services = g_op.services;
    for (const ble_gatt_svc &svc : services) {
      GattService out;
      out.uuid = toUuid(svc.uuid);
      out.handle = svc.start_handle;
      // the link can drop in the middle of discovery: stop at once instead of timing out step by step
      if (ble_gap_conn_find(c->handle, nullptr) != 0) { s.sendGattError(address, svc.start_handle, BLE_HS_ENOTCONN); plog("services aborted: link lost"); return; }
      opBegin();
      rc = ble_gattc_disc_all_chrs(c->handle, svc.start_handle, svc.end_handle, chrCb, opArg());
      if (!rc) rc = opWait();
      if (rc) { s.sendGattError(address, svc.start_handle, errorCode(rc)); return; }
      std::vector<ble_gatt_chr> chars = g_op.chars;
      for (size_t i = 0; i < chars.size(); ++i) {
        GattCharacteristic ch;
        ch.uuid = toUuid(chars[i].uuid);
        ch.handle = chars[i].val_handle;
        ch.properties = chars[i].properties;
        uint16_t end = i + 1 < chars.size() ? uint16_t(chars[i + 1].def_handle - 1) : svc.end_handle;
        if (end > chars[i].val_handle) {
          opBegin();
          rc = ble_gattc_disc_all_dscs(c->handle, chars[i].val_handle, end, dscCb, opArg());
          if (!rc) rc = opWait();
          if (rc) { s.sendGattError(address, chars[i].val_handle, errorCode(rc)); return; }
          for (auto &d : g_op.dscs) { GattDescriptor gd; gd.handle = d.first; gd.uuid = toUuid(d.second); ch.descriptors.push_back(gd); }
        }
        out.characteristics.push_back(ch);
      }
      s.sendService(address, out);   // one message per service, like ESPHome, so no frame gets large
    }
    s.sendServicesDone(address);
    plog("services done (%u)", (unsigned)services.size());
  }

  void readAttr(Session &s, uint64_t address, uint16_t handle) {
    Conn *c = ready(s, address, handle);
    if (!c) return;
    opBegin();
    int rc = ble_gattc_read_long(c->handle, handle, 0, readCb, opArg());
    if (!rc) rc = opWait();
    if (rc) { s.sendGattError(address, handle, errorCode(rc)); return; }
    s.sendRead(address, handle, reinterpret_cast<const uint8_t *>(g_op.data.data()), g_op.data.size());
  }
  void read(Session &s, uint64_t address, uint16_t handle) override { readAttr(s, address, handle); }
  void readDescriptor(Session &s, uint64_t address, uint16_t handle) override { readAttr(s, address, handle); }

  void writeAttr(Session &s, uint64_t address, uint16_t handle, bool response, const uint8_t *data, size_t size) {
    Conn *c = ready(s, address, handle);
    if (!c) return;
    int rc;
    if (!response) {
      rc = ble_gattc_write_no_rsp_flat(c->handle, handle, data, uint16_t(size));
      if (rc) s.sendGattError(address, handle, errorCode(rc));
      return;   // no WriteResponse for write-without-response, matching ESPHome
    }
    opBegin();
    if (size + 3 <= c->mtu) {
      rc = ble_gattc_write_flat(c->handle, handle, data, uint16_t(size), writeCb, opArg());
    } else {
      os_mbuf *om = ble_hs_mbuf_from_flat(data, uint16_t(size));
      rc = om ? ble_gattc_write_long(c->handle, handle, 0, om, writeCb, opArg()) : BLE_HS_ENOMEM;
    }
    if (!rc) rc = opWait();
    if (rc) s.sendGattError(address, handle, errorCode(rc));
    else s.sendWritten(address, handle);
  }
  void write(Session &s, uint64_t address, uint16_t handle, bool response, const uint8_t *data, size_t size) override {
    writeAttr(s, address, handle, response, data, size);
  }
  void writeDescriptor(Session &s, uint64_t address, uint16_t handle, const uint8_t *data, size_t size) override {
    writeAttr(s, address, handle, true, data, size);
  }

  // NimBLE hands every notification/indication of a connection to its GAP callback, registered or not;
  // the client writes the CCCD itself (v3 connections), so there is nothing to set up here.
  void notify(Session &s, uint64_t address, uint16_t handle, bool) override {
    if (ready(s, address, handle)) s.sendNotifyResponse(address, handle);
  }

  void advertisementsSubscribed(Session &, bool) override {}

  void closed(Session &s) override {
    for (Conn &c : g_conns) {
      if (c.owner != &s) continue;
      c.owner = nullptr;
      // Home Assistant reconnects within seconds and would find the peripheral still held by a session
      // that no longer exists -- most peripherals accept only one central. Let go.
      if (c.state == C_CONNECTING) ble_gap_conn_cancel();
      else if (c.state == C_CONNECTED || c.state == C_MTU) { c.state = C_DISCONNECTING; ble_gap_terminate(c.handle, BLE_ERR_REM_USER_CONN_TERM); }
    }
  }
#endif
};
Radio g_radio;

struct Client {
  WiFiClient sock;
  std::unique_ptr<Session> session;
  uint32_t lastRx = 0;
};
Client g_clientSlots[MAX_CLIENTS];
WiFiServer g_listener(API_PORT);
bool g_listening = false;

#if OBI_PROXY_ACTIVE
void Radio::broadcastFree() {
  uint8_t used = 0;
  for (Conn &c : g_conns) if (c.state != C_FREE) ++used;
  g_connUsed = used;
  for (Client &cl : g_clientSlots) if (cl.session && cl.session->helloDone()) connectionsFree(*cl.session);
}

void handleEvent(Event &e) {
  if (e.slot >= MAX_CONN) { if (e.data) free(e.data); return; }
  Conn &c = g_conns[e.slot];
  if (c.state == C_FREE || c.gen != e.gen) { if (e.data) free(e.data); return; }
  switch (e.kind) {
    case EV_CONNECTED:
      plog("link up %s", formatMac(c.address).c_str());
      c.handle = e.connHandle;
      if (!c.owner) {                    // its session went away while the link was being set up
        c.state = C_DISCONNECTING; ble_gap_terminate(c.handle, BLE_ERR_REM_USER_CONN_TERM);
        break;
      }
      c.state = C_MTU;
      if (ble_gattc_exchange_mtu(c.handle, mtuCb, slotArg(e.slot))) {
        c.mtu = ble_att_mtu(c.handle); c.state = C_CONNECTED;
        if (c.owner) c.owner->sendConnection(c.address, true, c.mtu, 0);
      }
      break;
    case EV_MTU:
      c.mtu = uint16_t(e.status);
      if (c.state == C_MTU) {
        plog("connected %s mtu %u", formatMac(c.address).c_str(), (unsigned)c.mtu);
        c.state = C_CONNECTED;
        if (c.owner) c.owner->sendConnection(c.address, true, c.mtu, 0);
      }
      break;
    case EV_CONNECT_FAILED:
    case EV_DISCONNECTED: {
      plog("%s %s reason %d", e.kind == EV_DISCONNECTED ? "disconnected" : "connect failed",
           formatMac(c.address).c_str(), (int)e.status);
      Session *owner = c.owner;
      uint64_t address = c.address;
      // asked for it: a clean "disconnected", not an error
      int32_t reason = (e.kind == EV_DISCONNECTED && c.state == C_DISCONNECTING) ? 0 : errorCode(e.status);
      c = Conn();
      if (owner) owner->sendConnection(address, false, 0, reason);
      g_radio.broadcastFree();
      break;
    }
    case EV_NOTIFY:
      if (c.owner && c.state == C_CONNECTED) c.owner->sendNotifyData(c.address, e.attr, e.data, e.size);
      break;
  }
  if (e.data) free(e.data);
}
#else
void Radio::broadcastFree() {}
void handleEvent(Event &e) { if (e.data) free(e.data); }
#endif

// ----------------------------------------------------------------------------- device identity
String hostName() { return "obi-gateway-" + web_gateway_id(); }

void refreshInfo() {
  uint8_t m[6];
  char mac[18];
  esp_read_mac(m, ESP_MAC_WIFI_STA);
  snprintf(mac, sizeof mac, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  g_info.macAddress = mac;
  esp_read_mac(m, ESP_MAC_BT);
  snprintf(mac, sizeof mac, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  g_info.bluetoothMacAddress = mac;
  g_info.name = hostName().c_str();
  g_info.friendlyName = web_gateway_name().c_str();
  g_info.model = FW_BUILD_TARGET;
  g_info.manufacturer = "Open OBI";
  g_info.projectName = "open_obi.lora_gateway";
  g_info.projectVersion = FW_VERSION;
  g_info.compilationTime = FW_BUILD_DATE;
  g_info.serverInfo = "Open OBI " FW_VERSION;
  g_info.features = FEATURE_PASSIVE_SCAN | FEATURE_RAW_ADVERTISEMENTS;
  if (OBI_PROXY_ACTIVE && g_appliedMode == 2) g_info.features |= FEATURE_ACTIVE_CONNECTIONS | FEATURE_REMOTE_CACHING;
}

void dropClient(Client &cl) {
  if (cl.session && !cl.session->out.empty()) cl.sock.write(reinterpret_cast<const uint8_t *>(cl.session->out.data()), cl.session->out.size());
  cl.session.reset();                    // Session's destructor releases its connections (Radio::closed)
  cl.sock.stop();
}

bool startBle() {
  if (g_bleReady) return true;
  if (bthome_ble_released()) { g_error = "reboot"; return false; }
  if (!NimBLEDevice::isInitialized() && !NimBLEDevice::init("OBI-Gateway")) { g_error = "ble_init"; return false; }
  NimBLEDevice::setOwnAddrType(BLE_OWN_ADDR_PUBLIC);
  // Scan requests (active mode) and GATT links at the C3's maximum of +21 dBm instead of the controller
  // default +9 dBm: far peripherals hear the gateway better, so scan responses and connections hold up at
  // range. Receive sensitivity -- the RSSI Home Assistant shows -- is not something a setting can change.
  // BTHome's own advertising power is left as it was.
  NimBLEDevice::setPower(21, NimBLETxPowerType::Scan);
  NimBLEDevice::setPower(21, NimBLETxPowerType::Connection);
  g_bleReady = true; g_error = "";
  return true;
}

// ------------------------------------------------------------------------------------- the task
void proxyTask(void *) {
  uint32_t lastFlush = 0;
  for (;;) {
    uint32_t now = millis();
    g_proxyBeat = millis();   // seen by the guard timer
    if (g_paused) {
      // Firmware update: the flash write needs the heap more than Home Assistant needs advertisements.
      for (Client &cl : g_clientSlots) if (cl.session || cl.sock) dropClient(cl);   // also ends GATT links
      if (g_listening) { g_listener.end(); g_listening = false; }
      if (g_bleReady) scanner(false);
      portENTER_CRITICAL(&g_ringMux); g_head = g_tail = 0; portEXIT_CRITICAL(&g_ringMux);
      Event ev;
      while (g_events && xQueueReceive(g_events, &ev, 0) == pdTRUE) handleEvent(ev);
      g_pauseDone = true;
      vTaskDelay(pdMS_TO_TICKS(50));
      continue;
    }
    g_pauseDone = false;
    uint8_t mode = g_bleReady ? g_mode : 0;
    if (mode != g_appliedMode) {
      // A new mode changes what DeviceInfo promises; Home Assistant only reads that on connect, so every
      // client is dropped and reconnects to the new truth. Open GATT links go with them (Radio::closed).
      for (Client &cl : g_clientSlots) if (cl.session || cl.sock) dropClient(cl);
      g_appliedMode = mode;
      if (g_bleReady) { scanner(false); NimBLEDevice::getScan()->setActiveScan(mode == 2); }
      refreshInfo();
    }
    bool wifi = WiFi.status() == WL_CONNECTED;
    bool listen = g_appliedMode && wifi;
    if (listen && !g_listening) { g_listener.begin(); g_listener.setNoDelay(true); g_listening = true; }
    if (!listen && g_listening) {
      for (Client &cl : g_clientSlots) if (cl.session || cl.sock) dropClient(cl);
      g_listener.end(); g_listening = false;
    }

    if (g_listening && g_listener.hasClient()) {
      WiFiClient incoming = g_listener.available();
      Client *slot = nullptr;
      for (Client &cl : g_clientSlots) if (!cl.session) { slot = &cl; break; }
      if (slot && incoming) {
        refreshInfo();                    // the gateway name may have changed since the last client
        slot->sock = incoming; slot->sock.setNoDelay(true);
        slot->session.reset(new Session(g_info, g_radio));
        slot->lastRx = now;
        plog("api client connected");
      } else if (incoming) incoming.stop();
    }

    // events from the radio (connections, notifications)
    Event e;
    while (g_events && xQueueReceive(g_events, &e, 0) == pdTRUE) handleEvent(e);

    // client input
    uint8_t buf[512];
    uint8_t clients = 0, subscribers = 0;
    for (Client &cl : g_clientSlots) {
      if (!cl.session) continue;
      bool alive = cl.sock.connected();
      while (alive && cl.sock.available() > 0) {
        int n = cl.sock.read(buf, sizeof buf);
        if (n <= 0) break;
        cl.lastRx = millis();
        alive = cl.session->feed(buf, size_t(n));
      }
      bool silent = alive && millis() - cl.lastRx > CLIENT_SILENCE_MS;
      if (silent) alive = false;
      if (!alive) {
        plog("api client gone (%s)", silent ? "silent" : cl.session->rejected ? cl.session->rejected
                                                     : cl.sock.connected() ? "protocol" : "closed");
        dropClient(cl);
        continue;
      }
      if (cl.session->helloDone()) ++clients;
      if (cl.session->advertisementsWanted()) ++subscribers;
    }
    g_clients = clients; g_subscribers = subscribers;

    // scanning only while somebody listens: no point spending airtime the WiFi needs on nobody
    bool connecting = false;
#if OBI_PROXY_ACTIVE
    for (Conn &c : g_conns) if (c.state == C_CONNECTING) connecting = true;
#endif
    if (g_bleReady && g_appliedMode && g_scanning && g_appliedDuty != g_duty) scanner(false);   // new timing
    if (g_bleReady && g_appliedMode) scanner(subscribers > 0 && !connecting);

    // advertisement batches
    if (millis() - lastFlush >= FLUSH_MS) {
      lastFlush = millis();
      RawAdvertisement batch[ADVERTISEMENT_BATCH];
      for (;;) {
        size_t n = 0;
        portENTER_CRITICAL(&g_ringMux);
        while (n < ADVERTISEMENT_BATCH && g_tail != g_head) { batch[n++] = g_ring[g_tail]; g_tail = (g_tail + 1) % RING; }
        portEXIT_CRITICAL(&g_ringMux);
        if (!n) break;
        for (Client &cl : g_clientSlots)
          if (cl.session && cl.session->advertisementsWanted() && cl.session->out.size() < OUT_LIMIT &&
              ESP.getFreeHeap() > MIN_HEAP_FOR_ADVERTS)
            cl.session->sendAdvertisements(batch, n);
        if (n < ADVERTISEMENT_BATCH) break;
      }
    }

    // client output
    for (Client &cl : g_clientSlots) {
      if (!cl.session || cl.session->out.empty()) continue;
      std::string &o = cl.session->out;
      if (o.size() > OUT_HARD_LIMIT) {
        plog("api client dropped: %u B backlog", (unsigned)o.size());
        std::string().swap(o);
        dropClient(cl);
        continue;
      }
      static size_t loggedBacklog = 2048;
      if (o.size() > loggedBacklog) { loggedBacklog = o.size(); plog("new client backlog %u B", (unsigned)o.size()); }
      size_t n = cl.sock.write(reinterpret_cast<const uint8_t *>(o.data()), o.size());
      if (n) o.erase(0, n);
      // std::string keeps its largest size forever: give a burst's memory back as soon as it is sent
      if (o.empty() && o.capacity() > 2048) std::string().swap(o);
    }

    {   // a short, human-readable list of who is connected, for the settings page
      char names[sizeof g_clientNames] = "";
      for (Client &cl : g_clientSlots) {
        if (!cl.session || !cl.session->helloDone()) continue;
        size_t at = strlen(names);
        snprintf(names + at, sizeof names - at, "%s%s", at ? ", " : "", cl.session->clientInfo().c_str());
      }
      portENTER_CRITICAL(&g_infoMux);
      memcpy(g_clientNames, names, sizeof names);
      portEXIT_CRITICAL(&g_infoMux);
    }
    vTaskDelay(pdMS_TO_TICKS(g_appliedMode ? 10 : 200));
  }
}

// ------------------------------------------------------------------------------------- mDNS
bool g_mdnsOwn = false, g_mdnsAdded = false;
uint32_t g_mdnsGen = 0;
IPAddress g_mdnsIp;

void addMdnsService() {
  uint8_t m[6];
  char mac[13];
  esp_read_mac(m, ESP_MAC_WIFI_STA);
  snprintf(mac, sizeof mac, "%02x%02x%02x%02x%02x%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
  MDNS.addService("esphomelib", "tcp", API_PORT);
  MDNS.addServiceTxt("esphomelib", "tcp", "friendly_name", web_gateway_name().c_str());
  MDNS.addServiceTxt("esphomelib", "tcp", "version", "2025.12.0");
  MDNS.addServiceTxt("esphomelib", "tcp", "mac", (const char *)mac);
  MDNS.addServiceTxt("esphomelib", "tcp", "platform", "ESP32");
  MDNS.addServiceTxt("esphomelib", "tcp", "board", FW_BUILD_TARGET);
  MDNS.addServiceTxt("esphomelib", "tcp", "network", "wifi");
  MDNS.addServiceTxt("esphomelib", "tcp", "project_name", "open_obi.lora_gateway");
  MDNS.addServiceTxt("esphomelib", "tcp", "project_version", FW_VERSION);
}

}  // namespace

// ============================================================================================ public
// Everything the proxy needs at run time is created the first time it is switched on, so a gateway that
// never uses it pays only for the code (~4 KB of RAM saved: ring, queue, task stack).
static bool ensureRuntime() {
  if (!g_ring) g_ring = static_cast<RawAdvertisement *>(calloc(RING, sizeof(RawAdvertisement)));
#if OBI_PROXY_ACTIVE
  if (!g_op.done) g_op.done = xSemaphoreCreateBinary();
  if (!g_op.done) { g_error = "memory"; return false; }
#endif
  if (!g_events) g_events = xQueueCreate(OBI_PROXY_ACTIVE ? 10 : 1, sizeof(Event));
  if (!g_ring || !g_events) { g_error = "memory"; return false; }
  if (!g_task && xTaskCreate(proxyTask, "bleproxy", 6144, nullptr, 2, &g_task) != pdPASS) { g_error = "memory"; return false; }
  return true;
}

void ble_proxy_init(WebServer *server) {
  g_server = server;
  Preferences p;
  if (p.begin("obiproxy", true)) { g_mode = p.getUChar("mode", 0); g_duty = p.getUChar("duty", 0); p.end(); }
  if (g_duty > 2) g_duty = 0;
  if (g_mode > 2 || (g_mode == 2 && !OBI_PROXY_ACTIVE)) g_mode = g_mode == 2 ? 1 : 0;
  if (g_mode && ensureRuntime()) startBle();
  if (g_log.magic != LOG_MAGIC) { memset(&g_log, 0, sizeof g_log); g_log.magic = LOG_MAGIC; }
  ++g_log.boot;
  plog("boot: %s, mode %u", resetReasonText(esp_reset_reason()), (unsigned)g_mode);
  heap_caps_register_failed_alloc_callback(onAllocFailed);
  if (!g_guard) {
    esp_timer_create_args_t a = {};
    a.callback = guardTick; a.name = "proxyguard";
    if (esp_timer_create(&a, &g_guard) == ESP_OK) esp_timer_start_periodic(g_guard, 1000000);
    esp_timer_create_args_t s = {};
    s.callback = heapSample; s.name = "heapsample";
    if (esp_timer_create(&s, &g_sampler) == ESP_OK) esp_timer_start_periodic(g_sampler, 5000);
  }
  // WiFi transitions with the driver's reason code (e.g. 200 beacon timeout, 201 no AP found,
  // 15 4-way handshake timeout): tells "the radio lost the router" apart from everything else.
  WiFi.onEvent([](arduino_event_id_t, arduino_event_info_t info) {
    plog("wifi lost, reason %u", (unsigned)info.wifi_sta_disconnected.reason);
  }, ARDUINO_EVENT_WIFI_STA_DISCONNECTED);
  WiFi.onEvent([](arduino_event_id_t, arduino_event_info_t) { plog("wifi got ip"); }, ARDUINO_EVENT_WIFI_STA_GOT_IP);
  Serial.printf("[proxy] Bluetooth proxy %s\n", g_mode == 0 ? "off" : g_mode == 1 ? "passive" : "active (experimental)");
}

bool ble_proxy_needs_ble() { return g_mode != 0; }
void ble_proxy_web_heartbeat() { g_webBeat = millis(); }

void ble_proxy_pause(bool paused) {
  g_paused = paused;
  if (!paused || !g_task) return;
  for (int i = 0; i < 100 && !g_pauseDone; ++i) delay(10);   // the task frees its buffers within one loop
  plog("paused for firmware update");
  Serial.printf("[proxy] %s for firmware update (heap %u)\n", g_pauseDone ? "paused" : "pause pending", (unsigned)ESP.getFreeHeap());
}

void ble_proxy_web_service(bool wifiUp) {
  IPAddress ip = WiFi.localIP();
  bool want = g_mode && g_bleReady && wifiUp && ip != IPAddress((uint32_t)0);
  uint32_t gen = eco_mdns_generation();
  if (!want) {
    if (g_mdnsOwn) { MDNS.end(); g_mdnsOwn = false; }
    else if (g_mdnsAdded && eco_mdns_up() && gen == g_mdnsGen) mdns_service_remove("_esphomelib", "_tcp");
    g_mdnsAdded = false;
    return;
  }
  if (eco_mdns_up()) {                    // the EcoTracker responder is up: ride along on it
    g_mdnsOwn = false;
    if (!g_mdnsAdded || gen != g_mdnsGen) { addMdnsService(); g_mdnsAdded = true; g_mdnsGen = gen; }
    return;
  }
  if (!g_mdnsOwn || gen != g_mdnsGen || ip != g_mdnsIp) {
    MDNS.end();
    if (!MDNS.begin(hostName().c_str())) { g_mdnsOwn = false; g_mdnsAdded = false; return; }
    MDNS.setInstanceName(hostName().c_str());
    addMdnsService();
    g_mdnsOwn = true; g_mdnsAdded = true; g_mdnsGen = eco_mdns_generation(); g_mdnsIp = ip;
  }
}

void ble_proxy_status() {
  uint32_t now = millis();
  if (now - g_rateMark >= 5000) {         // advertisements per second over the last >= 5 s
    uint32_t total = g_advTotal;
    if (g_rateMark) g_rate = (total - g_rateCount) * 1000 / (now - g_rateMark);
    g_rateMark = now; g_rateCount = total;
  }
  uint8_t mac[6];
  char bt[18];
  esp_read_mac(mac, ESP_MAC_BT);
  snprintf(bt, sizeof bt, "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  char raw[sizeof g_clientNames];
  portENTER_CRITICAL(&g_infoMux);
  memcpy(raw, g_clientNames, sizeof raw);
  portEXIT_CRITICAL(&g_infoMux);
  String names = raw;
  names.replace("\\", "\\\\"); names.replace("\"", "\\\"");
  String j = "{\"mode\":" + String(g_mode);
  j += ",\"running\":" + String(g_appliedMode && g_listening ? "true" : "false");
  j += ",\"scanning\":" + String(g_scanning ? "true" : "false");
  j += ",\"clients\":" + String(g_clients) + ",\"client_names\":\"" + names + "\"";
  j += ",\"subscribers\":" + String(g_subscribers);
  j += ",\"adverts\":" + String(g_advTotal) + ",\"dropped\":" + String(g_advDropped) + ",\"rate\":" + String(g_rate);
  j += ",\"connections\":" + String(g_connUsed) + ",\"limit\":" + String(MAX_CONN);
  j += ",\"active_supported\":" + String(OBI_PROXY_ACTIVE ? "true" : "false");
  j += ",\"duty\":" + String(g_duty);
  j += ",\"port\":" + String(API_PORT) + ",\"name\":\"" + hostName() + "\",\"mac\":\"" + String(bt) + "\"";
  j += ",\"reboot_required\":" + String(g_mode && !g_bleReady && !strcmp(g_error, "reboot") ? "true" : "false");
  j += ",\"error\":\"" + String(g_error) + "\"";
  j += ",\"free_heap\":" + String(ESP.getFreeHeap());
  j += ",\"min_free_heap\":" + String(esp_get_minimum_free_heap_size());
  j += ",\"alloc_fails\":" + String(g_allocFails);
  j += ",\"task_stack_free\":" + String(g_task ? uxTaskGetStackHighWaterMark(g_task) : 0) + "}";
  g_server->sendHeader("Cache-Control", "no-store");
  g_server->send(200, "application/json", j);
}

void ble_proxy_configure() {
  if (g_server->hasArg("duty")) {          // may come alone or together with mode
    String d = g_server->arg("duty");
    if (d != "0" && d != "1" && d != "2") { g_server->send(400, "application/json", "{\"error\":\"duty\"}"); return; }
    Preferences p;
    if (!p.begin("obiproxy", false) || p.putUChar("duty", uint8_t(d.toInt())) != 1) { p.end(); g_server->send(503, "application/json", "{\"error\":\"storage\"}"); return; }
    p.end();
    g_duty = uint8_t(d.toInt());
    if (!g_server->hasArg("mode")) { ble_proxy_status(); return; }
  }
  if (!g_server->hasArg("mode")) { g_server->send(400, "application/json", "{\"error\":\"mode\"}"); return; }
  String v = g_server->arg("mode");
  if (v != "0" && v != "1" && v != "2") { g_server->send(400, "application/json", "{\"error\":\"mode\"}"); return; }
  uint8_t mode = uint8_t(v.toInt());
  if (mode == 2 && !OBI_PROXY_ACTIVE) { g_server->send(400, "application/json", "{\"error\":\"active_unsupported\"}"); return; }
  Preferences p;
  if (!p.begin("obiproxy", false)) { g_server->send(503, "application/json", "{\"error\":\"storage\"}"); return; }
  bool ok = p.putUChar("mode", mode) == 1;
  p.end();
  if (!ok) { g_server->send(503, "application/json", "{\"error\":\"storage\"}"); return; }
  g_mode = mode;
  if (mode && ensureRuntime()) startBle();   // here on the web task, before the proxy task looks again
  plog("mode -> %u", (unsigned)mode);
  Serial.printf("[proxy] mode -> %u%s\n", mode, mode && !g_bleReady ? " (reboot required)" : "");
  ble_proxy_status();
}

void ble_proxy_log() {
  String t = "Bluetooth proxy event log (newest last). Entries survive crashes and resets, not power cuts.\n";
  t += "current boot #" + String(g_log.boot) + ": " + resetReasonText(esp_reset_reason()) + ", up " +
       String(millis() / 1000) + " s, heap " + String(ESP.getFreeHeap()) + " (min " +
       String(esp_get_minimum_free_heap_size()) + ")\n\n";
  LogEntry copy[sizeof g_log.e / sizeof g_log.e[0]];
  uint16_t n, head;
  portENTER_CRITICAL(&g_logMux);
  n = g_log.magic == LOG_MAGIC ? g_log.count : 0; head = g_log.head;
  memcpy(copy, g_log.e, sizeof copy);
  portEXIT_CRITICAL(&g_logMux);
  const uint16_t size = sizeof copy / sizeof copy[0];
  for (uint16_t i = 0; i < n; ++i) {
    const LogEntry &e = copy[(head + size - n + i) % size];
    char line[96];
    snprintf(line, sizeof line, "boot #%lu  %8.1f s  heap %6lu  low %6lu  %s\n", (unsigned long)e.boot, e.ms / 1000.0,
             (unsigned long)e.heap, (unsigned long)e.low, e.text);
    t += line;
  }
  g_server->sendHeader("Cache-Control", "no-store");
  g_server->send(200, "text/plain; charset=utf-8", t);
}

void ble_proxy_reset() {
  Preferences p;
  if (p.begin("obiproxy", false)) { p.clear(); p.end(); }
  g_mode = 0;
}

#endif  // OBI_BLE_PROXY
