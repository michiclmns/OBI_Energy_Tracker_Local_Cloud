// esphome_api.h — the part of the ESPHome native API a Bluetooth proxy needs, without any Arduino code.
// ------------------------------------------------------------------------------------------------------
// Home Assistant talks to ESPHome devices over a small protobuf protocol on TCP port 6053. Its Bluetooth
// integration can use any such device as a remote radio ("Bluetooth proxy"): the device forwards the raw
// BLE advertisements it hears, and -- in active mode -- opens GATT connections on Home Assistant's behalf.
// This file speaks that protocol well enough for exactly that role:
//
//   * plaintext framing (0x00, varint length, varint type, payload); no Noise encryption
//   * hello / device info / ping / disconnect, an empty entity list
//   * raw advertisement batches (BluetoothLERawAdvertisementsResponse, API 1.9+)
//   * active connections in the "v3" form Home Assistant uses when REMOTE_CACHING is advertised:
//     connect/disconnect, service discovery, read/write (characteristics and descriptors), notify
//
// Message numbers and field numbers follow esphome/components/api/api.proto. Everything that touches the
// radio is behind the Backend interface, so the same Session runs on the gateway (ble_proxy.cpp) and in
// the native test (tests/esphome_api_server.cpp), where the official aioesphomeapi client drives it.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace esphome_api {

// Message type ids (api.proto `option (id)`).
enum MessageType : uint32_t {
  HELLO_REQUEST = 1, HELLO_RESPONSE = 2, AUTHENTICATION_REQUEST = 3, AUTHENTICATION_RESPONSE = 4,
  DISCONNECT_REQUEST = 5, DISCONNECT_RESPONSE = 6, PING_REQUEST = 7, PING_RESPONSE = 8,
  DEVICE_INFO_REQUEST = 9, DEVICE_INFO_RESPONSE = 10, LIST_ENTITIES_REQUEST = 11,
  LIST_ENTITIES_DONE_RESPONSE = 19,
  SUBSCRIBE_BLE_ADVERTISEMENTS_REQUEST = 66, BLE_DEVICE_REQUEST = 68, BLE_DEVICE_CONNECTION_RESPONSE = 69,
  GATT_GET_SERVICES_REQUEST = 70, GATT_GET_SERVICES_RESPONSE = 71, GATT_GET_SERVICES_DONE_RESPONSE = 72,
  GATT_READ_REQUEST = 73, GATT_READ_RESPONSE = 74, GATT_WRITE_REQUEST = 75,
  GATT_READ_DESCRIPTOR_REQUEST = 76, GATT_WRITE_DESCRIPTOR_REQUEST = 77, GATT_NOTIFY_REQUEST = 78,
  GATT_NOTIFY_DATA_RESPONSE = 79, SUBSCRIBE_BLE_CONNECTIONS_FREE_REQUEST = 80,
  BLE_CONNECTIONS_FREE_RESPONSE = 81, GATT_ERROR_RESPONSE = 82, GATT_WRITE_RESPONSE = 83,
  GATT_NOTIFY_RESPONSE = 84, UNSUBSCRIBE_BLE_ADVERTISEMENTS_REQUEST = 87,
  BLE_RAW_ADVERTISEMENTS_RESPONSE = 93,
};

// BluetoothDeviceRequestType
enum DeviceRequest : uint32_t {
  REQUEST_CONNECT = 0, REQUEST_DISCONNECT = 1, REQUEST_PAIR = 2, REQUEST_UNPAIR = 3,
  REQUEST_CONNECT_V3_WITH_CACHE = 4, REQUEST_CONNECT_V3_WITHOUT_CACHE = 5, REQUEST_CLEAR_CACHE = 6,
};

// BluetoothProxyFeature bits (aioesphomeapi.model.BluetoothProxyFeature)
enum Feature : uint32_t {
  FEATURE_PASSIVE_SCAN = 1u << 0, FEATURE_ACTIVE_CONNECTIONS = 1u << 1, FEATURE_REMOTE_CACHING = 1u << 2,
  FEATURE_RAW_ADVERTISEMENTS = 1u << 5,
};

// SubscribeBluetoothLEAdvertisementsRequest.flags
constexpr uint32_t ADVERTISEMENT_FLAG_RAW = 1;

// API version reported in HelloResponse. 1.12 already has raw advertisements and short UUIDs; staying
// below 1.15 keeps the client reading the proxy feature flags from DeviceInfoResponse instead of asking
// for DeviceCapabilitiesResponse, which this server does not implement.
constexpr uint32_t API_VERSION_MAJOR = 1, API_VERSION_MINOR = 12;
// The client never needs more than a GATT write's worth; anything bigger is a broken or hostile peer.
constexpr size_t MAX_FRAME = 4096;
// ESPHome's own batch size (BLUETOOTH_PROXY_ADVERTISEMENT_BATCH_SIZE).
constexpr size_t ADVERTISEMENT_BATCH = 16;

// ---- protobuf encoding --------------------------------------------------------------------------------
class Writer {
 public:
  explicit Writer(std::string &out) : out_(out) {}
  void varint(uint64_t value);
  void key(uint32_t field, uint8_t wireType) { varint((uint64_t(field) << 3) | wireType); }
  void u32(uint32_t field, uint32_t value, bool force = false) { if (value || force) { key(field, 0); varint(value); } }
  void u64(uint32_t field, uint64_t value, bool force = false) { if (value || force) { key(field, 0); varint(value); } }
  void i32(uint32_t field, int32_t value) { if (value) { key(field, 0); varint(uint64_t(int64_t(value))); } }
  void s32(uint32_t field, int32_t value, bool force = false);
  void boolean(uint32_t field, bool value) { if (value) { key(field, 0); varint(1); } }
  void bytes(uint32_t field, const void *data, size_t size, bool force = false);
  void str(uint32_t field, const std::string &value, bool force = false) { bytes(field, value.data(), value.size(), force); }
  void packedU64(uint32_t field, const uint64_t *values, size_t count);
  void message(uint32_t field, const std::string &encoded) { bytes(field, encoded.data(), encoded.size(), true); }

 private:
  std::string &out_;
};

// ---- protobuf decoding --------------------------------------------------------------------------------
struct Field {
  uint32_t number = 0;
  uint8_t wireType = 0;
  uint64_t value = 0;                 // varint / fixed value
  const uint8_t *data = nullptr;      // length-delimited payload
  size_t size = 0;
};

class Reader {
 public:
  Reader(const uint8_t *data, size_t size) : p_(data), end_(data + size) {}
  bool next(Field &field);            // false at the end -- or on malformed input, see ok()
  bool ok() const { return ok_; }

 private:
  bool varint(uint64_t &value);
  const uint8_t *p_, *end_;
  bool ok_ = true;
};

// ---- data handed between Session and Backend ---------------------------------------------------------
struct Uuid {                         // short != 0: a 16/32-bit SIG UUID; otherwise the full 128-bit value
  uint32_t shortUuid = 0;
  uint64_t high = 0, low = 0;
};
struct GattDescriptor { Uuid uuid; uint16_t handle = 0; };
struct GattCharacteristic {
  Uuid uuid;
  uint16_t handle = 0;                // value handle, the one every read/write/notify refers to
  uint8_t properties = 0;
  std::vector<GattDescriptor> descriptors;
};
struct GattService {
  Uuid uuid;
  uint16_t handle = 0;                // start handle
  std::vector<GattCharacteristic> characteristics;
};

struct RawAdvertisement {
  uint64_t address = 0;               // MAC as a 48-bit integer, most significant byte first in the text form
  int8_t rssi = 0;
  uint8_t addressType = 0;            // 0 public, 1 random (NimBLE/HCI numbering)
  uint8_t size = 0;
  uint8_t data[62] = {};              // advertisement + scan response, as received
};

struct DeviceInfo {
  std::string name;                   // hostname-style, <= 31 chars, e.g. "obi-gateway-3af4c2"
  std::string friendlyName;
  std::string macAddress;             // "AA:BB:CC:DD:EE:FF"
  std::string bluetoothMacAddress;
  std::string model, manufacturer, projectName, projectVersion, compilationTime;
  std::string esphomeVersion = "2025.12.0";   // Home Assistant parses this as a version number
  std::string serverInfo;
  uint32_t features = 0;              // Feature bits; 0 = not a Bluetooth proxy (yet)
  uint32_t webserverPort = 80;
};

class Session;

// Everything that needs the radio. All calls arrive on the thread that feeds the Session; a backend may
// answer at once or later through the Session's send*() functions (same thread).
class Backend {
 public:
  virtual ~Backend() {}
  virtual void connectionsFree(Session &session) = 0;
  virtual void deviceRequest(Session &session, uint64_t address, uint32_t request, uint32_t addressType) = 0;
  virtual void getServices(Session &session, uint64_t address) = 0;
  virtual void read(Session &session, uint64_t address, uint16_t handle) = 0;
  virtual void write(Session &session, uint64_t address, uint16_t handle, bool response,
                     const uint8_t *data, size_t size) = 0;
  virtual void readDescriptor(Session &session, uint64_t address, uint16_t handle) = 0;
  virtual void writeDescriptor(Session &session, uint64_t address, uint16_t handle,
                               const uint8_t *data, size_t size) = 0;
  virtual void notify(Session &session, uint64_t address, uint16_t handle, bool enable) = 0;
  virtual void advertisementsSubscribed(Session &session, bool subscribed) = 0;
  virtual void closed(Session &session) = 0;   // drop everything this session still owns
};

// One TCP connection. Feed it the bytes that arrive, send whatever accumulates in `out`.
class Session {
 public:
  Session(const DeviceInfo &info, Backend &backend) : info_(info), backend_(backend) {}
  ~Session();

  // Returns false once the connection should be closed (protocol error, or the client said goodbye
  // and the goodbye has been queued in `out`).
  bool feed(const uint8_t *data, size_t size);

  std::string out;                    // encoded frames waiting for the socket
  const char *rejected = nullptr;     // why feed() closed the session (for the log)
  bool helloDone() const { return hello_; }
  bool advertisementsWanted() const { return hello_ && rawAdvertisements_; }
  const std::string &clientInfo() const { return clientInfo_; }

  void sendAdvertisements(const RawAdvertisement *advertisements, size_t count);
  void sendConnection(uint64_t address, bool connected, uint32_t mtu, int32_t error);
  void sendConnectionsFree(uint32_t free, uint32_t limit, const uint64_t *allocated, size_t count);
  void sendService(uint64_t address, const GattService &service);
  void sendServicesDone(uint64_t address);
  void sendRead(uint64_t address, uint16_t handle, const uint8_t *data, size_t size);
  void sendWritten(uint64_t address, uint16_t handle);
  void sendNotifyResponse(uint64_t address, uint16_t handle);
  void sendNotifyData(uint64_t address, uint16_t handle, const uint8_t *data, size_t size);
  void sendGattError(uint64_t address, uint16_t handle, int32_t error);
  void sendPing() { frame(PING_REQUEST, std::string()); }

 private:
  void frame(uint32_t type, const std::string &payload);
  bool handle(uint32_t type, const uint8_t *payload, size_t size);
  void deviceInfo();

  const DeviceInfo &info_;
  Backend &backend_;
  std::string in_;
  std::string clientInfo_;
  bool hello_ = false, rawAdvertisements_ = false, closed_ = false;
  bool shortUuids_ = false;           // client announced API >= 1.12, which knows short_uuid
};

// helpers shared with the backends
std::string formatMac(uint64_t address);   // 0xAABBCCDDEEFF -> "AA:BB:CC:DD:EE:FF"

}  // namespace esphome_api
