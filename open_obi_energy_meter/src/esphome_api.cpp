// esphome_api.cpp — see include/esphome_api.h. Portable C++11, no Arduino headers.
#include "esphome_api.h"

#include <stdio.h>

namespace esphome_api {

// ---------------------------------------------------------------------------------------------- Writer
void Writer::varint(uint64_t value) {
  while (value >= 0x80) { out_.push_back(char(uint8_t(value) | 0x80)); value >>= 7; }
  out_.push_back(char(uint8_t(value)));
}

void Writer::s32(uint32_t field, int32_t value, bool force) {
  if (!value && !force) return;
  key(field, 0);
  varint(uint32_t((uint32_t(value) << 1) ^ uint32_t(value >> 31)));   // zigzag
}

void Writer::bytes(uint32_t field, const void *data, size_t size, bool force) {
  if (!size && !force) return;
  key(field, 2);
  varint(size);
  out_.append(static_cast<const char *>(data), size);
}

void Writer::packedU64(uint32_t field, const uint64_t *values, size_t count) {
  if (!count) return;
  std::string packed;
  Writer w(packed);
  for (size_t i = 0; i < count; ++i) w.varint(values[i]);
  message(field, packed);
}

// ---------------------------------------------------------------------------------------------- Reader
bool Reader::varint(uint64_t &value) {
  value = 0;
  for (int shift = 0; shift < 64; shift += 7) {
    if (p_ >= end_) return ok_ = false;
    uint8_t byte = *p_++;
    value |= uint64_t(byte & 0x7F) << shift;
    if (!(byte & 0x80)) return true;
  }
  return ok_ = false;
}

bool Reader::next(Field &field) {
  if (!ok_ || p_ >= end_) return false;
  uint64_t key;
  if (!varint(key)) return false;
  field.number = uint32_t(key >> 3);
  field.wireType = uint8_t(key & 7);
  field.value = 0; field.data = nullptr; field.size = 0;
  switch (field.wireType) {
    case 0: return varint(field.value);
    case 1:
      if (end_ - p_ < 8) return ok_ = false;
      for (int i = 0; i < 8; ++i) field.value |= uint64_t(p_[i]) << (8 * i);
      p_ += 8; return true;
    case 2: {
      uint64_t size;
      if (!varint(size) || size > uint64_t(end_ - p_)) return ok_ = false;
      field.data = p_; field.size = size_t(size); p_ += size; return true;
    }
    case 5:
      if (end_ - p_ < 4) return ok_ = false;
      for (int i = 0; i < 4; ++i) field.value |= uint64_t(p_[i]) << (8 * i);
      p_ += 4; return true;
    default: return ok_ = false;
  }
}

// --------------------------------------------------------------------------------------------- helpers
std::string formatMac(uint64_t address) {
  char text[18];
  snprintf(text, sizeof text, "%02X:%02X:%02X:%02X:%02X:%02X",
           unsigned(address >> 40) & 0xFF, unsigned(address >> 32) & 0xFF, unsigned(address >> 24) & 0xFF,
           unsigned(address >> 16) & 0xFF, unsigned(address >> 8) & 0xFF, unsigned(address) & 0xFF);
  return text;
}

namespace {

// BluetoothGATTDescriptor / Characteristic / Service carry the UUID either as short_uuid (for the 16/32-bit
// SIG range, understood by clients from API 1.12 on) or as two uint64 halves, high first. Older clients
// (e.g. aioesphomeapi 36, API 1.10) only read the halves, so short UUIDs are expanded on the Bluetooth
// base UUID 0000xxxx-0000-1000-8000-00805f9b34fb for them -- the same rule ESPHome applies.
void uuidFields(Writer &w, const Uuid &uuid, uint32_t splitField, uint32_t shortField, bool shortOk) {
  if (uuid.shortUuid && shortOk) { w.u32(shortField, uuid.shortUuid); return; }
  uint64_t halves[2] = {uuid.high, uuid.low};
  if (uuid.shortUuid) { halves[0] = (uint64_t(uuid.shortUuid) << 32) | 0x00001000ULL; halves[1] = 0x800000805F9B34FBULL; }
  w.packedU64(splitField, halves, 2);
}

}  // namespace

// --------------------------------------------------------------------------------------------- Session
Session::~Session() {
  if (!closed_) backend_.closed(*this);
}

void Session::frame(uint32_t type, const std::string &payload) {
  Writer w(out);
  out.push_back('\0');                // plaintext preamble
  w.varint(payload.size());
  w.varint(type);
  out += payload;
}

bool Session::feed(const uint8_t *data, size_t size) {
  if (closed_) return false;
  in_.append(reinterpret_cast<const char *>(data), size);
  size_t pos = 0;
  bool keep = true;
  while (keep) {
    size_t avail = in_.size() - pos;
    if (!avail) break;
    const uint8_t *p = reinterpret_cast<const uint8_t *>(in_.data()) + pos;
    // 0x01 would start a Noise handshake: this server has no encryption key, so there is nothing to talk
    // about. Close instead of misreading ciphertext as frames.
    if (p[0] != 0) { rejected = "not plaintext"; keep = false; break; }
    // Read the two header varints by hand: Reader treats its input as fields, the header is not.
    uint64_t length = 0, type = 0;
    size_t used = 1;
    bool complete = false;
    for (int which = 0; which < 2; ++which) {
      uint64_t value = 0;
      int shift = 0;
      bool done = false;
      while (used < avail && shift < 35) {
        uint8_t byte = p[used++];
        value |= uint64_t(byte & 0x7F) << shift;
        shift += 7;
        if (!(byte & 0x80)) { done = true; break; }
      }
      if (!done) { if (shift >= 35) { rejected = "bad header"; keep = false; } break; }
      (which ? type : length) = value;
      complete = which == 1;
    }
    if (!keep) break;
    if (!complete) break;                                  // header still incomplete
    if (length > MAX_FRAME) { rejected = "frame too large"; keep = false; break; }
    if (avail - used < length) break;                      // payload still incomplete
    keep = handle(uint32_t(type), p + used, size_t(length));
    if (!keep && !rejected) rejected = "message";
    pos += used + size_t(length);
  }
  in_.erase(0, pos);
  if (in_.empty() && in_.capacity() > 1024) std::string().swap(in_);   // a std::string never gives memory back by itself
  if (!keep) { closed_ = true; backend_.closed(*this); }
  return keep;
}

void Session::deviceInfo() {
  std::string payload;
  Writer w(payload);
  w.str(2, info_.name, true);
  w.str(3, info_.macAddress, true);
  w.str(4, info_.esphomeVersion, true);
  w.str(5, info_.compilationTime, true);
  w.str(6, info_.model, true);
  w.str(8, info_.projectName);
  w.str(9, info_.projectVersion);
  w.u32(10, info_.webserverPort);
  w.str(12, info_.manufacturer, true);
  w.str(13, info_.friendlyName, true);
  w.u32(15, info_.features);
  w.str(18, info_.bluetoothMacAddress);
  frame(DEVICE_INFO_RESPONSE, payload);
}

bool Session::handle(uint32_t type, const uint8_t *payload, size_t size) {
  // Nothing but the greeting is accepted before the greeting.
  if (!hello_ && type != HELLO_REQUEST) return false;
  Reader r(payload, size);
  Field f;
  uint64_t address = 0;
  uint32_t u1 = 0, u2 = 0;
  bool flag = false;
  const uint8_t *data = nullptr;
  size_t dataSize = 0;

  switch (type) {
    case HELLO_REQUEST: {
      while (r.next(f)) {
        if (f.number == 1 && f.wireType == 2) clientInfo_.assign((const char *)f.data, f.size);
        else if (f.number == 2) u1 = uint32_t(f.value);           // client api_version_major
        else if (f.number == 3) u2 = uint32_t(f.value);           // client api_version_minor
      }
      shortUuids_ = u1 > 1 || (u1 == 1 && u2 >= 12);
      if (!r.ok()) return false;
      std::string out;
      Writer w(out);
      w.u32(1, API_VERSION_MAJOR, true);
      w.u32(2, API_VERSION_MINOR, true);
      w.str(3, info_.serverInfo, true);
      w.str(4, info_.name, true);
      frame(HELLO_RESPONSE, out);
      hello_ = true;
      return true;
    }
    case AUTHENTICATION_REQUEST:      // ConnectRequest: clients that log in (aioesphomeapi with login=True,
      frame(AUTHENTICATION_RESPONSE, std::string());   // e.g. 36.x) wait for this; empty = password OK
      return true;
    case DISCONNECT_REQUEST:
      frame(DISCONNECT_RESPONSE, std::string());
      return false;
    case DISCONNECT_RESPONSE:
      return false;
    case PING_REQUEST:
      frame(PING_RESPONSE, std::string());
      return true;
    case PING_RESPONSE:
      return true;
    case DEVICE_INFO_REQUEST:
      deviceInfo();
      return true;
    case LIST_ENTITIES_REQUEST:       // a pure proxy: no entities, only the radio
      frame(LIST_ENTITIES_DONE_RESPONSE, std::string());
      return true;
    case SUBSCRIBE_BLE_ADVERTISEMENTS_REQUEST:
      while (r.next(f)) if (f.number == 1) u1 = uint32_t(f.value);
      rawAdvertisements_ = (info_.features & FEATURE_PASSIVE_SCAN) && (u1 & ADVERTISEMENT_FLAG_RAW);
      backend_.advertisementsSubscribed(*this, rawAdvertisements_);
      return true;
    case UNSUBSCRIBE_BLE_ADVERTISEMENTS_REQUEST:
      rawAdvertisements_ = false;
      backend_.advertisementsSubscribed(*this, false);
      return true;
    default:
      break;
  }

  // ---- active connections --------------------------------------------------------------------------
  bool active = info_.features & FEATURE_ACTIVE_CONNECTIONS;
  switch (type) {
    case SUBSCRIBE_BLE_CONNECTIONS_FREE_REQUEST:
      if (active) backend_.connectionsFree(*this);
      else sendConnectionsFree(0, 0, nullptr, 0);
      return true;
    case BLE_DEVICE_REQUEST:
      while (r.next(f)) {
        if (f.number == 1) address = f.value;
        else if (f.number == 2) u1 = uint32_t(f.value);
        else if (f.number == 4) u2 = uint32_t(f.value);
      }
      if (!r.ok()) return false;
      if (active) backend_.deviceRequest(*this, address, u1, u2);
      else sendConnection(address, false, 0, -1);
      return true;
    case GATT_GET_SERVICES_REQUEST:
    case GATT_READ_REQUEST:
    case GATT_READ_DESCRIPTOR_REQUEST:
    case GATT_WRITE_REQUEST:
    case GATT_WRITE_DESCRIPTOR_REQUEST:
    case GATT_NOTIFY_REQUEST:
      while (r.next(f)) {
        if (f.number == 1) address = f.value;
        else if (f.number == 2) u1 = uint32_t(f.value);
        else if (type == GATT_WRITE_REQUEST && f.number == 3) flag = f.value != 0;
        else if (type == GATT_WRITE_REQUEST && f.number == 4 && f.wireType == 2) { data = f.data; dataSize = f.size; }
        else if (type == GATT_WRITE_DESCRIPTOR_REQUEST && f.number == 3 && f.wireType == 2) { data = f.data; dataSize = f.size; }
        else if (type == GATT_NOTIFY_REQUEST && f.number == 3) flag = f.value != 0;
      }
      if (!r.ok()) return false;
      if (!active) { sendGattError(address, uint16_t(u1), -1); return true; }
      if (u1 > 0xFFFF) { sendGattError(address, 0, -1); return true; }
      switch (type) {
        case GATT_GET_SERVICES_REQUEST: backend_.getServices(*this, address); break;
        case GATT_READ_REQUEST: backend_.read(*this, address, uint16_t(u1)); break;
        case GATT_READ_DESCRIPTOR_REQUEST: backend_.readDescriptor(*this, address, uint16_t(u1)); break;
        case GATT_WRITE_REQUEST: backend_.write(*this, address, uint16_t(u1), flag, data, dataSize); break;
        case GATT_WRITE_DESCRIPTOR_REQUEST: backend_.writeDescriptor(*this, address, uint16_t(u1), data, dataSize); break;
        default: backend_.notify(*this, address, uint16_t(u1), flag); break;
      }
      return true;
    default:
      return true;                    // everything else (states, services, logs, time, ...) is ignored
  }
}

// ------------------------------------------------------------------------------------------- responses
void Session::sendAdvertisements(const RawAdvertisement *advertisements, size_t count) {
  if (!count) return;
  std::string payload, item;
  Writer w(payload);
  for (size_t i = 0; i < count; ++i) {
    const RawAdvertisement &a = advertisements[i];
    item.clear();
    Writer iw(item);
    iw.u64(1, a.address, true);
    iw.s32(2, a.rssi, true);
    iw.u32(3, a.addressType);
    iw.bytes(4, a.data, a.size, true);
    w.message(1, item);
  }
  frame(BLE_RAW_ADVERTISEMENTS_RESPONSE, payload);
}

void Session::sendConnection(uint64_t address, bool connected, uint32_t mtu, int32_t error) {
  std::string payload;
  Writer w(payload);
  w.u64(1, address);
  w.boolean(2, connected);
  w.u32(3, mtu);
  w.i32(4, error);
  frame(BLE_DEVICE_CONNECTION_RESPONSE, payload);
}

void Session::sendConnectionsFree(uint32_t free, uint32_t limit, const uint64_t *allocated, size_t count) {
  std::string payload;
  Writer w(payload);
  w.u32(1, free);
  w.u32(2, limit);
  w.packedU64(3, allocated, count);
  frame(BLE_CONNECTIONS_FREE_RESPONSE, payload);
}

void Session::sendService(uint64_t address, const GattService &service) {
  std::string payload, svc, chr, dsc;
  Writer w(payload), sw(svc);
  w.u64(1, address);
  uuidFields(sw, service.uuid, 1, 4, shortUuids_);
  sw.u32(2, service.handle);
  for (const GattCharacteristic &c : service.characteristics) {
    chr.clear();
    Writer cw(chr);
    uuidFields(cw, c.uuid, 1, 5, shortUuids_);
    cw.u32(2, c.handle);
    cw.u32(3, c.properties);
    for (const GattDescriptor &d : c.descriptors) {
      dsc.clear();
      Writer dw(dsc);
      uuidFields(dw, d.uuid, 1, 3, shortUuids_);
      dw.u32(2, d.handle);
      cw.message(4, dsc);
    }
    sw.message(3, chr);
  }
  w.message(2, svc);
  frame(GATT_GET_SERVICES_RESPONSE, payload);
}

void Session::sendServicesDone(uint64_t address) {
  std::string payload;
  Writer(payload).u64(1, address);
  frame(GATT_GET_SERVICES_DONE_RESPONSE, payload);
}

void Session::sendRead(uint64_t address, uint16_t handle, const uint8_t *data, size_t size) {
  std::string payload;
  Writer w(payload);
  w.u64(1, address); w.u32(2, handle); w.bytes(3, data, size);
  frame(GATT_READ_RESPONSE, payload);
}

void Session::sendWritten(uint64_t address, uint16_t handle) {
  std::string payload;
  Writer w(payload);
  w.u64(1, address); w.u32(2, handle);
  frame(GATT_WRITE_RESPONSE, payload);
}

void Session::sendNotifyResponse(uint64_t address, uint16_t handle) {
  std::string payload;
  Writer w(payload);
  w.u64(1, address); w.u32(2, handle);
  frame(GATT_NOTIFY_RESPONSE, payload);
}

void Session::sendNotifyData(uint64_t address, uint16_t handle, const uint8_t *data, size_t size) {
  std::string payload;
  Writer w(payload);
  w.u64(1, address); w.u32(2, handle); w.bytes(3, data, size);
  frame(GATT_NOTIFY_DATA_RESPONSE, payload);
}

void Session::sendGattError(uint64_t address, uint16_t handle, int32_t error) {
  std::string payload;
  Writer w(payload);
  w.u64(1, address); w.u32(2, handle); w.i32(3, error);
  frame(GATT_ERROR_RESPONSE, payload);
}

}  // namespace esphome_api
