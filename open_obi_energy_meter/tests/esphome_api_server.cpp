// Native test server: the gateway's esphome_api::Session behind a real TCP socket, with a fake radio.
// tests/test_esphome_api.py starts it and talks to it with Home Assistant's own client (aioesphomeapi),
// so the wire format is checked by the code that has to accept it, not by a re-implementation.
//
//   esphome_api_server <port> <passive|active>
//
// Fake radio: one advertiser (11:22:33:44:55:66) and one connectable peripheral at the same address with
//   service 0x180F (start handle 1)
//     characteristic 0x2A19, value handle 3, read|notify, CCCD 0x2902 at handle 4
//   service 6e400001-b5a3-f393-e0a9-e50e24dcca9e (start handle 5)
//     characteristic 6e400002-..., value handle 7, write|write-without-response
#include "esphome_api.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <map>
#include <memory>

using namespace esphome_api;

static const uint64_t PEER = 0x112233445566ULL;

static uint64_t nowMs() {
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return uint64_t(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

struct FakeRadio : Backend {
  bool connected = false;
  Session *owner = nullptr;
  bool notifying = false;
  std::string written;

  void free(Session &s) {
    uint64_t used[1] = {PEER};
    s.sendConnectionsFree(connected ? 0 : 1, 1, used, connected ? 1 : 0);
  }
  void connectionsFree(Session &s) override { free(s); }
  void deviceRequest(Session &s, uint64_t address, uint32_t request, uint32_t) override {
    if (address != PEER) { s.sendConnection(address, false, 0, 0x0D); return; }
    if (request == REQUEST_CONNECT_V3_WITH_CACHE || request == REQUEST_CONNECT_V3_WITHOUT_CACHE) {
      connected = true; owner = &s;
      s.sendConnection(address, true, 247, 0);
    } else if (request == REQUEST_DISCONNECT) {
      connected = false; owner = nullptr; notifying = false;
      s.sendConnection(address, false, 0, 0);
    } else {
      s.sendConnection(address, connected, 0, -1);
      return;
    }
    free(s);
  }
  void getServices(Session &s, uint64_t address) override {
    if (!connected) { s.sendGattError(address, 0, 0x0E); return; }
    GattService battery;
    battery.uuid.shortUuid = 0x180F; battery.handle = 1;
    GattCharacteristic level;
    level.uuid.shortUuid = 0x2A19; level.handle = 3; level.properties = 0x02 | 0x10;
    GattDescriptor cccd; cccd.uuid.shortUuid = 0x2902; cccd.handle = 4;
    level.descriptors.push_back(cccd);
    battery.characteristics.push_back(level);
    GattService uart;
    uart.uuid.high = 0x6e400001b5a3f393ULL; uart.uuid.low = 0xe0a9e50e24dcca9eULL; uart.handle = 5;
    GattCharacteristic rx;
    rx.uuid.high = 0x6e400002b5a3f393ULL; rx.uuid.low = 0xe0a9e50e24dcca9eULL; rx.handle = 7;
    rx.properties = 0x04 | 0x08;
    uart.characteristics.push_back(rx);
    s.sendService(address, battery);
    s.sendService(address, uart);
    s.sendServicesDone(address);
  }
  void read(Session &s, uint64_t address, uint16_t handle) override {
    if (handle != 3) { s.sendGattError(address, handle, 0x01); return; }
    uint8_t level = 87;
    s.sendRead(address, handle, &level, 1);
  }
  void write(Session &s, uint64_t address, uint16_t handle, bool response, const uint8_t *data, size_t size) override {
    written.assign((const char *)data, size);
    if (response) s.sendWritten(address, handle);
  }
  void readDescriptor(Session &s, uint64_t address, uint16_t handle) override {
    uint8_t value[2] = {uint8_t(notifying ? 1 : 0), 0};
    s.sendRead(address, handle, value, 2);
  }
  void writeDescriptor(Session &s, uint64_t address, uint16_t handle, const uint8_t *data, size_t size) override {
    notifying = size >= 1 && (data[0] & 1);
    s.sendWritten(address, handle);
    if (notifying) { uint8_t level = 42; s.sendNotifyData(address, 3, &level, 1); }
  }
  void notify(Session &s, uint64_t address, uint16_t handle, bool) override { s.sendNotifyResponse(address, handle); }
  void advertisementsSubscribed(Session &, bool) override {}
  void closed(Session &s) override { if (owner == &s) { owner = nullptr; connected = false; notifying = false; } }
};

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  signal(SIGPIPE, SIG_IGN);
  bool active = !strcmp(argv[2], "active");
  DeviceInfo info;
  info.name = "obi-gateway-test";
  info.friendlyName = "OBI Gateway TEST";
  info.macAddress = "AA:BB:CC:00:11:22";
  info.bluetoothMacAddress = "AA:BB:CC:00:11:24";
  info.model = "native-test"; info.manufacturer = "Espressif";
  info.projectName = "open_obi.gateway"; info.projectVersion = "0.0.0";
  info.compilationTime = "test"; info.serverInfo = "Open OBI test";
  info.features = FEATURE_PASSIVE_SCAN | FEATURE_RAW_ADVERTISEMENTS;
  if (active) info.features |= FEATURE_ACTIVE_CONNECTIONS | FEATURE_REMOTE_CACHING;
  FakeRadio radio;

  int listener = socket(AF_INET, SOCK_STREAM, 0);
  int yes = 1;
  setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
  sockaddr_in addr = {};
  addr.sin_family = AF_INET; addr.sin_port = htons(atoi(argv[1])); addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(listener, (sockaddr *)&addr, sizeof addr) || listen(listener, 4)) { perror("bind"); return 1; }
  printf("ready\n"); fflush(stdout);

  std::map<int, std::unique_ptr<Session>> sessions;
  uint64_t lastAdv = 0;
  uint8_t counter = 0;
  for (;;) {
    std::vector<pollfd> fds;
    fds.push_back({listener, POLLIN, 0});
    for (auto &kv : sessions) fds.push_back({kv.first, short(POLLIN | (kv.second->out.empty() ? 0 : POLLOUT)), 0});
    poll(fds.data(), fds.size(), 20);
    if (fds[0].revents & POLLIN) {
      int c = accept(listener, nullptr, nullptr);
      if (c >= 0) sessions[c].reset(new Session(info, radio));
    }
    std::vector<int> drop;
    for (size_t i = 1; i < fds.size(); ++i) {
      Session &s = *sessions[fds[i].fd];
      if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
        uint8_t buf[2048];
        ssize_t n = recv(fds[i].fd, buf, sizeof buf, 0);
        if (n <= 0 || !s.feed(buf, size_t(n))) drop.push_back(fds[i].fd);
      }
    }
    if (nowMs() - lastAdv >= 100) {
      lastAdv = nowMs();
      RawAdvertisement a[2];
      a[0].address = PEER; a[0].rssi = -61; a[0].addressType = 0;
      // flags + complete local name "OBI-TEST" + manufacturer data with a rolling counter
      const uint8_t payload[] = {2, 0x01, 0x06, 9, 0x09, 'O', 'B', 'I', '-', 'T', 'E', 'S', 'T', 4, 0xFF, 0x34, 0x12, 0};
      memcpy(a[0].data, payload, sizeof payload); a[0].size = sizeof payload;
      a[0].data[sizeof payload - 1] = counter++;
      a[1] = a[0]; a[1].address = 0xC0FFEE000001ULL; a[1].addressType = 1; a[1].rssi = -90;
      for (auto &kv : sessions) if (kv.second->advertisementsWanted()) kv.second->sendAdvertisements(a, 2);
    }
    for (auto &kv : sessions) {
      Session &s = *kv.second;
      while (!s.out.empty()) {
        ssize_t n = send(kv.first, s.out.data(), s.out.size(), MSG_DONTWAIT);
        if (n <= 0) break;
        s.out.erase(0, size_t(n));
      }
    }
    for (int fd : drop) { sessions.erase(fd); close(fd); }
  }
}
