#pragma once
#ifdef USE_WISP_WEB
#include "wisp_port_forwarding.h"
#include "esphome/components/web_server_base/web_server_base.h"
namespace esphome::wisp_port_forwarding {
// Register before the native WebServer so only the root HTML is overridden.
// All native entity, event and OTA routes remain owned by ESPHome.
class WispLocalIndex : public Component, public AsyncWebHandler {
 public:
  void set_page(const uint8_t *page, size_t size) { page_ = page; size_ = size; }
  float get_setup_priority() const override { return setup_priority::WIFI; }
  void setup() override {
    web_server_base::global_web_server_base->add_handler(this);
  }
  bool canHandle(AsyncWebServerRequest *request) const override {
    char buf[AsyncWebServerRequest::URL_BUF_SIZE];
    return request->method() == HTTP_GET && request->url_to(buf) == "/";
  }
  void handleRequest(AsyncWebServerRequest *request) override {
    auto *response = request->beginResponse(200, "text/html", page_, size_);
    response->addHeader("Content-Encoding", "gzip");
    request->send(response);
  }
 private:
  const uint8_t *page_{nullptr};
  size_t size_{0};
};

class WispWebHandler : public AsyncWebHandler {
 public:
  explicit WispWebHandler(WispPortForwarding *parent) : parent_(parent) {}
  bool canHandle(AsyncWebServerRequest *request) const override {
    char buf[AsyncWebServerRequest::URL_BUF_SIZE];
    return request->url_to(buf) == "/wisp/api";
  }
  void handleRequest(AsyncWebServerRequest *request) override {
    if (request->method() == HTTP_GET) {
      auto data = parent_->web_snapshot();
      request->send(200, "application/json", data.c_str());
      return;
    }
    if (request->method() != HTTP_POST || request->arg("confirm") != "wisp") {
      request->send(400); return;
    }
    auto number = [request](const char *key, unsigned max) -> unsigned {
      auto s = request->arg(key);
      if (s.empty() || s.size()>5 || s.find_first_not_of("0123456789") != std::string::npos) return max+1;
      unsigned v=std::strtoul(s.c_str(),nullptr,10); return v;
    };
    auto action=request->arg("action");
    auto op=number("old_protocol",17), oe=number("old_port",65535);
    auto p=number("protocol",17), e=number("port",65535), d=number("dest",65535);
    auto enabled=request->arg("enabled");
    if ((action!="save" && action!="delete") || (op!=6 && op!=17 && op!=0) || oe>65535 ||
        (action=="save" && ((p!=6 && p!=17)||!e||e>65535||!d||d>65535||(enabled!="0"&&enabled!="1")))) {
      request->send(400); return;
    }
    if (!parent_->web_command(action,op,oe,p,e,request->arg("target"),d,enabled=="1")) {
      request->send(409); return;
    }
    request->send(200);
  }
 private:
  WispPortForwarding *parent_;
};
inline void register_wisp_web(WispPortForwarding *parent) {
  web_server_base::global_web_server_base->add_handler(new WispWebHandler(parent));
}
}
#endif
