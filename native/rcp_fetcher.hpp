#pragma once
// SPDX-License-Identifier: MIT

#include <RemoteCommunicationKit/rcp.h>
#include <dlfcn.h>
#include <hilog/log.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace wv_hmos {

constexpr unsigned int kLogDomain = 0xD002;
constexpr const char* kLogTag = "WidevineHMOS";

struct RcpApi {
    decltype(&HMS_Rcp_CreateSession) createSession = nullptr;
    decltype(&HMS_Rcp_CloseSession) closeSession = nullptr;
    decltype(&HMS_Rcp_CreateRequest) createRequest = nullptr;
    decltype(&HMS_Rcp_DestroyRequest) destroyRequest = nullptr;
    decltype(&HMS_Rcp_CreateHeaders) createHeaders = nullptr;
    decltype(&HMS_Rcp_DestroyHeaders) destroyHeaders = nullptr;
    decltype(&HMS_Rcp_SetHeaderValue) setHeaderValue = nullptr;
    decltype(&HMS_Rcp_GetHeaderValue) getHeaderValue = nullptr;
    decltype(&HMS_Rcp_FetchSync) fetchSync = nullptr;
    decltype(&HMS_Rcp_CancelRequest) cancelRequest = nullptr;
    bool loaded = false;

    bool EnsureLoaded() {
        static std::once_flag once;
        std::call_once(once, [this] {
            void* lib = dlopen("librcp_c.so", RTLD_LAZY | RTLD_LOCAL);
            if (!lib) {
                OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag,
                    "dlopen librcp_c.so failed: %{public}s", dlerror());
                return;
            }
            loaded = Sym(lib, createSession, "HMS_Rcp_CreateSession") &&
                     Sym(lib, closeSession, "HMS_Rcp_CloseSession") &&
                     Sym(lib, createRequest, "HMS_Rcp_CreateRequest") &&
                     Sym(lib, destroyRequest, "HMS_Rcp_DestroyRequest") &&
                     Sym(lib, createHeaders, "HMS_Rcp_CreateHeaders") &&
                     Sym(lib, destroyHeaders, "HMS_Rcp_DestroyHeaders") &&
                     Sym(lib, setHeaderValue, "HMS_Rcp_SetHeaderValue") &&
                     Sym(lib, getHeaderValue, "HMS_Rcp_GetHeaderValue") &&
                     Sym(lib, fetchSync, "HMS_Rcp_FetchSync") &&
                     Sym(lib, cancelRequest, "HMS_Rcp_CancelRequest");
            if (loaded) {
                OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag, "librcp_c.so loaded cleanly");
            }
        });
        return loaded;
    }

    template <typename T>
    static bool Sym(void* lib, T& out, const char* name) {
        out = reinterpret_cast<T>(dlsym(lib, name));
        return out != nullptr;
    }
};

struct HttpRangeResult {
    int statusCode = 0;
    uint32_t errCode = 0;
    std::vector<uint8_t> data;
    bool ok() const { return (statusCode == 200 || statusCode == 206) && !data.empty(); }
};

// Dynamic HarmonyOS RemoteCommunicationKit (librcp_c.so) HTTP Range streaming fetcher.
// Supports in-flight cancellation on seek/teardown and single retry on transient errors.
class RcpFetcher {
public:
    static RcpFetcher& Instance() {
        static auto* inst = new RcpFetcher();
        return *inst;
    }

    Rcp_Session* EnsureSession() {
        std::lock_guard<std::mutex> lock(sessionMutex_);
        if (session_) return session_;
        if (!api_.EnsureLoaded()) return nullptr;

        std::memset(&reqCfg_, 0, sizeof(reqCfg_));
        reqCfg_.transferConfiguration.autoRedirect = true;
        reqCfg_.transferConfiguration.assumesHTTP3Capable = false;
        reqCfg_.transferConfiguration.timeout.connectMs = 10000;
        reqCfg_.transferConfiguration.timeout.transferMs = 25000;
        reqCfg_.proxyConfiguration.proxyType = RCP_PROXY_SYSTEM;
        reqCfg_.securityConfiguration.remoteValidationType = RCP_REMOTE_VALIDATION_SYSTEM;

        std::memset(&sessCfg_, 0, sizeof(sessCfg_));
        sessCfg_.type = RCP_SESSION_TYPE_HTTP;
        sessCfg_.requestConfiguration = &reqCfg_;
        sessCfg_.connectionConfiguration.maxConnectionsPerHost = 12;
        sessCfg_.connectionConfiguration.maxTotalConnections = 24;
        sessCfg_.connectionConfiguration.maxCacheConnections = 16;

        uint32_t errCode = 0;
        session_ = api_.createSession(&sessCfg_, &errCode);
        if (!session_ || errCode != 0) {
            OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag,
                "HMS_Rcp_CreateSession failed err=%{public}u", errCode);
            session_ = nullptr;
        }
        return session_;
    }

    void CancelRequest(Rcp_Request* req) {
        Rcp_Session* sess = EnsureSession();
        if (sess && req && api_.cancelRequest) {
            api_.cancelRequest(sess, req);
        }
    }

    HttpRangeResult FetchRange(const std::string& url,
                               int64_t start,
                               int64_t endInclusive,
                               const std::string& userAgent,
                               const std::string& customHeaderName,
                               const std::string& customHeaderValue,
                               std::atomic<bool>* cancelFlag,
                               std::mutex* reqMutex,
                               Rcp_Request** activeReqSlot) {
        HttpRangeResult out{};
        if (url.empty() || start < 0 || endInclusive < start) {
            out.errCode = 401;
            return out;
        }
        Rcp_Session* sess = EnsureSession();
        if (!sess) {
            out.errCode = 1007900002;
            return out;
        }

        for (int attempt = 0; attempt < 2; ++attempt) {
            if (cancelFlag && cancelFlag->load(std::memory_order_acquire)) {
                out.errCode = 1007900992;
                return out;
            }
            Rcp_Request* req = api_.createRequest(url.c_str());
            if (!req) {
                out.errCode = 1007900027;
                return out;
            }
            req->method = RCP_METHOD_GET;
            Rcp_Headers* ownedHdrs = nullptr;
            Rcp_Headers* hdrs = req->headers;
            if (!hdrs) {
                ownedHdrs = api_.createHeaders();
                hdrs = ownedHdrs;
                req->headers = ownedHdrs;
            }
            if (hdrs) {
                std::string rangeVal = "bytes=" + std::to_string(start) + "-" + std::to_string(endInclusive);
                api_.setHeaderValue(hdrs, "Range", rangeVal.c_str());
                if (!userAgent.empty()) {
                    api_.setHeaderValue(hdrs, "User-Agent", userAgent.c_str());
                }
                api_.setHeaderValue(hdrs, "Accept", "*/*");
                api_.setHeaderValue(hdrs, "Accept-Encoding", "identity");
                if (!customHeaderName.empty() && !customHeaderValue.empty()) {
                    api_.setHeaderValue(hdrs, customHeaderName.c_str(), customHeaderValue.c_str());
                }
            }

            if (reqMutex && activeReqSlot) {
                std::lock_guard<std::mutex> lock(*reqMutex);
                if (cancelFlag && cancelFlag->load(std::memory_order_acquire)) {
                    if (ownedHdrs) {
                        req->headers = nullptr;
                        api_.destroyHeaders(ownedHdrs);
                    }
                    api_.destroyRequest(req);
                    out.errCode = 1007900992;
                    return out;
                }
                *activeReqSlot = req;
            }

            uint32_t errCode = 0;
            Rcp_Response* resp = api_.fetchSync(sess, req, &errCode);

            if (reqMutex && activeReqSlot) {
                std::lock_guard<std::mutex> lock(*reqMutex);
                *activeReqSlot = nullptr;
            }

            out.statusCode = 0;
            out.errCode = errCode;
            out.data.clear();
            if (resp) {
                out.statusCode = static_cast<int>(resp->statusCode);
                if ((out.statusCode == 200 || out.statusCode == 206) && resp->body.buffer && resp->body.length > 0) {
                    out.data.resize(resp->body.length);
                    std::memcpy(out.data.data(), resp->body.buffer, resp->body.length);
                }
                if (resp->destroyResponse) {
                    resp->destroyResponse(resp);
                }
            }
            if (ownedHdrs) {
                req->headers = nullptr;
                api_.destroyHeaders(ownedHdrs);
            }
            api_.destroyRequest(req);

            if (out.ok()) {
                return out;
            }
            if (out.statusCode == 403 || out.statusCode == 404 || out.statusCode == 410) {
                // Non-retryable upstream status (e.g., expired CDN URL)
                return out;
            }
        }
        return out;
    }

private:
    RcpApi api_;
    std::mutex sessionMutex_;
    Rcp_Session* session_ = nullptr;
    Rcp_Configuration reqCfg_{};
    Rcp_SessionConfiguration sessCfg_{};
};

}  // namespace wv_hmos
