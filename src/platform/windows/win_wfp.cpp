#include "platform/windows/win_wfp.hpp"

#include <cstring>

#include "platform/windows/win_util.hpp"

#ifdef _MSC_VER
#include <initguid.h>  // defines the SDK's FWPM_* GUIDs for the self-test
#endif
#include <fwpmu.h>

#ifndef FWPM_SESSION_FLAG_DYNAMIC
#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001
#endif
#ifndef FWP_E_FILTER_NOT_FOUND
#define FWP_E_FILTER_NOT_FOUND ((HRESULT)0x80320003L)
#endif
#ifndef RPC_C_AUTHN_DEFAULT
#define RPC_C_AUTHN_DEFAULT 0xFFFFFFFFL
#endif

namespace ipsb::win {

namespace {

// Well-known WFP identifiers (fwpmu.h). MinGW headers do not define them,
// so they are spelled out here and checked against the SDK by the self-test.
constexpr GUID kLayerConnectV4 = {0xc38d57d1, 0x05a7, 0x4c33, {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}};
constexpr GUID kLayerConnectV6 = {0x4a72393b, 0x319f, 0x44bc, {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}};
constexpr GUID kCondRemoteAddress = {0xb235ae9a, 0x1d64, 0x49b8, {0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}};
constexpr GUID kCondLocalInterface = {0x4cd62a49, 0x59c3, 0x4969, {0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}};

// IP Safety Belt's own sublayer.
constexpr GUID kSublayer = {0xf5e2ff8f, 0x8b90, 0x4c67, {0xa7, 0x28, 0xf6, 0xac, 0x5c, 0x68, 0x1d, 0x96}};

constexpr std::uint8_t kBlockWeight = 2;
constexpr std::uint8_t kPermitWeight = 10;

HANDLE engine_handle(void* p) { return static_cast<HANDLE>(p); }

void set_remote(FWPM_FILTER_CONDITION0& c, const IpAddress& a, FWP_BYTE_ARRAY16& v6_storage) {
    c.fieldKey = kCondRemoteAddress;
    c.matchType = FWP_MATCH_EQUAL;
    if (a.is_v4()) {
        const auto* b = a.data();
        c.conditionValue.type = FWP_UINT32;
        c.conditionValue.uint32 = (UINT32(b[0]) << 24) | (UINT32(b[1]) << 16) | (UINT32(b[2]) << 8) | UINT32(b[3]);
    } else {
        std::memcpy(v6_storage.byteArray16, a.data(), 16);
        c.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        c.conditionValue.byteArray16 = &v6_storage;
    }
}

}  // namespace

WfpEnforcer::~WfpEnforcer() { close(); }

bool WfpEnforcer::open(std::string* error) {
    if (engine_) return true;
    FWPM_SESSION0 session{};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = const_cast<wchar_t*>(L"IP Safety Belt");
    session.displayData.description = const_cast<wchar_t*>(L"Route-aware domain blocking (dynamic session)");
    session.txnWaitTimeoutInMSec = 5000;

    HANDLE engine = nullptr;
    DWORD rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, &session, &engine);
    if (rc != ERROR_SUCCESS) {
        if (error) *error = "FwpmEngineOpen0 failed: " + error_message(rc);
        return false;
    }
    engine_ = engine;

    FWPM_SUBLAYER0 sub{};
    sub.subLayerKey = kSublayer;
    sub.displayData.name = const_cast<wchar_t*>(L"IP Safety Belt");
    sub.displayData.description = const_cast<wchar_t*>(L"Blocks configured domains outside trusted VPN interfaces");
    sub.weight = 0x0100;
    rc = FwpmSubLayerAdd0(engine, &sub, nullptr);
    if (rc != ERROR_SUCCESS) {
        if (error)
            *error = "FwpmSubLayerAdd0 failed: " + error_message(rc) +
                     (rc == ERROR_ACCESS_DENIED ? " - run as administrator"
                                                : " - is another ipsb-netdiag enforce instance running?");
        close();
        return false;
    }
    return true;
}

void WfpEnforcer::close() {
    if (engine_) {
        // Closing a dynamic session deletes its sublayer and all its filters.
        FwpmEngineClose0(engine_handle(engine_));
        engine_ = nullptr;
    }
    installed_.clear();
}

bool WfpEnforcer::add_entry(const BlockEntry& e, Installed& out, std::string* error) {
    out.entry = e;
    out.filter_ids.clear();
    const GUID& layer = e.address.is_v4() ? kLayerConnectV4 : kLayerConnectV6;

    FWP_BYTE_ARRAY16 v6{};
    FWPM_FILTER_CONDITION0 cond[2]{};
    set_remote(cond[0], e.address, v6);

    FWPM_FILTER0 f{};
    f.displayData.name = const_cast<wchar_t*>(L"IP Safety Belt: block configured domain");
    f.layerKey = layer;
    f.subLayerKey = kSublayer;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = kBlockWeight;
    f.numFilterConditions = 1;
    f.filterCondition = cond;
    f.action.type = FWP_ACTION_BLOCK;
    UINT64 id = 0;
    DWORD rc = FwpmFilterAdd0(engine_handle(engine_), &f, nullptr, &id);
    if (rc != ERROR_SUCCESS) {
        if (error) *error = "FwpmFilterAdd0 (block " + e.address.to_string() + ") failed: " + error_message(rc);
        return false;
    }
    out.filter_ids.push_back(id);

    for (std::uint64_t luid : e.permitted_luids) {
        UINT64 luid_value = luid;
        cond[1].fieldKey = kCondLocalInterface;
        cond[1].matchType = FWP_MATCH_EQUAL;
        cond[1].conditionValue.type = FWP_UINT64;
        cond[1].conditionValue.uint64 = &luid_value;
        FWPM_FILTER0 p = f;
        p.displayData.name = const_cast<wchar_t*>(L"IP Safety Belt: permit via trusted VPN");
        p.weight.uint8 = kPermitWeight;
        p.numFilterConditions = 2;
        p.action.type = FWP_ACTION_PERMIT;
        rc = FwpmFilterAdd0(engine_handle(engine_), &p, nullptr, &id);
        if (rc != ERROR_SUCCESS) {
            if (error) *error = "FwpmFilterAdd0 (permit " + e.address.to_string() + ") failed: " + error_message(rc);
            return false;
        }
        out.filter_ids.push_back(id);
    }
    return true;
}

bool WfpEnforcer::remove_entry(const Installed& i, std::string* error) {
    for (auto id : i.filter_ids) {
        DWORD rc = FwpmFilterDeleteById0(engine_handle(engine_), id);
        if (rc != ERROR_SUCCESS && rc != static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) {
            if (error) *error = "FwpmFilterDeleteById0 failed: " + error_message(rc);
            return false;
        }
    }
    return true;
}

bool WfpEnforcer::apply(const std::vector<BlockEntry>& desired, PlanDiff* diff_out, std::string* error) {
    if (!engine_) {
        if (error) *error = "WFP engine is not open";
        return false;
    }
    PlanDiff diff = diff_plans(installed(), desired);
    if (diff_out) *diff_out = diff;
    if (diff.added.empty() && diff.removed.empty() && diff.changed.empty()) return true;

    DWORD rc = FwpmTransactionBegin0(engine_handle(engine_), 0);
    if (rc != ERROR_SUCCESS) {
        if (error) *error = "FwpmTransactionBegin0 failed: " + error_message(rc);
        return false;
    }
    std::map<IpAddress, Installed> next = installed_;
    bool ok = true;
    // Changed entries are replaced. Inside one transaction there is never a
    // moment where the address is unblocked.
    for (const auto& e : diff.removed) {
        ok = ok && remove_entry(next.at(e.address), error);
        next.erase(e.address);
    }
    for (const auto& e : diff.changed) {
        ok = ok && remove_entry(next.at(e.address), error);
        Installed fresh;
        ok = ok && add_entry(e, fresh, error);
        next[e.address] = fresh;
    }
    for (const auto& e : diff.added) {
        Installed fresh;
        ok = ok && add_entry(e, fresh, error);
        next[e.address] = fresh;
    }
    if (!ok) {
        FwpmTransactionAbort0(engine_handle(engine_));
        return false;
    }
    rc = FwpmTransactionCommit0(engine_handle(engine_));
    if (rc != ERROR_SUCCESS) {
        if (error) *error = "FwpmTransactionCommit0 failed: " + error_message(rc);
        FwpmTransactionAbort0(engine_handle(engine_));
        return false;
    }
    installed_ = std::move(next);
    return true;
}

std::vector<BlockEntry> WfpEnforcer::installed() const {
    std::vector<BlockEntry> out;
    for (const auto& [addr, i] : installed_) out.push_back(i.entry);
    return out;
}

std::size_t WfpEnforcer::filter_count() const {
    std::size_t n = 0;
    for (const auto& [addr, i] : installed_) n += i.filter_ids.size();
    return n;
}

std::string wfp_constants_selftest() {
#ifdef _MSC_VER
    std::string out;
    if (!IsEqualGUID(kLayerConnectV4, FWPM_LAYER_ALE_AUTH_CONNECT_V4)) out += "FWPM_LAYER_ALE_AUTH_CONNECT_V4 ";
    if (!IsEqualGUID(kLayerConnectV6, FWPM_LAYER_ALE_AUTH_CONNECT_V6)) out += "FWPM_LAYER_ALE_AUTH_CONNECT_V6 ";
    if (!IsEqualGUID(kCondRemoteAddress, FWPM_CONDITION_IP_REMOTE_ADDRESS)) out += "FWPM_CONDITION_IP_REMOTE_ADDRESS ";
    if (!IsEqualGUID(kCondLocalInterface, FWPM_CONDITION_IP_LOCAL_INTERFACE)) out += "FWPM_CONDITION_IP_LOCAL_INTERFACE ";
    return out.empty() ? out : "mismatched WFP GUIDs: " + out;
#else
    return "";
#endif
}

}  // namespace ipsb::win
