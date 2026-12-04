// IP Safety Belt - TLS ClientHello inspection (spec 7.1, 7.3).
//
// Extracts the Server Name Indication from the first bytes a client sends on
// a TLS connection, and detects Encrypted Client Hello. With ECH the visible
// SNI is only the provider's public "outer" name, so callers must not use it
// for domain attribution. Nothing is decrypted.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ipsb {

struct ClientHelloInfo {
    std::optional<std::string> sni;  // normalized host name, if present and valid
    bool ech = false;                // encrypted_client_hello extension present
    std::vector<std::string> alpn;   // e.g. "h2", "http/1.1"
};

enum class ClientHelloResult {
    Ok,
    NotTls,      // first bytes are not a TLS handshake record
    Incomplete,  // looks like TLS but more bytes are needed
    Malformed,
};

// `data` is the start of the client->server TCP payload. A ClientHello may
// span several TLS records; records are reassembled up to 16 KiB.
ClientHelloResult parse_client_hello(const std::uint8_t* data, std::size_t size, ClientHelloInfo& out);

// Builds a minimal ClientHello for tests and tooling.
std::vector<std::uint8_t> build_client_hello(const std::string& sni, bool with_ech,
                                             const std::vector<std::string>& alpn = {});

}  // namespace ipsb
