// ===========================================================================
//  parity_sign.cpp
//  Signs the orders listed on stdin with this repository's signer and prints,
//  for each one, the EIP-712 domain separator, the order hash (orderID) and
//  the full signature as sent to the CLOB. sdk_parity.py compares the output
//  with the official Polymarket SDKs.
//
//  Input, one order per line, fields separated by spaces:
//    id exchange side type salt maker signer token_id maker_amount
//    taker_amount timestamp metadata builder
//  exchange: ctf | negrisk | v3     side: BUY | SELL     type: 0..3
//
//  Output, one line per order:  id domain_separator order_hash signature
//
//  Key: Hardhat #0, public, test only.
// ===========================================================================
#include <cstdio>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>

#include "crypto.hpp"
#include "order.hpp"

namespace {

constexpr char kTestKey[] = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
constexpr char kTestAddr[] = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

bool ParseExchange(const std::string& s, pm::Exchange* out) {
    if (s == "ctf") { *out = pm::Exchange::CtfExchange; return true; }
    if (s == "negrisk") { *out = pm::Exchange::NegRiskCtfExchange; return true; }
    if (s == "v3") { *out = pm::Exchange::ExchangeV3; return true; }
    return false;
}

}  // namespace

int main() {
    std::uint8_t key[32];
    std::string err;
    if (!pm::KeyFromHex(kTestKey, key, kTestAddr, &err)) {
        std::fprintf(stderr, "test key: %s\n", err.c_str());
        return 2;
    }
    std::string line;
    int bad = 0;
    while (std::getline(std::cin, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream in(line);
        std::string id, ex_s, side_s, meta, builder;
        int type = 0;
        pm::Order o;
        in >> id >> ex_s >> side_s >> type >> o.salt >> o.maker >> o.signer >> o.token_id >>
            o.maker_amount >> o.taker_amount >> o.timestamp >> meta >> builder;
        pm::Exchange ex{};
        if (!in || !ParseExchange(ex_s, &ex) || (side_s != "BUY" && side_s != "SELL") || type < 0 || type > 3) {
            std::fprintf(stderr, "bad input line: %s\n", line.c_str());
            ++bad;
            continue;
        }
        o.side = side_s == "BUY" ? pm::Side::Buy : pm::Side::Sell;
        o.signature_type = static_cast<pm::SignatureType>(type);
        o.metadata = meta;
        o.builder = builder;

        const pm::Eip712Constants& c = pm::ConstantsFor(ex);
        pm::OrderResult r = pm::SignOrder(o, ex, key);
        std::string sig;
        if (!c.ok || !r.ok || !pm::SignatureHex(r, &sig)) {
            std::printf("%s ERROR ERROR %s\n", id.c_str(), r.error.empty() ? "sign" : r.error.c_str());
            ++bad;
            continue;
        }
        const std::string ds = polymarket::crypto::ToHex(c.domain_separator.data(), 32, true);
        std::printf("%s %s %s %s\n", id.c_str(), ds.c_str(), r.digest_hex.c_str(), sig.c_str());
    }
    return bad == 0 ? 0 : 1;
}
