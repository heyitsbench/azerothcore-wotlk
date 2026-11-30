/*
 * This file is part of the AzerothCore Project. See AUTHORS file for Copyright information
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef AZEROTHCORE_BNET_CRYPTO_H
#define AZEROTHCORE_BNET_CRYPTO_H

#include "ARC4.h"
#include "BigNumber.h"
#include "BnetSRP6.h"
#include "Define.h"
#include <array>
#include <cstddef>
#include <string>

namespace BattleNet
{
    using SessionKey64 = std::array<uint8, 64>;
    using WorldSessionKey40 = std::array<uint8, 40>;
    using SchnorrKey128 = std::array<uint8, 128>;

    // Exact 16-byte Aurora RC4 HMAC-SHA1 seeds from 3.3.5a Battle.net.dll (.rdata 0x2b2420 / 0x2b2430).
    extern std::array<uint8, 16> const kAuroraS2CSeed;
    extern std::array<uint8, 16> const kAuroraC2SSeed;

    // Exact 1024-bit Schnorr safe prime p (128B LE) & generator g = 4 from 2010 Blizzard Password.dll (0x3896d158).
    extern std::array<uint8, 128> const kBlizzard2010SchnorrP;
    extern uint8 const kBlizzard2010SchnorrG;

    // Default emulator Schnorr private key x (128B LE) for Auth::Prf 0x00 / 0x03 server proof signing.
    //
    // IMPORTANT: The official Blizzard Schnorr private key corresponding to the public key y_pub
    // hardcoded in 2010 Password.dll (0x3896d1e0) is currently unobtainable, as recovering it requires
    // solving a 1024-bit prime-field discrete logarithm modulo safe prime p (where q = (p-1)/2 is a
    // 1023-bit prime). This emulator keypair implements the exact Blizzard Schnorr protocol using
    // Blizzard's real group parameters (p, q, g=4, HMAC-SHA512) and matches Battle.net-prearxan.dll's
    // default public key; server operators may override it via BattleNet.SchnorrPrivateKey in
    // authserver.conf (and SET bnetSchnorrPubKey in the client's Config.wtf).
    extern SchnorrKey128 const kDefaultEmulatorSchnorrPrivateKey;

    bool ParseHexBytes128(std::string const& hex, SchnorrKey128& out);

    // Derives the 128-byte LE Schnorr public key y_pub = 4^x_priv mod p from a 128-byte LE private key.
    SchnorrKey128 DeriveSchnorrPublicKey(SchnorrKey128 const& privX);

    // Exact 40-byte WoW 3.3.5a World-Server Session Key derivation (Battle.net.dll 0x85810):
    //   WorldKey[0..19]  = HMAC-SHA1(K[0..63], "WoW\0" || LE32(clientSalt) || LE32(serverSalt))
    //   WorldKey[20..39] = HMAC-SHA1(K[0..63], "WoW\0" || LE32(serverSalt) || LE32(clientSalt))
    WorldSessionKey40 DeriveWoWSessionKey(SessionKey64 const& bnetSessionKey, uint32 clientSalt, uint32 serverSalt);

    // Wrapper around Acore::Crypto::ARC4 with Aurora HMAC-SHA1 key schedule and 1024-byte keystream drop.
    class AuroraStreamRC4
    {
    public:
        void InitAurora(std::array<uint8, 16> const& seed, SessionKey64 const& sessionKey);
        void Process(uint8* data, std::size_t len);
        [[nodiscard]] bool IsEnabled() const { return _enabled; }

    private:
        Acore::Crypto::ARC4 _rc4;
        bool _enabled = false;
    };

    // Per-session Blizzard 2010 Password.dll SRP-6a + 1024-bit Schnorr server proof state.
    class Srp6ServerState
    {
    public:
        void InitChallenge(std::string const& email, Salt32 const& salt, Verifier128 const& verifier,
            SchnorrKey128 const& schnorrPrivX);

        bool VerifyClientProof(uint8 const* clientA128, uint8 const* clientM1_32,
            uint8 const* clientChallenge128, SchnorrKey128 const& schnorrPrivX);

        [[nodiscard]] std::array<uint8, 32> const& GetAccountHashI() const { return _accountHashI; }
        [[nodiscard]] Salt32 const& GetSalt() const { return _salt; }
        [[nodiscard]] std::array<uint8, 128> const& GetServerB() const { return _serverB; }
        [[nodiscard]] std::array<uint8, 128> const& GetServerChallengeR() const { return _serverChallengeR; }
        [[nodiscard]] std::array<uint8, 32> const& GetServerM2() const { return _serverM2; }
        [[nodiscard]] std::array<uint8, 128> const& GetServerSignatureS() const { return _serverSignatureS; }
        [[nodiscard]] SessionKey64 const& GetSessionKey() const { return _sessionKey; }

    private:
        std::string _emailUpper;
        std::string _identityHex;
        std::array<uint8, 32> _accountHashI = {};
        Salt32 _salt = {};
        Verifier128 _verifier = {};
        std::array<uint8, 32> _serverPrivB = {};
        std::array<uint8, 128> _serverB = {};
        BigNumber _schnorrNonceK;
        std::array<uint8, 128> _serverChallengeR = {};
        std::array<uint8, 32> _serverM2 = {};
        std::array<uint8, 128> _serverSignatureS = {};
        SessionKey64 _sessionKey = {};
    };
}

#endif // AZEROTHCORE_BNET_CRYPTO_H
