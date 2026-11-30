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

#include "BnetCrypto.h"
#include "CryptoHash.h"
#include "CryptoRandom.h"
#include "HMAC.h"
#include <cstring>

namespace BattleNet
{
    std::array<uint8, 16> const kAuroraS2CSeed =
    {
        0x68, 0xE0, 0xC7, 0x2E, 0xDD, 0xD6, 0xD2, 0xF3,
        0x1E, 0x5A, 0xB1, 0x55, 0xB1, 0x8B, 0x63, 0x1E
    };

    std::array<uint8, 16> const kAuroraC2SSeed =
    {
        0xDE, 0xA9, 0x65, 0xAE, 0x54, 0x3A, 0x1E, 0x93,
        0x9E, 0x69, 0x0C, 0xAA, 0x68, 0xDE, 0x78, 0x39
    };

    std::array<uint8, 128> const kBlizzard2010SchnorrP =
    {
        0xA3, 0x48, 0xF5, 0xDC, 0xFB, 0x38, 0x2D, 0x0B, 0x88, 0xA3, 0xC9, 0x32, 0xE9, 0x31, 0x58, 0x15,
        0x6E, 0x98, 0x17, 0x73, 0x3B, 0xF0, 0xA4, 0x02, 0x8E, 0x0E, 0xC4, 0x32, 0x0B, 0x9B, 0xE1, 0x3A,
        0xDB, 0x6B, 0x4F, 0x04, 0x4C, 0x0E, 0xF1, 0x11, 0xD3, 0xFF, 0x27, 0x92, 0xED, 0xC4, 0x08, 0xFB,
        0x7B, 0x42, 0x4D, 0x49, 0xE5, 0x72, 0xEC, 0xB5, 0x6D, 0x9D, 0x2A, 0x96, 0x55, 0x85, 0x44, 0x45,
        0xED, 0x75, 0x68, 0x13, 0xAC, 0x7C, 0x18, 0xB7, 0xB6, 0xCC, 0xB8, 0x53, 0x79, 0x47, 0x73, 0x9B,
        0x19, 0x95, 0x5F, 0x8F, 0x18, 0xBA, 0x4F, 0xCA, 0xC5, 0xDD, 0xDF, 0xA1, 0xF1, 0xCD, 0x0F, 0x5D,
        0x6B, 0xA2, 0xBA, 0xEB, 0x6D, 0x51, 0x33, 0xA6, 0x9A, 0xC2, 0xBE, 0x34, 0x50, 0xDA, 0xA1, 0x70,
        0x2B, 0xB2, 0xDA, 0x7E, 0xA5, 0xFF, 0xA3, 0x67, 0x43, 0x10, 0x80, 0x24, 0x86, 0x63, 0x34, 0x8D
    };

    uint8 const kBlizzard2010SchnorrG = 4;

    // Default emulator Schnorr private key (128B LE).
    // The official Blizzard private Schnorr key matching 2010 Password.dll's hardcoded y_pub (0x3896d1e0)
    // is currently unobtainable (1024-bit safe-prime discrete logarithm). Overridable via authserver.conf.
    SchnorrKey128 const kDefaultEmulatorSchnorrPrivateKey =
    {
        0xE7, 0xF8, 0x9D, 0x42, 0x37, 0x27, 0x9A, 0x5C, 0xA9, 0x37, 0x62, 0xA2, 0x5F, 0x10, 0xAF, 0x09,
        0x02, 0xB0, 0xA9, 0xF3, 0x02, 0x87, 0x94, 0xA3, 0x3B, 0xD7, 0x54, 0xEE, 0x35, 0x07, 0xBB, 0xBA,
        0x5A, 0xD6, 0x90, 0x48, 0xE5, 0xE1, 0x88, 0x22, 0x30, 0x4E, 0x1A, 0xB0, 0xBA, 0xCC, 0x2A, 0x1A,
        0xEC, 0x46, 0x06, 0xEF, 0xC5, 0x70, 0x63, 0x5C, 0x70, 0x2E, 0x9F, 0xE9, 0x6C, 0xCF, 0xDF, 0xE2,
        0xA0, 0x47, 0xDE, 0x24, 0x18, 0x03, 0x1D, 0xFF, 0x78, 0x27, 0x59, 0x1A, 0xD3, 0x59, 0x72, 0xAC,
        0x32, 0x68, 0xAD, 0x0E, 0x90, 0x24, 0x44, 0x1B, 0x43, 0x81, 0x80, 0x0A, 0xCF, 0x83, 0xB6, 0x3D,
        0x72, 0xB5, 0x32, 0xE7, 0x66, 0x18, 0x35, 0x06, 0x2C, 0xBE, 0xEC, 0x6D, 0x2E, 0x4D, 0x6B, 0x8E,
        0x3B, 0x68, 0x42, 0xDE, 0xBF, 0x46, 0x37, 0x02, 0x34, 0xE8, 0xF0, 0x13, 0x32, 0xD2, 0x38, 0x07
    };

    namespace
    {
        void ComputeInterleavedSessionKey(uint8 const* sData, std::size_t sLen, SessionKey64& outK)
        {
            if (sLen & 1)
            {
                ++sData;
                --sLen;
            }

            std::size_t half = sLen / 2;
            if (half > 128)
                half = 128;

            uint8 evenBuf[128];
            uint8 oddBuf[128];
            for (std::size_t i = 0; i < half; ++i)
            {
                evenBuf[i] = sData[i * 2];
                oddBuf[i] = sData[i * 2 + 1];
            }

            auto hEven = Acore::Crypto::SHA256::GetDigestOf(evenBuf, half);
            auto hOdd = Acore::Crypto::SHA256::GetDigestOf(oddBuf, half);
            for (std::size_t i = 0; i < 32; ++i)
            {
                outK[i * 2] = hEven[i];
                outK[i * 2 + 1] = hOdd[i];
            }
        }
    }

    bool ParseHexBytes128(std::string const& hex, SchnorrKey128& out)
    {
        if (hex.size() != 256)
            return false;

        for (std::size_t i = 0; i < 128; ++i)
        {
            auto nibble = [](char c) -> int
            {
                if (c >= '0' && c <= '9')
                    return c - '0';

                if (c >= 'a' && c <= 'f')
                    return c - 'a' + 10;

                if (c >= 'A' && c <= 'F')
                    return c - 'A' + 10;

                return -1;
            };

            int hi = nibble(hex[i * 2]);
            int lo = nibble(hex[i * 2 + 1]);
            if (hi < 0 || lo < 0)
                return false;

            out[i] = static_cast<uint8>((hi << 4) | lo);
        }

        return true;
    }

    SchnorrKey128 DeriveSchnorrPublicKey(SchnorrKey128 const& privX)
    {
        BigNumber bnP(kBlizzard2010SchnorrP, true);
        BigNumber bnG(static_cast<uint32>(kBlizzard2010SchnorrG));
        BigNumber bnX(privX, true);
        BigNumber bnY = bnG.ModExp(bnX, bnP);
        return bnY.ToByteArray<128>(true);
    }

    WorldSessionKey40 DeriveWoWSessionKey(SessionKey64 const& bnetSessionKey, uint32 clientSalt, uint32 serverSalt)
    {
        std::array<uint8, 12> buf1 = {};
        std::array<uint8, 12> buf2 = {};

        // FourCC("WoW") = 0x00576F57 stored little-endian: 'W', 'o', 'W', 0
        buf1[0] = 'W';
        buf1[1] = 'o';
        buf1[2] = 'W';
        buf1[3] = 0;
        buf1[4] = static_cast<uint8>(clientSalt & 0xFF);
        buf1[5] = static_cast<uint8>((clientSalt >> 8) & 0xFF);
        buf1[6] = static_cast<uint8>((clientSalt >> 16) & 0xFF);
        buf1[7] = static_cast<uint8>((clientSalt >> 24) & 0xFF);
        buf1[8] = static_cast<uint8>(serverSalt & 0xFF);
        buf1[9] = static_cast<uint8>((serverSalt >> 8) & 0xFF);
        buf1[10] = static_cast<uint8>((serverSalt >> 16) & 0xFF);
        buf1[11] = static_cast<uint8>((serverSalt >> 24) & 0xFF);

        buf2[0] = 'W';
        buf2[1] = 'o';
        buf2[2] = 'W';
        buf2[3] = 0;
        std::memcpy(buf2.data() + 4, buf1.data() + 8, 4);
        std::memcpy(buf2.data() + 8, buf1.data() + 4, 4);

        auto firstHalf = Acore::Crypto::HMAC_SHA1::GetDigestOf(bnetSessionKey, buf1);
        auto secondHalf = Acore::Crypto::HMAC_SHA1::GetDigestOf(bnetSessionKey, buf2);

        WorldSessionKey40 out = {};
        std::memcpy(out.data(), firstHalf.data(), 20);
        std::memcpy(out.data() + 20, secondHalf.data(), 20);
        return out;
    }

    void AuroraStreamRC4::InitAurora(std::array<uint8, 16> const& seed, SessionKey64 const& sessionKey)
    {
        auto rc4Key = Acore::Crypto::HMAC_SHA1::GetDigestOf(seed, sessionKey);
        _rc4.Init(rc4Key);

        std::array<uint8, 1024> dropBuf = {};
        _rc4.UpdateData(dropBuf);
        _enabled = true;
    }

    void AuroraStreamRC4::Process(uint8* data, std::size_t len)
    {
        if (!_enabled || !data || len == 0)
            return;

        _rc4.UpdateData(data, len);
    }

    void Srp6ServerState::InitChallenge(std::string const& email, Salt32 const& salt, Verifier128 const& verifier,
        SchnorrKey128 const& /*schnorrPrivX*/)
    {
        _emailUpper = ToUpperAscii(email);
        _accountHashI = Acore::Crypto::SHA256::GetDigestOf(_emailUpper);
        _identityHex = BytesToUpperHex(_accountHashI.data(), _accountHashI.size());
        _salt = salt;
        _verifier = verifier;

        Acore::Crypto::GetRandomBytes(_serverPrivB);
        _serverPrivB[31] |= 0x80;

        BigNumber bnN(kBlizzard2010SrpN, true);
        BigNumber bnG(static_cast<uint32>(kBlizzard2010SrpG));
        BigNumber bnV(_verifier, true);
        BigNumber bnPrivB(_serverPrivB, true);

        // k = FromLE(SHA256(N_le[128] || g[1]))  (Password.dll 0x389611ca)
        Acore::Crypto::SHA256 kHasher;
        kHasher.UpdateData(kBlizzard2010SrpN);
        kHasher.UpdateData(&kBlizzard2010SrpG, 1);
        kHasher.Finalize();
        BigNumber bnK(kHasher.GetDigest(), true);

        // B = (k*v + g^b) mod N (128B LE)
        BigNumber bnB = ((bnK * bnV) + bnG.ModExp(bnPrivB, bnN)) % bnN;
        _serverB = bnB.ToByteArray<128>(true);

        // Schnorr commitment r_sig = 4^k mod p (128B LE), k in [2, q - 2] where q = (p - 1) / 2
        BigNumber bnP(kBlizzard2010SchnorrP, true);
        BigNumber bnQ = bnP / BigNumber(2u);
        BigNumber bnSchnorrG(static_cast<uint32>(kBlizzard2010SchnorrG));

        std::array<uint8, 128> randK = {};
        Acore::Crypto::GetRandomBytes(randK);
        _schnorrNonceK = (BigNumber(randK, true) % (bnQ - BigNumber(3u))) + BigNumber(2u);

        BigNumber bnR = bnSchnorrG.ModExp(_schnorrNonceK, bnP);
        _serverChallengeR = bnR.ToByteArray<128>(true);
    }

    bool Srp6ServerState::VerifyClientProof(uint8 const* clientA128, uint8 const* clientM1_32,
        uint8 const* clientChallenge128, SchnorrKey128 const& schnorrPrivX)
    {
        if (!clientA128 || !clientM1_32 || !clientChallenge128)
            return false;

        BigNumber bnN(kBlizzard2010SrpN, true);
        BigNumber bnA;
        bnA.SetBinary(clientA128, 128, true);
        if (bnA.IsZero() || (bnA % bnN).IsZero())
            return false;

        // u = FromLE(SHA256(A_le[128] || B_le[128]))  (Password.dll 0x389616a7)
        Acore::Crypto::SHA256 uHasher;
        uHasher.UpdateData(clientA128, 128);
        uHasher.UpdateData(_serverB);
        uHasher.Finalize();
        BigNumber bnU(uHasher.GetDigest(), true);
        if (bnU.IsZero())
            return false;

        BigNumber bnV(_verifier, true);
        BigNumber bnPrivB(_serverPrivB, true);

        // S = (A * v^u mod N)^b mod N
        BigNumber bnBase = (bnA * bnV.ModExp(bnU, bnN)) % bnN;
        BigNumber bnS = bnBase.ModExp(bnPrivB, bnN);

        auto sBytes = bnS.ToByteArray<128>(true);
        std::size_t sLen = 128;
        while (sLen > 1 && sBytes[sLen - 1] == 0)
            --sLen;

        ComputeInterleavedSessionKey(sBytes.data(), sLen, _sessionKey);

        // M1 = SHA256((H(N) XOR H(g)) || H(idHex) || s || A || B || K)  (Password.dll 0x389617dc)
        auto hN = Acore::Crypto::SHA256::GetDigestOf(kBlizzard2010SrpN);
        auto hG = Acore::Crypto::SHA256::GetDigestOf(&kBlizzard2010SrpG, 1);
        std::array<uint8, 32> hNG = {};
        for (std::size_t i = 0; i < 32; ++i)
            hNG[i] = hN[i] ^ hG[i];

        auto hI = Acore::Crypto::SHA256::GetDigestOf(_identityHex);

        Acore::Crypto::SHA256 m1Hasher;
        m1Hasher.UpdateData(hNG);
        m1Hasher.UpdateData(hI);
        m1Hasher.UpdateData(_salt);
        m1Hasher.UpdateData(clientA128, 128);
        m1Hasher.UpdateData(_serverB);
        m1Hasher.UpdateData(_sessionKey);
        m1Hasher.Finalize();

        if (std::memcmp(m1Hasher.GetDigest().data(), clientM1_32, 32) != 0)
            return false;

        // M2 = SHA256(A || M1 || K)  (Password.dll 0x38961230)
        Acore::Crypto::SHA256 m2Hasher;
        m2Hasher.UpdateData(clientA128, 128);
        m2Hasher.UpdateData(clientM1_32, 32);
        m2Hasher.UpdateData(_sessionKey);
        m2Hasher.Finalize();
        _serverM2 = m2Hasher.GetDigest();

        // Exact Blizzard 2010 Password.dll (0x38962720 / 0x389627a0) Schnorr server signature:
        //   e = FromLE(HMAC-SHA512(key=UPPER(email), data=clientChallenge[128]))
        //   s_sig = (k - x_priv * e) mod q  (128B LE)
        BigNumber bnP(kBlizzard2010SchnorrP, true);
        BigNumber bnQ = bnP / BigNumber(2u);
        BigNumber bnPrivX(schnorrPrivX, true);

        Acore::Crypto::HMAC_SHA512 eHmac(reinterpret_cast<uint8 const*>(_emailUpper.data()), _emailUpper.size());
        eHmac.UpdateData(clientChallenge128, 128);
        eHmac.Finalize();
        BigNumber bnE(eHmac.GetDigest(), true);

        BigNumber xeModQ = (bnPrivX * bnE) % bnQ;
        BigNumber bnSigS = (_schnorrNonceK >= xeModQ) ? (_schnorrNonceK - xeModQ) : ((_schnorrNonceK + bnQ) - xeModQ);
        _serverSignatureS = bnSigS.ToByteArray<128>(true);
        return true;
    }
}
