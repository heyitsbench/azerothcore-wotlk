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

#include "BnetSRP6.h"
#include "BigNumber.h"
#include "CryptoHash.h"
#include "CryptoRandom.h"
#include <cctype>

namespace BattleNet
{
    std::string ToUpperAscii(std::string const& input)
    {
        std::string out = input;
        for (char& ch : out)
            ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));

        return out;
    }

    std::string BytesToUpperHex(uint8 const* data, std::size_t len)
    {
        static char const kHex[] = "0123456789ABCDEF";
        std::string out(len * 2, '\0');
        for (std::size_t i = 0; i < len; ++i)
        {
            out[i * 2] = kHex[data[i] >> 4];
            out[i * 2 + 1] = kHex[data[i] & 0x0F];
        }

        return out;
    }

    Verifier128 CalculateSrpVerifier(std::string const& email, std::string const& password, Salt32 const& salt)
    {
        std::string emailUp = ToUpperAscii(email);
        std::string passUp = ToUpperAscii(password);
        auto accountHashI = Acore::Crypto::SHA256::GetDigestOf(emailUp);
        std::string idHex = BytesToUpperHex(accountHashI.data(), accountHashI.size());

        std::string cred = idHex + ":" + passUp;
        auto credHash = Acore::Crypto::SHA256::GetDigestOf(cred);

        Acore::Crypto::SHA256 xHasher;
        xHasher.UpdateData(salt);
        xHasher.UpdateData(credHash);
        xHasher.Finalize();

        BigNumber bnN(kBlizzard2010SrpN, true);
        BigNumber bnG(static_cast<uint32>(kBlizzard2010SrpG));
        BigNumber bnX(xHasher.GetDigest(), true);
        BigNumber bnV = bnG.ModExp(bnX, bnN);
        return bnV.ToByteArray<128>(true);
    }

    std::pair<Salt32, Verifier128> MakeRegistrationData(std::string const& email, std::string const& password)
    {
        Salt32 salt = {};
        Acore::Crypto::GetRandomBytes(salt);
        Verifier128 verifier = CalculateSrpVerifier(email, password, salt);
        return { salt, verifier };
    }
}
