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

#ifndef AZEROTHCORE_BNET_SRP6_H
#define AZEROTHCORE_BNET_SRP6_H

#include "Define.h"
#include <array>
#include <cstddef>
#include <string>
#include <utility>

namespace BattleNet
{
    using Salt32 = std::array<uint8, 32>;
    using Verifier128 = std::array<uint8, 128>;

    // Exact 1024-bit SRP-6a safe prime N (128B LE) & generator g = 2 from 2010 Blizzard Password.dll.
    inline constexpr std::array<uint8, 128> kBlizzard2010SrpN =
    {
        0xAB, 0x24, 0x43, 0x63, 0xA9, 0xC2, 0xA6, 0xC3, 0x3B, 0x37, 0xE4, 0x61, 0x84, 0x25, 0x9F, 0x8B,
        0x3F, 0xCB, 0x8A, 0x85, 0x27, 0xFC, 0x3D, 0x87, 0xBE, 0xA0, 0x54, 0xD2, 0x38, 0x5D, 0x12, 0xB7,
        0x61, 0x44, 0x2E, 0x83, 0xFA, 0xC2, 0x21, 0xD9, 0x10, 0x9F, 0xC1, 0x9F, 0xEA, 0x50, 0xE3, 0x09,
        0xA6, 0xE5, 0x5E, 0x23, 0xA7, 0x77, 0xEB, 0x00, 0xC7, 0xBA, 0xBF, 0xF8, 0x55, 0x8A, 0x0E, 0x80,
        0x2B, 0x14, 0x1A, 0xA2, 0xD4, 0x43, 0xA9, 0xD4, 0xAF, 0xAD, 0xB5, 0xE1, 0xF5, 0xAC, 0xA6, 0x13,
        0x1C, 0x69, 0x78, 0x64, 0x0B, 0x7B, 0xAF, 0x9C, 0xC5, 0x50, 0x31, 0x8A, 0x23, 0x08, 0x01, 0xA1,
        0xF5, 0xFE, 0x31, 0x32, 0x7F, 0xE2, 0x05, 0x82, 0xD6, 0x0B, 0xED, 0x4D, 0x55, 0x32, 0x41, 0x94,
        0x29, 0x6F, 0x55, 0x7D, 0xE3, 0x0F, 0x77, 0x19, 0xE5, 0x6C, 0x30, 0xEB, 0xDE, 0xF6, 0xA7, 0x86
    };

    inline constexpr uint8 kBlizzard2010SrpG = 2;

    AC_SHARED_API std::string ToUpperAscii(std::string const& input);
    AC_SHARED_API std::string BytesToUpperHex(uint8 const* data, std::size_t len);

    // Computes a Blizzard 2010 Password.dll SRP-6a verifier v = 2^x mod N (128B LE).
    AC_SHARED_API Verifier128 CalculateSrpVerifier(std::string const& email, std::string const& password, Salt32 const& salt);

    // Generates a random 32-byte salt and corresponding Blizzard 2010 SRP-6a verifier.
    AC_SHARED_API std::pair<Salt32, Verifier128> MakeRegistrationData(std::string const& email, std::string const& password);
}

#endif // AZEROTHCORE_BNET_SRP6_H
