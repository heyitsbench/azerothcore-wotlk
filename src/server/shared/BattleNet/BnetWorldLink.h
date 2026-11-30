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

#ifndef AZEROTHCORE_BNET_WORLD_LINK_H
#define AZEROTHCORE_BNET_WORLD_LINK_H

#include "Define.h"
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

namespace BattleNet
{
    constexpr uint32 BNET_WORLD_LINK_MAGIC = 0x424E574Cu; // 'BNWL'
    constexpr uint16 BNET_WORLD_LINK_VERSION = 1;
    constexpr uint32 BNET_WORLD_LINK_MAX_FRAME = 65536;

    enum BnetWorldLinkOpcode : uint8
    {
        BNET_WL_HELLO       = 1,
        BNET_WL_TOON_UPDATE = 2,
        BNET_WL_TOON_LOGOUT = 3,
        BNET_WL_REALM_CLEAR = 4
    };

    struct BnetLiveToonPresence
    {
        bool InWorld = false;
        uint32 WowAccountId = 0;
        uint32 RealmId = 0;
        std::string RealmName;
        std::string CharacterName;
        std::string Race;
        std::string ClassName;
        std::string GuildName;
        uint8 Level = 0;
        std::string ZoneName;
        uint8 Faction = 0; // 0 = Horde, 1 = Alliance (WoW 3.3.5a PLAYER_FACTION_GROUP)

        bool operator==(BnetLiveToonPresence const& other) const
        {
            return InWorld == other.InWorld &&
                WowAccountId == other.WowAccountId &&
                RealmId == other.RealmId &&
                RealmName == other.RealmName &&
                CharacterName == other.CharacterName &&
                Race == other.Race &&
                ClassName == other.ClassName &&
                GuildName == other.GuildName &&
                Level == other.Level &&
                ZoneName == other.ZoneName &&
                Faction == other.Faction;
        }

        bool operator!=(BnetLiveToonPresence const& other) const { return !(*this == other); }
    };

    namespace WorldLinkWire
    {
        inline void AppendU8(std::vector<uint8>& out, uint8 v)
        {
            out.push_back(v);
        }

        inline void AppendU16(std::vector<uint8>& out, uint16 v)
        {
            out.push_back(static_cast<uint8>(v & 0xFF));
            out.push_back(static_cast<uint8>((v >> 8) & 0xFF));
        }

        inline void AppendU32(std::vector<uint8>& out, uint32 v)
        {
            out.push_back(static_cast<uint8>(v & 0xFF));
            out.push_back(static_cast<uint8>((v >> 8) & 0xFF));
            out.push_back(static_cast<uint8>((v >> 16) & 0xFF));
            out.push_back(static_cast<uint8>((v >> 24) & 0xFF));
        }

        inline void AppendString(std::vector<uint8>& out, std::string const& s)
        {
            uint16 len = static_cast<uint16>(s.size() > 1024 ? 1024 : s.size());
            AppendU16(out, len);
            if (len > 0)
                out.insert(out.end(), reinterpret_cast<uint8 const*>(s.data()), reinterpret_cast<uint8 const*>(s.data()) + len);
        }

        inline bool ReadU8(uint8 const* data, std::size_t size, std::size_t& pos, uint8& out)
        {
            if (pos + 1 > size)
                return false;

            out = data[pos++];
            return true;
        }

        inline bool ReadU16(uint8 const* data, std::size_t size, std::size_t& pos, uint16& out)
        {
            if (pos + 2 > size)
                return false;

            out = static_cast<uint16>(data[pos]) | (static_cast<uint16>(data[pos + 1]) << 8);
            pos += 2;
            return true;
        }

        inline bool ReadU32(uint8 const* data, std::size_t size, std::size_t& pos, uint32& out)
        {
            if (pos + 4 > size)
                return false;

            out = static_cast<uint32>(data[pos]) |
                (static_cast<uint32>(data[pos + 1]) << 8) |
                (static_cast<uint32>(data[pos + 2]) << 16) |
                (static_cast<uint32>(data[pos + 3]) << 24);
            pos += 4;
            return true;
        }

        inline bool ReadString(uint8 const* data, std::size_t size, std::size_t& pos, std::string& out)
        {
            uint16 len = 0;
            if (!ReadU16(data, size, pos, len) || pos + len > size)
                return false;

            out.assign(reinterpret_cast<char const*>(data + pos), len);
            pos += len;
            return true;
        }

        inline std::vector<uint8> FinalizeFrame(BnetWorldLinkOpcode opcode, std::vector<uint8> const& body)
        {
            uint32 payloadLen = static_cast<uint32>(1 + body.size());
            std::vector<uint8> frame;
            frame.reserve(4 + payloadLen);
            AppendU32(frame, payloadLen);
            AppendU8(frame, static_cast<uint8>(opcode));
            frame.insert(frame.end(), body.begin(), body.end());
            return frame;
        }

        inline std::vector<uint8> BuildHello(uint32 realmId, std::string const& realmName, std::string const& secret)
        {
            std::vector<uint8> body;
            body.reserve(16 + realmName.size() + secret.size());
            AppendU32(body, BNET_WORLD_LINK_MAGIC);
            AppendU16(body, BNET_WORLD_LINK_VERSION);
            AppendU32(body, realmId);
            AppendString(body, realmName);
            AppendString(body, secret);
            return FinalizeFrame(BNET_WL_HELLO, body);
        }

        inline std::vector<uint8> BuildToonUpdate(BnetLiveToonPresence const& p)
        {
            std::vector<uint8> body;
            body.reserve(128);
            AppendU32(body, p.WowAccountId);
            AppendU32(body, p.RealmId);
            AppendString(body, p.RealmName);
            AppendString(body, p.CharacterName);
            AppendString(body, p.Race);
            AppendString(body, p.ClassName);
            AppendString(body, p.GuildName);
            AppendU8(body, p.Level);
            AppendString(body, p.ZoneName);
            AppendU8(body, p.Faction);
            return FinalizeFrame(BNET_WL_TOON_UPDATE, body);
        }

        inline std::vector<uint8> BuildToonLogout(uint32 wowAccountId)
        {
            std::vector<uint8> body;
            body.reserve(4);
            AppendU32(body, wowAccountId);
            return FinalizeFrame(BNET_WL_TOON_LOGOUT, body);
        }

        inline std::vector<uint8> BuildRealmClear(uint32 realmId)
        {
            std::vector<uint8> body;
            body.reserve(4);
            AppendU32(body, realmId);
            return FinalizeFrame(BNET_WL_REALM_CLEAR, body);
        }
    }
}

#endif // AZEROTHCORE_BNET_WORLD_LINK_H
