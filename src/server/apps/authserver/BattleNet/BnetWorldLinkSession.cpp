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

#include "BnetWorldLinkSession.h"
#include "BnetSocketMgr.h"
#include "Log.h"

BnetWorldLinkSession::BnetWorldLinkSession(IoContextTcpSocket&& socket)
    : _socket(std::move(socket))
{
}

BnetWorldLinkSession::~BnetWorldLinkSession()
{
    Close();
}

void BnetWorldLinkSession::Start()
{
    boost::system::error_code ec;
    auto ep = _socket.remote_endpoint(ec);
    if (!ec)
        LOG_DEBUG("server.battlenet", "Battle.net world link connection from {}:{}", ep.address().to_string(), ep.port());

    AsyncRead();
}

void BnetWorldLinkSession::AsyncRead()
{
    auto self = shared_from_this();
    _socket.async_read_some(boost::asio::buffer(_readChunk),
        [self](boost::system::error_code const& error, std::size_t bytesTransferred)
        {
            if (error || bytesTransferred == 0)
            {
                self->Close();
                return;
            }

            self->_recvBuf.insert(self->_recvBuf.end(),
                self->_readChunk.begin(),
                self->_readChunk.begin() + static_cast<std::ptrdiff_t>(bytesTransferred));

            if (!self->ProcessBuffer())
            {
                self->Close();
                return;
            }

            self->AsyncRead();
        });
}

bool BnetWorldLinkSession::ProcessBuffer()
{
    std::size_t offset = 0;
    while (_recvBuf.size() - offset >= 4)
    {
        std::size_t pos = offset;
        uint32 payloadLen = 0;
        if (!BattleNet::WorldLinkWire::ReadU32(_recvBuf.data(), _recvBuf.size(), pos, payloadLen))
            break;

        if (payloadLen == 0 || payloadLen > BattleNet::BNET_WORLD_LINK_MAX_FRAME)
        {
            LOG_WARN("server.battlenet", "Battle.net world link invalid frame size {}", payloadLen);
            return false;
        }

        if (_recvBuf.size() - offset < static_cast<std::size_t>(4 + payloadLen))
            break;

        uint8 opcode = _recvBuf[offset + 4];
        uint8 const* body = _recvBuf.data() + offset + 5;
        std::size_t bodyLen = payloadLen - 1;

        if (!HandleFrame(opcode, body, bodyLen))
            return false;

        offset += 4 + payloadLen;
    }

    if (offset > 0)
        _recvBuf.erase(_recvBuf.begin(), _recvBuf.begin() + static_cast<std::ptrdiff_t>(offset));

    return true;
}

bool BnetWorldLinkSession::HandleFrame(uint8 opcode, uint8 const* body, std::size_t bodyLen)
{
    std::size_t pos = 0;

    if (opcode == BattleNet::BNET_WL_HELLO)
    {
        uint32 magic = 0;
        uint16 version = 0;
        uint32 realmId = 0;
        std::string realmName;
        std::string secret;

        if (!BattleNet::WorldLinkWire::ReadU32(body, bodyLen, pos, magic) ||
            !BattleNet::WorldLinkWire::ReadU16(body, bodyLen, pos, version) ||
            !BattleNet::WorldLinkWire::ReadU32(body, bodyLen, pos, realmId) ||
            !BattleNet::WorldLinkWire::ReadString(body, bodyLen, pos, realmName) ||
            !BattleNet::WorldLinkWire::ReadString(body, bodyLen, pos, secret))
            return false;

        if (magic != BattleNet::BNET_WORLD_LINK_MAGIC || version != BattleNet::BNET_WORLD_LINK_VERSION)
        {
            LOG_WARN("server.battlenet", "Battle.net world link rejected: bad magic/version (0x{:08X}, v{})", magic, version);
            return false;
        }

        std::string const& expectedSecret = sBnetSocketMgr.GetConfig().WorldLinkSecret;
        if (!expectedSecret.empty() && secret != expectedSecret)
        {
            LOG_WARN("server.battlenet", "Battle.net world link rejected for realm {} ('{}'): secret mismatch", realmId, realmName);
            return false;
        }

        _authenticated = true;
        _realmId = realmId;
        _realmName = std::move(realmName);
        LOG_INFO("server.battlenet", "Battle.net world link connected: realm {} ('{}')", _realmId, _realmName);
        return true;
    }

    if (!_authenticated)
        return false;

    switch (opcode)
    {
        case BattleNet::BNET_WL_TOON_UPDATE:
        {
            BattleNet::BnetLiveToonPresence presence;
            presence.InWorld = true;
            if (!BattleNet::WorldLinkWire::ReadU32(body, bodyLen, pos, presence.WowAccountId) ||
                !BattleNet::WorldLinkWire::ReadU32(body, bodyLen, pos, presence.RealmId) ||
                !BattleNet::WorldLinkWire::ReadString(body, bodyLen, pos, presence.RealmName) ||
                !BattleNet::WorldLinkWire::ReadString(body, bodyLen, pos, presence.CharacterName) ||
                !BattleNet::WorldLinkWire::ReadString(body, bodyLen, pos, presence.Race) ||
                !BattleNet::WorldLinkWire::ReadString(body, bodyLen, pos, presence.ClassName) ||
                !BattleNet::WorldLinkWire::ReadString(body, bodyLen, pos, presence.GuildName) ||
                !BattleNet::WorldLinkWire::ReadU8(body, bodyLen, pos, presence.Level) ||
                !BattleNet::WorldLinkWire::ReadString(body, bodyLen, pos, presence.ZoneName) ||
                !BattleNet::WorldLinkWire::ReadU8(body, bodyLen, pos, presence.Faction))
                return false;

            if (presence.RealmId == 0)
                presence.RealmId = _realmId;
            if (presence.RealmName.empty())
                presence.RealmName = _realmName;

            sBnetSocketMgr.UpdateLiveToonPresence(presence);
            return true;
        }
        case BattleNet::BNET_WL_TOON_LOGOUT:
        {
            uint32 wowAccountId = 0;
            if (!BattleNet::WorldLinkWire::ReadU32(body, bodyLen, pos, wowAccountId))
                return false;

            sBnetSocketMgr.ClearLiveToonPresence(wowAccountId, _realmId);
            return true;
        }
        case BattleNet::BNET_WL_REALM_CLEAR:
        {
            uint32 realmId = 0;
            if (!BattleNet::WorldLinkWire::ReadU32(body, bodyLen, pos, realmId))
                return false;

            sBnetSocketMgr.ClearRealmPresence(realmId != 0 ? realmId : _realmId);
            return true;
        }
        default:
            LOG_WARN("server.battlenet", "Battle.net world link unknown opcode {}", opcode);
            return false;
    }
}

void BnetWorldLinkSession::Close()
{
    if (_closed)
        return;

    _closed = true;

    boost::system::error_code ec;
    if (_socket.is_open())
        _socket.close(ec);

    if (_authenticated && _realmId != 0)
    {
        LOG_INFO("server.battlenet", "Battle.net world link disconnected: realm {} ('{}')", _realmId, _realmName);
        sBnetSocketMgr.ClearRealmPresence(_realmId);
    }
}
