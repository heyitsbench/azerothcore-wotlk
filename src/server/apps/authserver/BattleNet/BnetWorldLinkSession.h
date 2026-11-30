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

#ifndef AZEROTHCORE_BNET_WORLD_LINK_SESSION_H
#define AZEROTHCORE_BNET_WORLD_LINK_SESSION_H

#include "BnetWorldLink.h"
#include "Socket.h"
#include <array>
#include <memory>
#include <string>
#include <vector>

class BnetWorldLinkSession final : public std::enable_shared_from_this<BnetWorldLinkSession>
{
public:
    explicit BnetWorldLinkSession(IoContextTcpSocket&& socket);
    ~BnetWorldLinkSession();

    void Start();

private:
    void AsyncRead();
    bool ProcessBuffer();
    bool HandleFrame(uint8 opcode, uint8 const* body, std::size_t bodyLen);
    void Close();

    IoContextTcpSocket _socket;
    std::array<uint8, 4096> _readChunk = {};
    std::vector<uint8> _recvBuf;
    bool _authenticated = false;
    bool _closed = false;
    uint32 _realmId = 0;
    std::string _realmName;
};

#endif // AZEROTHCORE_BNET_WORLD_LINK_SESSION_H
