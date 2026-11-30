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

#ifndef AZEROTHCORE_BNET_PRESENCE_MGR_H
#define AZEROTHCORE_BNET_PRESENCE_MGR_H

#include "BnetWorldLink.h"
#include "Define.h"
#include <array>
#include <atomic>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

class Player;

class AC_GAME_API BnetPresenceMgr
{
public:
    static BnetPresenceMgr* instance();

    void Start();
    void Stop();

    void OnPlayerLogin(Player* player);
    void OnPlayerLogout(Player* player);
    void OnPlayerZoneChanged(Player* player, uint32 newZone);
    void OnPlayerLevelChanged(Player* player);
    void OnPlayerGuildChanged(Player* player, std::string const& guildName);

private:
    BnetPresenceMgr() = default;
    ~BnetPresenceMgr();

    BnetPresenceMgr(BnetPresenceMgr const&) = delete;
    BnetPresenceMgr& operator=(BnetPresenceMgr const&) = delete;

    void SyncPlayer(Player* player, uint32 zoneOverride = 0, std::string const* guildOverride = nullptr);
    void EnqueueFrame(std::vector<uint8>&& frame);

    // Executed exclusively on _ioThread
    void BeginConnect();
    void ScheduleReconnect();
    void OnConnected();
    void StartReadMonitor();
    void StartNextWrite();
    void HandleDisconnect();

    std::atomic<bool> _enabled = false;
    std::atomic<bool> _stopping = false;

    std::string _host = "127.0.0.1";
    uint16 _port = 1120;
    std::string _secret;

    std::mutex _playersMutex;
    std::unordered_map<uint32, BattleNet::BnetLiveToonPresence> _onlinePlayers;

    std::unique_ptr<boost::asio::io_context> _ioContext;
    std::unique_ptr<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> _workGuard;
    std::unique_ptr<boost::asio::ip::tcp::socket> _socket;
    std::unique_ptr<boost::asio::steady_timer> _reconnectTimer;
    std::thread _ioThread;

    bool _connected = false;
    bool _writing = false;
    bool _loggedConnectFailure = false;
    std::deque<std::vector<uint8>> _writeQueue;
    std::array<uint8, 64> _readSink = {};
};

#define sBnetPresenceMgr BnetPresenceMgr::instance()

#endif // AZEROTHCORE_BNET_PRESENCE_MGR_H
