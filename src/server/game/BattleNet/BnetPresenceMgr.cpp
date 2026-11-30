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

#include "BnetPresenceMgr.h"
#include "Config.h"
#include "DBCStores.h"
#include "Guild.h"
#include "GuildMgr.h"
#include "Log.h"
#include "Player.h"
#include "Realm.h"
#include "World.h"
#include "WorldSession.h"
#include <boost/asio/post.hpp>
#include <boost/asio/write.hpp>
#include <chrono>

namespace
{
    std::string PickLocalizedName(char const* const* names, LocaleConstant locale)
    {
        if (locale < TOTAL_LOCALES && names[locale] && names[locale][0] != '\0')
            return names[locale];

        if (names[LOCALE_enUS] && names[LOCALE_enUS][0] != '\0')
            return names[LOCALE_enUS];

        return "";
    }
}

BnetPresenceMgr* BnetPresenceMgr::instance()
{
    static BnetPresenceMgr instance;
    return &instance;
}

BnetPresenceMgr::~BnetPresenceMgr()
{
    Stop();
}

void BnetPresenceMgr::Start()
{
    if (_ioThread.joinable())
        return;

    bool enabled = sConfigMgr->GetOption<bool>("BattleNet.WorldLinkEnable", true);
    int32 port = sConfigMgr->GetOption<int32>("BattleNet.WorldLinkPort", 1120);
    if (!enabled || port <= 0 || port > 0xFFFF)
    {
        _enabled = false;
        return;
    }

    _host = sConfigMgr->GetOption<std::string>("BattleNet.WorldLinkHost", "127.0.0.1");
    _port = static_cast<uint16>(port);
    _secret = sConfigMgr->GetOption<std::string>("BattleNet.WorldLinkSecret", "");

    _stopping = false;
    _connected = false;
    _writing = false;
    _loggedConnectFailure = false;
    _writeQueue.clear();

    _ioContext = std::make_unique<boost::asio::io_context>(1);
    _workGuard = std::make_unique<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>>(
        boost::asio::make_work_guard(*_ioContext));
    _socket = std::make_unique<boost::asio::ip::tcp::socket>(*_ioContext);
    _reconnectTimer = std::make_unique<boost::asio::steady_timer>(*_ioContext);

    _enabled = true;
    boost::asio::post(*_ioContext, [this]() { BeginConnect(); });
    _ioThread = std::thread([this]() { _ioContext->run(); });

    LOG_INFO("server.worldserver", "Battle.net world link client started (target {}:{})", _host, _port);
}

void BnetPresenceMgr::Stop()
{
    if (!_ioThread.joinable())
    {
        _enabled = false;
        return;
    }

    _stopping = true;
    _enabled = false;

    if (_ioContext)
    {
        boost::asio::post(*_ioContext, [this]()
        {
            if (_reconnectTimer)
                _reconnectTimer->cancel();

            if (_socket && _socket->is_open())
            {
                boost::system::error_code ec;
                if (_connected && !_writing)
                {
                    std::vector<uint8> clearFrame = BattleNet::WorldLinkWire::BuildRealmClear(realm.Id.Realm);
                    boost::asio::write(*_socket, boost::asio::buffer(clearFrame), ec);
                }

                _socket->shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
                _socket->close(ec);
            }

            _connected = false;
            _writing = false;
            _writeQueue.clear();
            _workGuard.reset();
        });
    }

    _ioThread.join();

    _reconnectTimer.reset();
    _socket.reset();
    _workGuard.reset();
    _ioContext.reset();

    std::lock_guard<std::mutex> lock(_playersMutex);
    _onlinePlayers.clear();
}

void BnetPresenceMgr::OnPlayerLogin(Player* player)
{
    SyncPlayer(player);
}

void BnetPresenceMgr::OnPlayerLogout(Player* player)
{
    if (!player || !player->GetSession())
        return;

    uint32 wowAccountId = player->GetSession()->GetAccountId();
    if (wowAccountId == 0)
        return;

    {
        std::lock_guard<std::mutex> lock(_playersMutex);
        _onlinePlayers.erase(wowAccountId);
    }

    if (_enabled)
        EnqueueFrame(BattleNet::WorldLinkWire::BuildToonLogout(wowAccountId));
}

void BnetPresenceMgr::OnPlayerZoneChanged(Player* player, uint32 newZone)
{
    SyncPlayer(player, newZone);
}

void BnetPresenceMgr::OnPlayerLevelChanged(Player* player)
{
    SyncPlayer(player);
}

void BnetPresenceMgr::OnPlayerGuildChanged(Player* player, std::string const& guildName)
{
    SyncPlayer(player, 0, &guildName);
}

void BnetPresenceMgr::SyncPlayer(Player* player, uint32 zoneOverride, std::string const* guildOverride)
{
    if (!player || !player->GetSession())
        return;

    uint32 wowAccountId = player->GetSession()->GetAccountId();
    if (wowAccountId == 0)
        return;

    LocaleConstant locale = player->GetSession()->GetSessionDbcLocale();

    BattleNet::BnetLiveToonPresence presence;
    presence.InWorld = true;
    presence.WowAccountId = wowAccountId;
    presence.RealmId = realm.Id.Realm;
    presence.RealmName = realm.Name;
    presence.CharacterName = player->GetName();

    if (ChrRacesEntry const* raceEntry = sChrRacesStore.LookupEntry(player->getRace(true)))
        presence.Race = PickLocalizedName(raceEntry->name, locale);

    if (ChrClassesEntry const* classEntry = sChrClassesStore.LookupEntry(player->getClass()))
        presence.ClassName = PickLocalizedName(classEntry->name, locale);

    if (guildOverride)
        presence.GuildName = *guildOverride;
    else if (uint32 guildId = player->GetGuildId())
        if (Guild const* guild = sGuildMgr->GetGuildById(guildId))
            presence.GuildName = guild->GetName();

    presence.Level = player->GetLevel();

    uint32 zoneId = zoneOverride != 0 ? zoneOverride : player->GetZoneId();
    if (zoneId == 0)
        zoneId = player->GetAreaId();

    if (AreaTableEntry const* areaEntry = sAreaTableStore.LookupEntry(zoneId))
        presence.ZoneName = PickLocalizedName(areaEntry->area_name, locale);

    // WoW 3.3.5a PLAYER_FACTION_GROUP / PRESENCE_FIELD_WOW_FACTION (0x40001): 0 = Horde, 1 = Alliance.
    presence.Faction = (player->GetTeamId() == TEAM_ALLIANCE) ? 1 : 0;

    {
        std::lock_guard<std::mutex> lock(_playersMutex);
        auto it = _onlinePlayers.find(wowAccountId);
        if (it != _onlinePlayers.end() && it->second == presence)
            return;

        _onlinePlayers[wowAccountId] = presence;
    }

    if (_enabled)
        EnqueueFrame(BattleNet::WorldLinkWire::BuildToonUpdate(presence));
}

void BnetPresenceMgr::EnqueueFrame(std::vector<uint8>&& frame)
{
    if (!_ioContext || _stopping)
        return;

    boost::asio::post(*_ioContext, [this, data = std::move(frame)]() mutable
    {
        if (!_connected || _stopping)
            return;

        _writeQueue.push_back(std::move(data));
        if (!_writing)
            StartNextWrite();
    });
}

void BnetPresenceMgr::BeginConnect()
{
    if (_stopping || !_ioContext || !_socket)
        return;

    boost::system::error_code ec;
    if (_socket->is_open())
        _socket->close(ec);

    boost::asio::ip::tcp::resolver resolver(*_ioContext);
    auto endpoints = resolver.resolve(_host, std::to_string(_port), ec);
    if (ec || endpoints.begin() == endpoints.end())
    {
        if (!_loggedConnectFailure)
        {
            LOG_DEBUG("server.worldserver", "Battle.net world link could not resolve {}:{}: {}", _host, _port, ec.message());
            _loggedConnectFailure = true;
        }

        ScheduleReconnect();
        return;
    }

    boost::asio::ip::tcp::endpoint target = endpoints.begin()->endpoint();
    _socket->async_connect(target, [this](boost::system::error_code const& connectErr)
    {
        if (_stopping)
            return;

        if (connectErr)
        {
            if (!_loggedConnectFailure)
            {
                LOG_DEBUG("server.worldserver", "Battle.net world link connect to {}:{} failed ({}); will retry...",
                    _host, _port, connectErr.message());
                _loggedConnectFailure = true;
            }

            ScheduleReconnect();
            return;
        }

        OnConnected();
    });
}

void BnetPresenceMgr::ScheduleReconnect()
{
    if (_stopping || !_reconnectTimer)
        return;

    _reconnectTimer->expires_after(std::chrono::seconds(3));
    _reconnectTimer->async_wait([this](boost::system::error_code const& ec)
    {
        if (!ec && !_stopping)
            BeginConnect();
    });
}

void BnetPresenceMgr::OnConnected()
{
    boost::system::error_code ec;
    _socket->set_option(boost::asio::ip::tcp::no_delay(true), ec);

    _connected = true;
    _writing = false;
    _loggedConnectFailure = false;
    _writeQueue.clear();

    LOG_INFO("server.worldserver", "Connected to Battle.net world link at {}:{} (realm {} '{}')",
        _host, _port, realm.Id.Realm, realm.Name);

    _writeQueue.push_back(BattleNet::WorldLinkWire::BuildHello(realm.Id.Realm, realm.Name, _secret));
    _writeQueue.push_back(BattleNet::WorldLinkWire::BuildRealmClear(realm.Id.Realm));

    {
        std::lock_guard<std::mutex> lock(_playersMutex);
        for (auto const& [wowAccountId, presence] : _onlinePlayers)
            _writeQueue.push_back(BattleNet::WorldLinkWire::BuildToonUpdate(presence));
    }

    StartReadMonitor();
    StartNextWrite();
}

void BnetPresenceMgr::StartReadMonitor()
{
    if (!_connected || _stopping || !_socket)
        return;

    _socket->async_read_some(boost::asio::buffer(_readSink),
        [this](boost::system::error_code const& ec, std::size_t)
        {
            if (_stopping)
                return;

            if (ec)
            {
                HandleDisconnect();
                return;
            }

            StartReadMonitor();
        });
}

void BnetPresenceMgr::StartNextWrite()
{
    if (!_connected || _stopping || !_socket || _writeQueue.empty())
    {
        _writing = false;
        return;
    }

    _writing = true;
    boost::asio::async_write(*_socket, boost::asio::buffer(_writeQueue.front()),
        [this](boost::system::error_code const& ec, std::size_t)
        {
            if (_stopping)
                return;

            if (ec)
            {
                HandleDisconnect();
                return;
            }

            if (!_writeQueue.empty())
                _writeQueue.pop_front();

            StartNextWrite();
        });
}

void BnetPresenceMgr::HandleDisconnect()
{
    if (!_connected)
        return;

    _connected = false;
    _writing = false;
    _writeQueue.clear();

    boost::system::error_code ec;
    if (_socket && _socket->is_open())
        _socket->close(ec);

    if (!_stopping)
    {
        LOG_INFO("server.worldserver", "Disconnected from Battle.net world link ({}:{}); reconnecting...", _host, _port);
        ScheduleReconnect();
    }
}
