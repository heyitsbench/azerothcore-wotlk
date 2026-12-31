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

#include "BnetSocketMgr.h"
#include "BigNumber.h"
#include "BnetWorldLinkSession.h"
#include "Config.h"
#include "Log.h"
#include <algorithm>

bool BnetSocketMgr::LoadConfiguration()
{
    _config.EnableRC4 = sConfigMgr->GetOption<bool>("BattleNet.EnableRC4", true);
    _config.UseAuthModule = sConfigMgr->GetOption<bool>("BattleNet.UseAuthModule", true);

    int32 pingTimeout = sConfigMgr->GetOption<int32>("BattleNet.PingTimeout", 30000);
    if (pingTimeout < 5000 || pingTimeout > 300000)
    {
        LOG_ERROR("server.battlenet", "BattleNet.PingTimeout ({}) out of range [5000..300000], falling back to 30000.", pingTimeout);
        pingTimeout = 30000;
    }

    _config.PingTimeoutMs = static_cast<uint32>(pingTimeout);

    _config.WorldLinkBindIP = sConfigMgr->GetOption<std::string>("BattleNet.WorldLinkBindIP", "127.0.0.1");
    int32 worldLinkPort = sConfigMgr->GetOption<int32>("BattleNet.WorldLinkPort", 1120);
    if (worldLinkPort < 0 || worldLinkPort > 0xFFFF)
    {
        LOG_ERROR("server.battlenet", "BattleNet.WorldLinkPort ({}) out of range [0..65535], falling back to 1120.", worldLinkPort);
        worldLinkPort = 1120;
    }

    _config.WorldLinkPort = static_cast<uint16>(worldLinkPort);
    _config.WorldLinkSecret = sConfigMgr->GetOption<std::string>("BattleNet.WorldLinkSecret", "");

    // Load optional custom 1024-bit Schnorr private key (256 hex chars, 128 bytes little-endian).
    // NOTE: Blizzard's official Schnorr private key matching 2010 Password.dll's hardcoded public key
    // (0x3896d1e0) is currently unobtainable (1024-bit safe-prime DLP). When left empty, authserver
    // uses the built-in emulator keypair matching Battle.net-prearxan.dll's default public key.
    _config.SchnorrPrivKey = BattleNet::kDefaultEmulatorSchnorrPrivateKey;
    std::string privKeyHex = sConfigMgr->GetOption<std::string>("BattleNet.SchnorrPrivateKey", "");
    if (!privKeyHex.empty())
    {
        BattleNet::SchnorrKey128 parsed = {};
        if (!BattleNet::ParseHexBytes128(privKeyHex, parsed))
        {
            LOG_ERROR("server.battlenet", "BattleNet.SchnorrPrivateKey must be exactly 256 hex characters (128 bytes LE); falling back to default emulator key.");
        }
        else
        {
            BigNumber bnP(BattleNet::kBlizzard2010SchnorrP, true);
            BigNumber bnQ = bnP / BigNumber(2u);
            BigNumber bnX(parsed, true);
            if (bnX.IsZero() || bnX >= bnQ)
                LOG_ERROR("server.battlenet", "BattleNet.SchnorrPrivateKey must be in range [1, q - 1]; falling back to default emulator key.");
            else
                _config.SchnorrPrivKey = parsed;
        }
    }

    BattleNet::SchnorrKey128 pubY = BattleNet::DeriveSchnorrPublicKey(_config.SchnorrPrivKey);
    LOG_INFO("server.battlenet", "Battle.net Aurora server configured (RC4={}, AuthModule={}, PingTimeout={}ms)",
        _config.EnableRC4 ? "ON" : "OFF", _config.UseAuthModule ? "ON" : "OFF", _config.PingTimeoutMs);
    if (!_config.EnableRC4 || !_config.UseAuthModule)
    {
        LOG_WARN("server.battlenet", "BattleNet.EnableRC4=0 or BattleNet.UseAuthModule=0 is set. "
            "Both stock 2010 Battle.net.dll and Battle.net-prearxan.dll reject unencrypted Auth::Lgon/Auth::Recn Success with error 103.");
    }
    LOG_DEBUG("server.battlenet", "Battle.net Schnorr public key (Config.wtf bnetSchnorrPubKey): {}",
        BattleNet::BytesToUpperHex(pubY.data(), pubY.size()));

    return true;
}

bool BnetSocketMgr::StartNetwork(Acore::Asio::IoContext& ioContext, std::string const& bindIp, uint16 port, int threadCount)
{
    if (!LoadConfiguration())
        return false;

    if (!BaseSocketMgr::StartNetwork(ioContext, bindIp, port, threadCount))
        return false;

    _acceptor->AsyncAcceptWithCallback<&BnetSocketMgr::OnSocketAccept>();
    LOG_INFO("server.battlenet", "Battle.net Aurora server listening on {}:{}", bindIp, port);

    if (_config.WorldLinkPort > 0)
    {
        _worldLinkAcceptor = std::make_unique<AsyncAcceptor>(ioContext, _config.WorldLinkBindIP, _config.WorldLinkPort);
        if (_worldLinkAcceptor->Bind())
        {
            _worldLinkAcceptor->AsyncAccept<BnetWorldLinkSession>();
            LOG_INFO("server.battlenet", "Battle.net world link listening on {}:{}", _config.WorldLinkBindIP, _config.WorldLinkPort);
        }
        else
        {
            LOG_ERROR("server.battlenet", "Failed to bind Battle.net world link on {}:{}", _config.WorldLinkBindIP, _config.WorldLinkPort);
            _worldLinkAcceptor.reset();
        }
    }

    return true;
}

void BnetSocketMgr::StopNetwork()
{
    if (_worldLinkAcceptor)
    {
        _worldLinkAcceptor->Close();
        _worldLinkAcceptor.reset();
    }

    BaseSocketMgr::StopNetwork();

    std::lock_guard<std::mutex> lock(_registryMutex);
    _sessionsByAccount.clear();
    _liveToonsByWowAccount.clear();
    _conversations.clear();
    _accountChannelToConv.clear();
}

NetworkThread<BnetSession>* BnetSocketMgr::CreateThreads() const
{
    NetworkThread<BnetSession>* threads = new NetworkThread<BnetSession>[1];

    bool proxyProtocolEnabled = sConfigMgr->GetOption<bool>("EnableProxyProtocol", false, true);
    if (proxyProtocolEnabled)
        threads[0].EnableProxyProtocol();

    return threads;
}

void BnetSocketMgr::RegisterAuthenticatedSession(std::shared_ptr<BnetSession> const& session)
{
    if (!session || session->GetAccountId() == 0)
        return;

    std::shared_ptr<BnetSession> displaced;
    {
        std::lock_guard<std::mutex> lock(_registryMutex);
        auto it = _sessionsByAccount.find(session->GetAccountId());
        if (it != _sessionsByAccount.end())
        {
            std::shared_ptr<BnetSession> existing = it->second.lock();
            if (existing && existing.get() != session.get())
                displaced = std::move(existing);
        }
    }

    if (displaced)
    {
        displaced->MarkReplacedByNewSession();
        UnregisterSession(displaced->GetAccountId(), displaced.get());
    }

    {
        std::lock_guard<std::mutex> lock(_registryMutex);
        _sessionsByAccount[session->GetAccountId()] = session;
    }

    if (displaced)
    {
        displaced->SendAuroraPacket(BattleNet::BuildS2C_ConnBoom(BattleNet::BNET_AUTH_ALREADY_ONLINE));
        displaced->DelayedCloseSocket();
    }
}

void BnetSocketMgr::UnregisterSession(uint32 accountId, BnetSession const* session)
{
    if (accountId == 0)
        return;

    std::vector<std::pair<std::shared_ptr<BnetSession>, std::vector<uint8>>> notifications;
    {
        std::lock_guard<std::mutex> lock(_registryMutex);

        auto it = _sessionsByAccount.find(accountId);
        if (it != _sessionsByAccount.end())
        {
            std::shared_ptr<BnetSession> locked = it->second.lock();
            if (!locked || locked.get() == session)
                _sessionsByAccount.erase(it);
        }

        // Clean up any chat conversations this account belonged to
        std::vector<std::pair<uint32, uint8>> keysToErase;
        for (auto const& [key, convId] : _accountChannelToConv)
        {
            if (key.first != accountId)
                continue;

            keysToErase.push_back(key);
            auto convIt = _conversations.find(convId);
            if (convIt == _conversations.end())
                continue;

            Conversation& conv = convIt->second;
            uint32 leftHandle = 0;
            for (auto mIt = conv.Members.begin(); mIt != conv.Members.end(); ++mIt)
            {
                if (mIt->AccountId == accountId)
                {
                    leftHandle = mIt->MemberHandle;
                    conv.Members.erase(mIt);
                    break;
                }
            }

            if (leftHandle != 0)
            {
                for (auto const& member : conv.Members)
                {
                    auto sIt = _sessionsByAccount.find(member.AccountId);
                    if (sIt != _sessionsByAccount.end())
                        if (std::shared_ptr<BnetSession> peer = sIt->second.lock())
                            notifications.emplace_back(std::move(peer),
                                BattleNet::BuildS2C_ChatCMemLeave(member.ChannelIdx, leftHandle,
                                    BattleNet::BNET_CHAT_LEAVE_NORMAL));
                }
            }

            // If a CONVO drops to <= 2 members, convert to whisper and close the conversation channel
            if (conv.ChannelType == BattleNet::BNET_CHAT_CHANNEL_CONVO && conv.Members.size() == 2)
            {
                for (auto const& member : conv.Members)
                {
                    keysToErase.emplace_back(member.AccountId, member.ChannelIdx);
                    auto sIt = _sessionsByAccount.find(member.AccountId);
                    if (sIt != _sessionsByAccount.end())
                        if (std::shared_ptr<BnetSession> peer = sIt->second.lock())
                            notifications.emplace_back(std::move(peer),
                                BattleNet::BuildS2C_ChatCMemLeave(member.ChannelIdx, member.MemberHandle,
                                    BattleNet::BNET_CHAT_LEAVE_CONVERTED_TO_WHISPER));
                }

                conv.Members.clear();
            }

            if (conv.Members.empty())
                _conversations.erase(convIt);
        }

        for (auto const& key : keysToErase)
            _accountChannelToConv.erase(key);
    }

    for (auto& [peer, pkt] : notifications)
        peer->SendAuroraPacket(pkt);
}

uint64 BnetSocketMgr::GetOnlineSessionCount()
{
    std::lock_guard<std::mutex> lock(_registryMutex);
    uint64 count = 0;
    for (auto it = _sessionsByAccount.begin(); it != _sessionsByAccount.end(); )
    {
        if (it->second.expired())
            it = _sessionsByAccount.erase(it);
        else
        {
            ++count;
            ++it;
        }
    }

    return count;
}

void BnetSocketMgr::CacheReconnectSession(uint32 accountId, std::string const& remoteIp,
    BattleNet::SessionKey64 const& sessionKey, uint8 gameAccountRegion, std::string const& gameAccountName)
{
    if (accountId == 0)
        return;

    std::lock_guard<std::mutex> lock(_registryMutex);
    CachedReconnectSession entry;
    entry.RemoteIp = remoteIp;
    entry.SessionKey = sessionKey;
    entry.GameAccountRegion = gameAccountRegion;
    entry.GameAccountName = gameAccountName;
    entry.ExpiresAt = std::time(nullptr) + 300; // 5 minute resume window
    _reconnectSessions[accountId] = std::move(entry);
}

bool BnetSocketMgr::FindReconnectSession(uint32 accountId, std::string const& remoteIp, uint8 gameAccountRegion,
    std::string const& gameAccountName, BattleNet::SessionKey64& outSessionKey)
{
    std::lock_guard<std::mutex> lock(_registryMutex);
    auto it = _reconnectSessions.find(accountId);
    if (it == _reconnectSessions.end())
        return false;

    std::time_t now = std::time(nullptr);
    if (it->second.ExpiresAt < now)
    {
        _reconnectSessions.erase(it);
        return false;
    }

    if (it->second.RemoteIp != remoteIp ||
        it->second.GameAccountRegion != gameAccountRegion ||
        it->second.GameAccountName != gameAccountName)
        return false;

    outSessionKey = it->second.SessionKey;
    return true;
}

void BnetSocketMgr::InvalidateReconnectSession(uint32 accountId)
{
    std::lock_guard<std::mutex> lock(_registryMutex);
    _reconnectSessions.erase(accountId);
}

std::shared_ptr<BnetSession> BnetSocketMgr::FindSessionByAccountId(uint32 accountId)
{
    std::lock_guard<std::mutex> lock(_registryMutex);
    auto it = _sessionsByAccount.find(accountId);
    if (it == _sessionsByAccount.end())
        return nullptr;

    std::shared_ptr<BnetSession> session = it->second.lock();
    if (!session)
        _sessionsByAccount.erase(it);

    return session;
}

std::shared_ptr<BnetSession> BnetSocketMgr::FindSessionByPresenceId(uint32 presenceId)
{
    uint32 accountId = (presenceId >= BattleNet::PRESENCE_TOON_ID_BASE)
        ? (presenceId - BattleNet::PRESENCE_TOON_ID_BASE)
        : presenceId;
    return FindSessionByAccountId(accountId);
}

std::shared_ptr<BnetSession> BnetSocketMgr::FindSessionByToonName(std::string const& toonName)
{
    std::lock_guard<std::mutex> lock(_registryMutex);
    for (auto it = _sessionsByAccount.begin(); it != _sessionsByAccount.end(); )
    {
        std::shared_ptr<BnetSession> session = it->second.lock();
        if (!session)
        {
            it = _sessionsByAccount.erase(it);
            continue;
        }

        if (session->GetActiveToon().Name == toonName)
            return session;

        ++it;
    }

    return nullptr;
}

void BnetSocketMgr::UpdateLiveToonPresence(BattleNet::BnetLiveToonPresence const& presence)
{
    if (presence.WowAccountId == 0)
        return;

    std::vector<std::shared_ptr<BnetSession>> matchingSessions;
    {
        std::lock_guard<std::mutex> lock(_registryMutex);
        _liveToonsByWowAccount[presence.WowAccountId] = presence;

        for (auto it = _sessionsByAccount.begin(); it != _sessionsByAccount.end(); )
        {
            std::shared_ptr<BnetSession> session = it->second.lock();
            if (!session)
            {
                it = _sessionsByAccount.erase(it);
                continue;
            }

            if (session->GetWowAccountId() == presence.WowAccountId)
                matchingSessions.push_back(std::move(session));

            ++it;
        }
    }

    for (auto const& session : matchingSessions)
        session->QueueLiveToonPresence(presence);
}

void BnetSocketMgr::ClearLiveToonPresence(uint32 wowAccountId, uint32 realmId)
{
    if (wowAccountId == 0)
        return;

    std::vector<std::shared_ptr<BnetSession>> matchingSessions;
    {
        std::lock_guard<std::mutex> lock(_registryMutex);
        auto pIt = _liveToonsByWowAccount.find(wowAccountId);
        if (pIt != _liveToonsByWowAccount.end())
        {
            if (realmId != 0 && pIt->second.RealmId != realmId)
                return;

            _liveToonsByWowAccount.erase(pIt);
        }

        for (auto it = _sessionsByAccount.begin(); it != _sessionsByAccount.end(); )
        {
            std::shared_ptr<BnetSession> session = it->second.lock();
            if (!session)
            {
                it = _sessionsByAccount.erase(it);
                continue;
            }

            if (session->GetWowAccountId() == wowAccountId)
                matchingSessions.push_back(std::move(session));

            ++it;
        }
    }

    BattleNet::BnetLiveToonPresence offline;
    offline.InWorld = false;
    offline.WowAccountId = wowAccountId;
    for (auto const& session : matchingSessions)
        session->QueueLiveToonPresence(offline);
}

void BnetSocketMgr::ClearRealmPresence(uint32 realmId)
{
    if (realmId == 0)
        return;

    std::vector<std::pair<std::shared_ptr<BnetSession>, uint32>> clearedSessions;
    {
        std::lock_guard<std::mutex> lock(_registryMutex);
        std::vector<uint32> clearedWowAccounts;
        for (auto it = _liveToonsByWowAccount.begin(); it != _liveToonsByWowAccount.end(); )
        {
            if (it->second.RealmId == realmId)
            {
                clearedWowAccounts.push_back(it->first);
                it = _liveToonsByWowAccount.erase(it);
            }
            else
            {
                ++it;
            }
        }

        if (clearedWowAccounts.empty())
            return;

        for (auto it = _sessionsByAccount.begin(); it != _sessionsByAccount.end(); )
        {
            std::shared_ptr<BnetSession> session = it->second.lock();
            if (!session)
            {
                it = _sessionsByAccount.erase(it);
                continue;
            }

            uint32 wowId = session->GetWowAccountId();
            if (std::find(clearedWowAccounts.begin(), clearedWowAccounts.end(), wowId) != clearedWowAccounts.end())
                clearedSessions.emplace_back(std::move(session), wowId);

            ++it;
        }
    }

    for (auto const& [session, wowId] : clearedSessions)
    {
        BattleNet::BnetLiveToonPresence offline;
        offline.InWorld = false;
        offline.WowAccountId = wowId;
        session->QueueLiveToonPresence(offline);
    }
}

BattleNet::BnetLiveToonPresence BnetSocketMgr::GetLiveToonPresence(uint32 wowAccountId)
{
    std::lock_guard<std::mutex> lock(_registryMutex);
    auto it = _liveToonsByWowAccount.find(wowAccountId);
    if (it != _liveToonsByWowAccount.end())
        return it->second;

    return BattleNet::BnetLiveToonPresence{};
}

std::shared_ptr<BnetSession> BnetSocketMgr::ResolveTargetLocked(BattleNet::PlayerTarget const& target)
{
    uint32 accountId = 0;
    if (target.TargetTag == BattleNet::PlayerTarget::TAG_PRESENCE_ID)
        accountId = (target.PresenceId >= BattleNet::PRESENCE_TOON_ID_BASE)
            ? (target.PresenceId - BattleNet::PRESENCE_TOON_ID_BASE)
            : target.PresenceId;
    else if (target.TargetTag == BattleNet::PlayerTarget::TAG_ACCOUNT_ID)
        accountId = target.AccountId;
    else if (target.TargetTag == BattleNet::PlayerTarget::TAG_PROFILE_ADDRESS)
    {
        if (target.ProfileAddr.Type == BattleNet::BNET_PROFILE_RECORD_ACCOUNT)
            accountId = static_cast<uint32>(target.ProfileAddr.Id);
    }
    else if (target.TargetTag == BattleNet::PlayerTarget::TAG_TOON_NAME)
    {
        for (auto it = _sessionsByAccount.begin(); it != _sessionsByAccount.end(); )
        {
            std::shared_ptr<BnetSession> session = it->second.lock();
            if (!session)
            {
                it = _sessionsByAccount.erase(it);
                continue;
            }

            if (session->GetActiveToon().Name == target.ToonName.Name)
                return session;

            ++it;
        }

        return nullptr;
    }

    if (accountId == 0)
        return nullptr;

    auto it = _sessionsByAccount.find(accountId);
    if (it == _sessionsByAccount.end())
        return nullptr;

    std::shared_ptr<BnetSession> session = it->second.lock();
    if (!session)
        _sessionsByAccount.erase(it);

    return session;
}

bool BnetSocketMgr::TryAllocateChannelIndexLocked(uint32 accountId, uint8 preferred, uint8& outIdx) const
{
    if (preferred < BattleNet::MAX_BNET_CHAT_CHANNELS &&
        _accountChannelToConv.find({ accountId, preferred }) == _accountChannelToConv.end())
    {
        outIdx = preferred;
        return true;
    }

    for (uint8 idx = 0; idx < BattleNet::MAX_BNET_CHAT_CHANNELS; ++idx)
    {
        if (_accountChannelToConv.find({ accountId, idx }) == _accountChannelToConv.end())
        {
            outIdx = idx;
            return true;
        }
    }

    return false;
}

void BnetSocketMgr::CreateConversation(std::shared_ptr<BnetSession> const& creator, uint8 channelIdx,
    uint8 channelType, uint32 token, BattleNet::PlayerTarget const& target1, uint32 target2OrFlags)
{
    if (!creator)
        return;

    auto buildConvoToonHint = [](BnetSession const& member)
    {
        std::vector<std::pair<uint32, BattleNet::PresenceFieldVal>> fields;
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_TOON_FULL_NAME;
        v.ToonName = member.GetActiveToon();
        fields.emplace_back(BattleNet::PRESENCE_FIELD_TOON_FULL_NAME, v);
        return BattleNet::BuildS2C_PresUpdt(member.GetAccountId(), member.GetAccountId(), 1, fields);
    };

    std::vector<std::pair<std::shared_ptr<BnetSession>, std::vector<uint8>>> outPackets;
    {
        std::lock_guard<std::mutex> lock(_registryMutex);

        uint8 creatorChIdx = 0;
        if (!TryAllocateChannelIndexLocked(creator->GetAccountId(), channelIdx, creatorChIdx))
        {
            outPackets.emplace_back(creator,
                BattleNet::BuildS2C_ChatCJoiFailure(BattleNet::BNET_CHAT_ERR_MAX_CONVOS, channelType, true, token));
        }
        else
        {
            Conversation conv;
            conv.Id = _nextConversationId++;
            conv.ChannelType = channelType;

            uint32 creatorHandle = conv.NextMemberHandle++;
            conv.Members.push_back({ creator->GetAccountId(), creatorHandle, creatorChIdx });
            _accountChannelToConv[{ creator->GetAccountId(), creatorChIdx }] = conv.Id;

            std::vector<std::shared_ptr<BnetSession>> participants;
            participants.push_back(creator);

            std::vector<std::shared_ptr<BnetSession>> candidates;
            if (std::shared_ptr<BnetSession> peer1 = ResolveTargetLocked(target1))
                if (peer1->GetAccountId() != creator->GetAccountId() && peer1->IsInWorld())
                    candidates.push_back(peer1);

            uint32 target2AcctId = (target2OrFlags >= BattleNet::PRESENCE_TOON_ID_BASE)
                ? (target2OrFlags - BattleNet::PRESENCE_TOON_ID_BASE)
                : target2OrFlags;
            if (target2AcctId != 0 && target2AcctId != creator->GetAccountId())
            {
                auto it = _sessionsByAccount.find(target2AcctId);
                if (it != _sessionsByAccount.end())
                    if (std::shared_ptr<BnetSession> peer2 = it->second.lock())
                        if (peer2->IsInWorld() && std::find(candidates.begin(), candidates.end(), peer2) == candidates.end())
                            candidates.push_back(peer2);
            }

            bool peerHitMaxConvos = false;
            for (auto const& peer : candidates)
            {
                uint8 peerChIdx = 0;
                if (!TryAllocateChannelIndexLocked(peer->GetAccountId(), channelIdx, peerChIdx))
                {
                    peerHitMaxConvos = true;
                    continue;
                }

                uint32 peerHandle = conv.NextMemberHandle++;
                conv.Members.push_back({ peer->GetAccountId(), peerHandle, peerChIdx });
                _accountChannelToConv[{ peer->GetAccountId(), peerChIdx }] = conv.Id;
                participants.push_back(peer);
            }

            if (participants.size() < 2)
            {
                _accountChannelToConv.erase({ creator->GetAccountId(), creatorChIdx });
                uint16 err = peerHitMaxConvos
                    ? BattleNet::BNET_CHAT_ERR_PEER_MAX_CONVOS
                    : BattleNet::BNET_CHAT_ERR_CREATE_FAILED;
                outPackets.emplace_back(creator,
                    BattleNet::BuildS2C_ChatCJoiFailure(err, channelType, true, token));
            }
            else
            {
                std::vector<std::pair<uint32, uint32>> roster;
                roster.reserve(conv.Members.size());
                for (auto const& member : conv.Members)
                    roster.emplace_back(member.MemberHandle, member.AccountId);

                // Ensure every participant has a displayable toon name for non-friend peers before joining
                for (std::size_t i = 0; i < participants.size(); ++i)
                {
                    for (std::size_t j = 0; j < participants.size(); ++j)
                    {
                        if (i == j)
                            continue;

                        outPackets.emplace_back(participants[i], buildConvoToonHint(*participants[j]));
                    }
                }

                for (std::size_t i = 0; i < participants.size(); ++i)
                {
                    bool isCreator = (i == 0);
                    outPackets.emplace_back(participants[i],
                        BattleNet::BuildS2C_ChatCJoiSuccess(conv.Members[i].MemberHandle, conv.Members[i].ChannelIdx,
                            channelType, isCreator, isCreator ? token : 0));
                    outPackets.emplace_back(participants[i],
                        BattleNet::BuildS2C_ChatCMemJoin(conv.Members[i].ChannelIdx, true, roster));
                }

                _conversations[conv.Id] = std::move(conv);
            }
        }
    }

    for (auto& [session, pkt] : outPackets)
        session->SendAuroraPacket(pkt);
}

void BnetSocketMgr::InviteToConversation(std::shared_ptr<BnetSession> const& inviter, uint8 channelIdx,
    BattleNet::PlayerTarget const& target, uint32 token)
{
    if (!inviter)
        return;

    auto buildConvoToonHint = [](BnetSession const& member)
    {
        std::vector<std::pair<uint32, BattleNet::PresenceFieldVal>> fields;
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_TOON_FULL_NAME;
        v.ToonName = member.GetActiveToon();
        fields.emplace_back(BattleNet::PRESENCE_FIELD_TOON_FULL_NAME, v);
        return BattleNet::BuildS2C_PresUpdt(member.GetAccountId(), member.GetAccountId(), 1, fields);
    };

    std::vector<std::pair<std::shared_ptr<BnetSession>, std::vector<uint8>>> outPackets;
    {
        std::lock_guard<std::mutex> lock(_registryMutex);

        auto mapIt = _accountChannelToConv.find({ inviter->GetAccountId(), channelIdx });
        if (mapIt == _accountChannelToConv.end())
        {
            outPackets.emplace_back(inviter,
                BattleNet::BuildS2C_ChatCIfl(BattleNet::BNET_CHAT_ERR_NOT_IN_CHANNEL, token, channelIdx));
        }
        else
        {
            auto convIt = _conversations.find(mapIt->second);
            if (convIt == _conversations.end())
            {
                outPackets.emplace_back(inviter,
                    BattleNet::BuildS2C_ChatCIfl(BattleNet::BNET_CHAT_ERR_NOT_IN_CHANNEL, token, channelIdx));
            }
            else
            {
                std::shared_ptr<BnetSession> peer = ResolveTargetLocked(target);
                Conversation& conv = convIt->second;
                if (!peer || !peer->IsInWorld())
                {
                    outPackets.emplace_back(inviter,
                        BattleNet::BuildS2C_ChatCIfl(BattleNet::BNET_CHAT_WHISPER_ERR_OFFLINE, token, channelIdx));
                }
                else if (conv.Members.size() >= 12)
                {
                    outPackets.emplace_back(inviter,
                        BattleNet::BuildS2C_ChatCIfl(BattleNet::BNET_CHAT_ERR_CHANNEL_FULL, token, channelIdx));
                }
                else
                {
                    bool alreadyIn = false;
                    for (auto const& member : conv.Members)
                        if (member.AccountId == peer->GetAccountId())
                            alreadyIn = true;

                    if (alreadyIn)
                    {
                        outPackets.emplace_back(inviter,
                            BattleNet::BuildS2C_ChatCIfl(BattleNet::BNET_CHAT_ERR_ALREADY_IN_CONVO, token, channelIdx));
                    }
                    else
                    {
                        uint8 peerChIdx = 0;
                        if (!TryAllocateChannelIndexLocked(peer->GetAccountId(), channelIdx, peerChIdx))
                        {
                            outPackets.emplace_back(inviter,
                                BattleNet::BuildS2C_ChatCIfl(BattleNet::BNET_CHAT_ERR_PEER_MAX_CONVOS, token, channelIdx));
                        }
                        else
                        {
                            uint32 peerHandle = conv.NextMemberHandle++;
                            conv.Members.push_back({ peer->GetAccountId(), peerHandle, peerChIdx });
                            _accountChannelToConv[{ peer->GetAccountId(), peerChIdx }] = conv.Id;

                            std::vector<std::pair<uint32, uint32>> roster;
                            roster.reserve(conv.Members.size());
                            for (auto const& member : conv.Members)
                                roster.emplace_back(member.MemberHandle, member.AccountId);

                            std::vector<uint8> peerHint = buildConvoToonHint(*peer);
                            std::vector<std::pair<uint32, uint32>> delta = { { peerHandle, peer->GetAccountId() } };
                            for (auto const& member : conv.Members)
                            {
                                if (member.AccountId == peer->GetAccountId())
                                    continue;

                                auto sIt = _sessionsByAccount.find(member.AccountId);
                                if (sIt != _sessionsByAccount.end())
                                {
                                    if (std::shared_ptr<BnetSession> existing = sIt->second.lock())
                                    {
                                        outPackets.emplace_back(peer, buildConvoToonHint(*existing));
                                        outPackets.emplace_back(existing, peerHint);
                                        outPackets.emplace_back(std::move(existing),
                                            BattleNet::BuildS2C_ChatCMemJoin(member.ChannelIdx, false, delta));
                                    }
                                }
                            }

                            outPackets.emplace_back(peer,
                                BattleNet::BuildS2C_ChatCJoiSuccess(peerHandle, peerChIdx, conv.ChannelType, false, 0));
                            outPackets.emplace_back(peer,
                                BattleNet::BuildS2C_ChatCMemJoin(peerChIdx, true, roster));
                        }
                    }
                }
            }
        }
    }

    for (auto& [session, pkt] : outPackets)
        session->SendAuroraPacket(pkt);
}

void BnetSocketMgr::LeaveConversation(std::shared_ptr<BnetSession> const& leaver, uint8 channelIdx)
{
    if (!leaver)
        return;

    std::vector<std::pair<std::shared_ptr<BnetSession>, std::vector<uint8>>> outPackets;
    {
        std::lock_guard<std::mutex> lock(_registryMutex);

        auto key = std::make_pair(leaver->GetAccountId(), channelIdx);
        auto mapIt = _accountChannelToConv.find(key);
        if (mapIt == _accountChannelToConv.end())
            return;

        uint32 convId = mapIt->second;
        _accountChannelToConv.erase(mapIt);

        auto convIt = _conversations.find(convId);
        if (convIt == _conversations.end())
            return;

        Conversation& conv = convIt->second;
        uint32 leftHandle = 0;
        for (auto it = conv.Members.begin(); it != conv.Members.end(); ++it)
        {
            if (it->AccountId == leaver->GetAccountId())
            {
                leftHandle = it->MemberHandle;
                conv.Members.erase(it);
                break;
            }
        }

        if (leftHandle != 0)
        {
            // Confirm leave back to the leaver via S2C Chat::CMem so stock Battle.net.dll fires ChannelLeft
            outPackets.emplace_back(leaver,
                BattleNet::BuildS2C_ChatCMemLeave(channelIdx, leftHandle, BattleNet::BNET_CHAT_LEAVE_NORMAL));

            for (auto const& member : conv.Members)
            {
                auto sIt = _sessionsByAccount.find(member.AccountId);
                if (sIt != _sessionsByAccount.end())
                    if (std::shared_ptr<BnetSession> peer = sIt->second.lock())
                        outPackets.emplace_back(std::move(peer),
                            BattleNet::BuildS2C_ChatCMemLeave(member.ChannelIdx, leftHandle,
                                BattleNet::BNET_CHAT_LEAVE_NORMAL));
            }
        }

        // In WoW 3.3.5a, when a 3+ member RealID conversation drops down to 2 members,
        // close the conversation so both remaining clients convert it to a whisper.
        if (conv.ChannelType == BattleNet::BNET_CHAT_CHANNEL_CONVO && conv.Members.size() == 2)
        {
            for (auto const& member : conv.Members)
            {
                _accountChannelToConv.erase({ member.AccountId, member.ChannelIdx });
                auto sIt = _sessionsByAccount.find(member.AccountId);
                if (sIt != _sessionsByAccount.end())
                    if (std::shared_ptr<BnetSession> peer = sIt->second.lock())
                        outPackets.emplace_back(std::move(peer),
                            BattleNet::BuildS2C_ChatCMemLeave(member.ChannelIdx, member.MemberHandle,
                                BattleNet::BNET_CHAT_LEAVE_CONVERTED_TO_WHISPER));
            }

            conv.Members.clear();
        }

        if (conv.Members.empty())
            _conversations.erase(convIt);
    }

    for (auto& [session, pkt] : outPackets)
        session->SendAuroraPacket(pkt);
}

void BnetSocketMgr::SendConversationMessage(std::shared_ptr<BnetSession> const& sender, uint8 channelIdx,
    std::string const& message)
{
    if (!sender)
        return;

    std::vector<std::pair<std::shared_ptr<BnetSession>, std::vector<uint8>>> outPackets;
    {
        std::lock_guard<std::mutex> lock(_registryMutex);

        auto mapIt = _accountChannelToConv.find({ sender->GetAccountId(), channelIdx });
        if (mapIt == _accountChannelToConv.end())
            return;

        auto convIt = _conversations.find(mapIt->second);
        if (convIt == _conversations.end())
            return;

        Conversation const& conv = convIt->second;
        uint32 senderHandle = 0;
        for (auto const& member : conv.Members)
        {
            if (member.AccountId == sender->GetAccountId())
            {
                senderHandle = member.MemberHandle;
                break;
            }
        }

        if (senderHandle == 0)
            return;

        for (auto const& member : conv.Members)
        {
            auto sIt = _sessionsByAccount.find(member.AccountId);
            if (sIt != _sessionsByAccount.end())
                if (std::shared_ptr<BnetSession> peer = sIt->second.lock())
                    outPackets.emplace_back(std::move(peer),
                        BattleNet::BuildS2C_ChatCMsg(senderHandle, message, member.ChannelIdx));
        }
    }

    for (auto& [session, pkt] : outPackets)
        session->SendAuroraPacket(pkt);
}
