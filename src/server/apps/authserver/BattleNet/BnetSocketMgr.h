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

#ifndef AZEROTHCORE_BNET_SOCKETMGR_H
#define AZEROTHCORE_BNET_SOCKETMGR_H

#include "BnetCrypto.h"
#include "BnetSession.h"
#include "BnetWorldLink.h"
#include "SocketMgr.h"
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct BnetConfig
{
    bool EnableRC4 = true;
    bool UseAuthModule = true;
    uint32 PingTimeoutMs = 30000;
    std::string WorldLinkBindIP = "127.0.0.1";
    uint16 WorldLinkPort = 1120;
    std::string WorldLinkSecret;
    // Emulator Schnorr private key x (128B LE) used to sign Auth::Prf 0x00 / 0x03 proofs.
    // Blizzard's official private Schnorr key (matching 2010 Password.dll 0x3896d1e0) is currently
    // unobtainable; this key defaults to kDefaultEmulatorSchnorrPrivateKey unless configured in authserver.conf.
    BattleNet::SchnorrKey128 SchnorrPrivKey = BattleNet::kDefaultEmulatorSchnorrPrivateKey;
};

class BnetSocketMgr : public SocketMgr<BnetSession>
{
    typedef SocketMgr<BnetSession> BaseSocketMgr;

public:
    static BnetSocketMgr& Instance()
    {
        static BnetSocketMgr instance;
        return instance;
    }

    bool StartNetwork(Acore::Asio::IoContext& ioContext, std::string const& bindIp, uint16 port, int threadCount = 1) override;
    void StopNetwork() override;

    [[nodiscard]] BnetConfig const& GetConfig() const { return _config; }

    void RegisterAuthenticatedSession(std::shared_ptr<BnetSession> const& session);
    void UnregisterSession(uint32 accountId, BnetSession const* session);
    [[nodiscard]] uint64 GetOnlineSessionCount();

    void CacheReconnectSession(uint32 accountId, std::string const& remoteIp, BattleNet::SessionKey64 const& sessionKey,
        uint8 gameAccountRegion, std::string const& gameAccountName);
    bool FindReconnectSession(uint32 accountId, std::string const& remoteIp, uint8 gameAccountRegion,
        std::string const& gameAccountName, BattleNet::SessionKey64& outSessionKey);
    void InvalidateReconnectSession(uint32 accountId);

    std::shared_ptr<BnetSession> FindSessionByAccountId(uint32 accountId);
    std::shared_ptr<BnetSession> FindSessionByPresenceId(uint32 presenceId);
    std::shared_ptr<BnetSession> FindSessionByToonName(std::string const& toonName);

    // Live in-world character presence pushed from worldserver over the Battle.net world link
    void UpdateLiveToonPresence(BattleNet::BnetLiveToonPresence const& presence);
    void ClearLiveToonPresence(uint32 wowAccountId, uint32 realmId = 0);
    void ClearRealmPresence(uint32 realmId);
    BattleNet::BnetLiveToonPresence GetLiveToonPresence(uint32 wowAccountId);

    // Multi-party RealID chat conversations (Chat::CCIn / CInv / CLea / CMsg)
    void CreateConversation(std::shared_ptr<BnetSession> const& creator, uint8 channelIdx, uint8 channelType,
        uint32 token, BattleNet::PlayerTarget const& target1, uint32 target2OrFlags);
    void InviteToConversation(std::shared_ptr<BnetSession> const& inviter, uint8 channelIdx,
        BattleNet::PlayerTarget const& target, uint32 token);
    void LeaveConversation(std::shared_ptr<BnetSession> const& leaver, uint8 channelIdx);
    void SendConversationMessage(std::shared_ptr<BnetSession> const& sender, uint8 channelIdx,
        std::string const& message);

protected:
    NetworkThread<BnetSession>* CreateThreads() const override;

    static void OnSocketAccept(IoContextTcpSocket&& sock, uint32 threadIndex)
    {
        Instance().OnSocketOpen(std::move(sock), threadIndex);
    }

private:
    struct ConversationMember
    {
        uint32 AccountId = 0;
        uint32 MemberHandle = 0;
        uint8 ChannelIdx = 0;
    };

    struct Conversation
    {
        uint32 Id = 0;
        uint8 ChannelType = BattleNet::BNET_CHAT_CHANNEL_CONVO;
        uint32 NextMemberHandle = 1;
        std::vector<ConversationMember> Members;
    };

    struct CachedReconnectSession
    {
        std::string RemoteIp;
        BattleNet::SessionKey64 SessionKey = {};
        uint8 GameAccountRegion = BattleNet::BNET_REGION_US;
        std::string GameAccountName;
        std::time_t ExpiresAt = 0;
    };

    bool LoadConfiguration();
    std::shared_ptr<BnetSession> ResolveTargetLocked(BattleNet::PlayerTarget const& target);
    [[nodiscard]] bool TryAllocateChannelIndexLocked(uint32 accountId, uint8 preferred, uint8& outIdx) const;

    BnetConfig _config;
    std::unique_ptr<AsyncAcceptor> _worldLinkAcceptor;
    std::mutex _registryMutex;
    std::unordered_map<uint32, std::weak_ptr<BnetSession>> _sessionsByAccount;
    std::unordered_map<uint32, CachedReconnectSession> _reconnectSessions;
    std::unordered_map<uint32, BattleNet::BnetLiveToonPresence> _liveToonsByWowAccount;
    std::map<uint32, Conversation> _conversations;
    // (accountId, channelIdx) -> conversationId
    std::map<std::pair<uint32, uint8>, uint32> _accountChannelToConv;
    uint32 _nextConversationId = 1;
};

#define sBnetSocketMgr BnetSocketMgr::Instance()

#endif // AZEROTHCORE_BNET_SOCKETMGR_H
