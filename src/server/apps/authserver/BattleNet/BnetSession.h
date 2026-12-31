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

#ifndef AZEROTHCORE_BNET_SESSION_H
#define AZEROTHCORE_BNET_SESSION_H

#include "AsyncCallbackProcessor.h"
#include "BnetBitStream.h"
#include "BnetCrypto.h"
#include "BnetWorldLink.h"
#include "Define.h"
#include "QueryResult.h"
#include "Socket.h"
#include <atomic>
#include <mutex>
#include <string>
#include <vector>

struct BnetGameAccountInfo
{
    uint32 WowAccountId = 0;
    uint8 Region = BattleNet::BNET_REGION_US;
    std::string GameAccountName;
    std::string WowUsername;
    uint64 Flags = BattleNet::BNET_GAME_ACCOUNT_FLAG_NONE;
};

struct BnetAccountInfo
{
    uint32 Id = 0;
    uint8 Region = BattleNet::BNET_REGION_US;
    std::string Email;
    BattleNet::AccountFullName FullName;
    uint64 Flags = BattleNet::BNET_ACCOUNT_FLAG_NONE;
    bool Locked = false;
    BattleNet::Salt32 Salt = {};
    BattleNet::Verifier128 Verifier = {};
    std::string BroadcastMsg;
    int32 BroadcastTime = 0;
    std::vector<BnetGameAccountInfo> GameAccounts;
};

class BnetSession final : public Socket<BnetSession>
{
public:
    explicit BnetSession(IoContextTcpSocket&& socket);

    void Start() override;
    bool Update() final;
    void OnClose() override;

    void SendAuroraPacket(std::vector<uint8> const& pkt);

    [[nodiscard]] bool IsAuthenticated() const { return _authenticated; }
    [[nodiscard]] bool IsInWorld() const { return _liveToon.InWorld; }
    [[nodiscard]] uint32 GetAccountId() const { return _account.Id; }
    [[nodiscard]] uint32 GetWowAccountId() const { return _selectedGameAccount.WowAccountId; }
    [[nodiscard]] uint32 GetToonPresenceId() const { return BattleNet::PRESENCE_TOON_ID_BASE + _account.Id; }
    [[nodiscard]] BnetAccountInfo const& GetAccountInfo() const { return _account; }
    [[nodiscard]] BattleNet::ToonFullName const& GetActiveToon() const { return _activeToon; }

    void QueueLiveToonPresence(BattleNet::BnetLiveToonPresence const& presence);
    void MarkReplacedByNewSession() { _replaced.store(true); }
    std::vector<uint8> BuildToonPresencePacket(uint8 online) const;
    std::vector<uint8> BuildAccountPresencePacket(uint8 online) const;
    void SendPresencePacketsTo(BnetSession& recipient, uint8 online) const;

protected:
    SocketReadCallbackResult ReadHandler() final;

private:
    enum AuthStage : uint8
    {
        STAGE_INIT              = 0,
        STAGE_WAIT_SRP_PROOF    = 1,
        STAGE_WAIT_GAME_ACCOUNT = 2,
        STAGE_WAIT_EENC         = 3,
        STAGE_AUTHENTICATED     = 4,
        STAGE_WAIT_RECN_PROOF   = 5,
        STAGE_WAIT_RECN_EENC    = 6
    };

    int DispatchFrame(BattleNet::BitReader& r, BattleNet::FrameHeader const& hdr);
    int HandleConn(BattleNet::BitReader& r, uint8 cmd);
    int HandleAuth(BattleNet::BitReader& r, uint8 cmd);
    int HandleWoWR(BattleNet::BitReader& r, uint8 cmd);
    int HandleFrnd(BattleNet::BitReader& r, uint8 cmd);
    int HandlePres(BattleNet::BitReader& r, uint8 cmd);
    int HandleChat(BattleNet::BitReader& r, uint8 cmd);
    int HandleSupp(BattleNet::BitReader& r, uint8 cmd);
    int HandleCach(BattleNet::BitReader& r, uint8 cmd);

    void CheckIpCallback(PreparedQueryResult result);
    void RealmListCountsCallback(PreparedQueryResult result);

    void SendSelectGameAccountPrompt();
    void CompleteAuthentication();
    void CompleteReconnection();
    void SendInitialSocialState();
    void SendSelfToonReady();
    void ApplyLiveToonPresence(BattleNet::BnetLiveToonPresence next, bool broadcastChanges);
    [[nodiscard]] std::string GetFallbackToonName() const;
    void BroadcastPresenceToFriends(uint8 online);
    void SendRealmListBurst(std::vector<std::pair<BattleNet::BnetRealmHandle, uint16>> const& toonCounts);

    bool LoadAccountByEmail(std::string const& email, BnetAccountInfo& out);
    bool LoadAccountById(uint32 accountId, BnetAccountInfo& out);
    uint32 ResolveTargetAccountId(BattleNet::PlayerTarget const& target);
    std::vector<BattleNet::FriendAddAccount> LoadFriends(uint32 accountId);
    std::vector<BattleNet::FriendInviteAdd> LoadIncomingInvites(uint32 accountId);
    std::vector<std::pair<uint32, BattleNet::AccountFullName>> LoadBlocks(uint32 accountId);
    bool IsBlocked(uint32 accountId, uint32 blockedAccountId);
    bool IsBlockedBetween(uint32 accountA, uint32 accountB);
    void RecordReport(uint32 targetAccountId, std::string const& reason, std::string const& note);

    std::vector<uint8> _recvBuf;
    uint8 _stickyChannel = 0;
    bool _pendingDecryptEnable = false;

    BattleNet::AuroraStreamRC4 _decryptRC4;
    BattleNet::AuroraStreamRC4 _encryptRC4;
    BattleNet::Srp6ServerState _srp;
    BattleNet::SessionKey64 _sessionKey = {};

    AuthStage _authStage = STAGE_INIT;
    bool _authenticated = false;
    bool _loggedOutGracefully = false;
    std::atomic<bool> _replaced = false;
    std::array<uint8, 32> _recnNonce = {};
    BnetAccountInfo _account;
    BnetGameAccountInfo _selectedGameAccount;
    std::string _clientOs = "Win";
    BattleNet::ToonFullName _activeToon;
    std::string _activeRealmName;
    BattleNet::BnetLiveToonPresence _liveToon;
    std::mutex _liveToonMutex;
    bool _hasPendingLiveToon = false;
    BattleNet::BnetLiveToonPresence _pendingLiveToon;
    int32 _onlineTime = 0;
    bool _afk = false;
    bool _dnd = false;
    uint8 _nextChatChannelIdx = 0;

    QueryCallbackProcessor _queryProcessor;
};

#endif // AZEROTHCORE_BNET_SESSION_H
