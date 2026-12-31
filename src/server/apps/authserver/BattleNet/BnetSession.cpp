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

#include "BnetSession.h"
#include "AuthCodes.h"
#include "BnetSocketMgr.h"
#include "CryptoRandom.h"
#include "DatabaseEnv.h"
#include "HMAC.h"
#include "Log.h"
#include "RealmList.h"
#include "StringFormat.h"
#include <cstring>
#include <ctime>
#include <functional>

namespace
{
    std::string ClampUtf8Bytes(std::string const& input, std::size_t maxBytes)
    {
        if (input.size() <= maxBytes)
            return input;

        std::size_t end = maxBytes;
        while (end > 0 && (static_cast<uint8>(input[end]) & 0xC0) == 0x80)
            --end;

        return input.substr(0, end);
    }
}

BnetSession::BnetSession(IoContextTcpSocket&& socket) : Socket(std::move(socket))
{
}

void BnetSession::Start()
{
    std::string ipAddress = GetRemoteIpAddress().to_string();
    LOG_DEBUG("server.battlenet", "Accepted Battle.net connection from {}:{}", ipAddress, GetRemotePort());

    LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_IP_INFO);
    stmt->SetData(0, ipAddress);

    _queryProcessor.AddCallback(LoginDatabase.AsyncQuery(stmt).WithPreparedCallback(
        std::bind(&BnetSession::CheckIpCallback, this, std::placeholders::_1)));
}

bool BnetSession::Update()
{
    if (!Socket::Update())
        return false;

    _queryProcessor.ProcessReadyCallbacks();

    if (_authenticated)
    {
        BattleNet::BnetLiveToonPresence pending;
        bool hasPending = false;
        {
            std::lock_guard<std::mutex> lock(_liveToonMutex);
            if (_hasPendingLiveToon)
            {
                pending = std::move(_pendingLiveToon);
                _hasPendingLiveToon = false;
                hasPending = true;
            }
        }

        if (hasPending)
            ApplyLiveToonPresence(std::move(pending), true);
    }

    return true;
}

void BnetSession::QueueLiveToonPresence(BattleNet::BnetLiveToonPresence const& presence)
{
    std::lock_guard<std::mutex> lock(_liveToonMutex);
    _pendingLiveToon = presence;
    _hasPendingLiveToon = true;
}

void BnetSession::OnClose()
{
    if (_authenticated && _account.Id != 0 && !_replaced.load())
    {
        if (!_loggedOutGracefully)
            sBnetSocketMgr.CacheReconnectSession(_account.Id, GetRemoteIpAddress().to_string(),
                _sessionKey, _selectedGameAccount.Region, _selectedGameAccount.WowUsername);
        else
            sBnetSocketMgr.InvalidateReconnectSession(_account.Id);

        if (_liveToon.InWorld)
            BroadcastPresenceToFriends(0);

        LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_ACCOUNT_ONLINE);
        stmt->SetData(0, static_cast<uint8>(0));
        stmt->SetData(1, _account.Id);
        LoginDatabase.Execute(stmt);

        sBnetSocketMgr.UnregisterSession(_account.Id, this);
    }
}

void BnetSession::CheckIpCallback(PreparedQueryResult result)
{
    if (result)
    {
        bool banned = false;
        for (auto const& fields : *result)
        {
            if (fields[0].Get<uint64>() != 0)
            {
                banned = true;
                break;
            }
        }

        if (banned)
        {
            LOG_DEBUG("server.battlenet", "Rejected banned IP {}:{}", GetRemoteIpAddress().to_string(), GetRemotePort());
            SendAuroraPacket(BattleNet::BuildS2C_AuthLgonFailure(BattleNet::BNET_AUTH_BANNED));
            DelayedCloseSocket();
            return;
        }
    }

    AsyncRead();
}

void BnetSession::SendAuroraPacket(std::vector<uint8> const& pkt)
{
    if (pkt.empty())
        return;

    std::vector<uint8> wire = pkt;
    if (_encryptRC4.IsEnabled())
        _encryptRC4.Process(wire.data(), wire.size());

    MessageBuffer buffer(wire.size());
    buffer.Write(wire.data(), wire.size());
    QueuePacket(std::move(buffer));
}

SocketReadCallbackResult BnetSession::ReadHandler()
{
    MessageBuffer& packet = GetReadBuffer();
    std::size_t active = packet.GetActiveSize();
    if (active == 0)
        return SocketReadCallbackResult::KeepReading;

    std::size_t oldSize = _recvBuf.size();
    uint8 const* ptr = packet.GetReadPointer();
    _recvBuf.insert(_recvBuf.end(), ptr, ptr + active);
    packet.ReadCompleted(active);

    if (_decryptRC4.IsEnabled() && !_pendingDecryptEnable)
        _decryptRC4.Process(_recvBuf.data() + oldSize, active);

    std::size_t offset = 0;
    while (offset < _recvBuf.size())
    {
        BattleNet::BitReader r(_recvBuf.data() + offset, _recvBuf.size() - offset);
        uint8 savedSticky = _stickyChannel;
        BattleNet::FrameHeader hdr;
        if (!BattleNet::ReadFrameHeader(r, _stickyChannel, hdr))
        {
            _stickyChannel = savedSticky;
            break;
        }

        int rc = DispatchFrame(r, hdr);
        if (rc == 0)
        {
            _stickyChannel = savedSticky;
            break;
        }

        if (rc < 0)
        {
            LOG_DEBUG("server.battlenet", "Closing session {}:{} after frame error (ch={}, cmd={})",
                GetRemoteIpAddress().to_string(), GetRemotePort(), hdr.Channel, hdr.Command);
            CloseSocket();
            return SocketReadCallbackResult::Stop;
        }

        std::size_t consumed = r.GetBytesConsumed();
        if (consumed == 0)
            consumed = 1;

        offset += consumed;

        if (_pendingDecryptEnable)
        {
            _pendingDecryptEnable = false;
            if (offset < _recvBuf.size() && _decryptRC4.IsEnabled())
                _decryptRC4.Process(_recvBuf.data() + offset, _recvBuf.size() - offset);
        }
    }

    if (offset > 0)
        _recvBuf.erase(_recvBuf.begin(), _recvBuf.begin() + static_cast<std::ptrdiff_t>(offset));

    return SocketReadCallbackResult::KeepReading;
}

int BnetSession::DispatchFrame(BattleNet::BitReader& r, BattleNet::FrameHeader const& hdr)
{
    switch (hdr.Channel)
    {
        case BattleNet::CH_CONN: return HandleConn(r, hdr.Command);
        case BattleNet::CH_AUTH: return HandleAuth(r, hdr.Command);
        case BattleNet::CH_WOWR: return HandleWoWR(r, hdr.Command);
        case BattleNet::CH_FRND: return HandleFrnd(r, hdr.Command);
        case BattleNet::CH_PRES: return HandlePres(r, hdr.Command);
        case BattleNet::CH_CHAT: return HandleChat(r, hdr.Command);
        case BattleNet::CH_SUPP: return HandleSupp(r, hdr.Command);
        case BattleNet::CH_CACH: return HandleCach(r, hdr.Command);
        default: return -1;
    }
}

int BnetSession::HandleConn(BattleNet::BitReader& r, uint8 cmd)
{
    switch (cmd)
    {
        case BattleNet::CONN_NUL:
            SendAuroraPacket(BattleNet::BuildS2C_ConnNul());
            return 1;
        case BattleNet::CONN_EENC:
            if (_authStage != STAGE_WAIT_EENC && _authStage != STAGE_WAIT_RECN_EENC)
                return -1;

            _decryptRC4.InitAurora(BattleNet::kAuroraC2SSeed, _sessionKey);
            _encryptRC4.InitAurora(BattleNet::kAuroraS2CSeed, _sessionKey);
            _pendingDecryptEnable = true;
            if (_authStage == STAGE_WAIT_EENC)
            {
                if (_account.GameAccounts.size() > 1)
                    SendSelectGameAccountPrompt();
                else
                    CompleteAuthentication();
            }
            else if (_authStage == STAGE_WAIT_RECN_EENC)
            {
                CompleteReconnection();
            }

            return 1;
        case BattleNet::CONN_LOUT:
            _loggedOutGracefully = true;
            return -1;
        case BattleNet::CONN_DDIS:
        {
            uint32 timeout = 0;
            uint16 error = 0;
            if (!r.ReadU32(timeout) || !r.ReadU16(error))
                return r.IsIncomplete() ? 0 : -1;

            LOG_DEBUG("server.battlenet", "Conn::DDis from {}:{} timeout={} error={}",
                GetRemoteIpAddress().to_string(), GetRemotePort(), timeout, error);
            if (error != 0)
                SendAuroraPacket(BattleNet::BuildS2C_ConnBoom(error));

            return -1;
        }
        default:
            return -1;
    }
}

int BnetSession::HandleAuth(BattleNet::BitReader& r, uint8 cmd)
{
    switch (cmd)
    {
        case BattleNet::AUTH_LGON:
        {
            BattleNet::AuthLgonC2S msg;
            if (!BattleNet::DecodeC2S_AuthLgon(r, msg))
                return r.IsIncomplete() ? 0 : -1;

            LOG_DEBUG("server.battlenet", "Auth::Lgon from {}:{} email='{}' versions={}",
                GetRemoteIpAddress().to_string(), GetRemotePort(), msg.Email, msg.Header.Versions.size());

            _clientOs = (msg.Header.Platform == BattleNet::MakeFourCC("OSX") || msg.Header.Platform == BattleNet::MakeFourCC("Mc64"))
                ? "OSX"
                : "Win";

            // Emit Conn::SVer + Conn::Stun matching stock 2010 Aurora logon servers
            SendAuroraPacket(BattleNet::BuildS2C_ConnSVer(1));
            SendAuroraPacket(BattleNet::BuildS2C_ConnStun(0x7F000001u, 1119, 0x7F000001u, 1119));

            if (!msg.HasEmail || msg.Email.empty())
            {
                SendAuroraPacket(BattleNet::BuildS2C_AuthLgonFailure(BattleNet::BNET_AUTH_INVALID_CREDENTIALS));
                return 1;
            }

            if (!LoadAccountByEmail(msg.Email, _account))
            {
                LOG_DEBUG("server.battlenet", "Unknown Battle.net account '{}'", msg.Email);
                SendAuroraPacket(BattleNet::BuildS2C_AuthLgonFailure(BattleNet::BNET_AUTH_UNKNOWN_ACCOUNT));
                return 1;
            }

            if (_account.Locked)
            {
                SendAuroraPacket(BattleNet::BuildS2C_AuthLgonFailure(BattleNet::BNET_AUTH_ACCOUNT_LOCKED));
                return 1;
            }

            if (_account.GameAccounts.empty())
            {
                LOG_WARN("server.battlenet", "Battle.net account '{}' (id={}) has no linked WoW account in battlenet_account_links.",
                    _account.Email, _account.Id);
                SendAuroraPacket(BattleNet::BuildS2C_AuthLgonFailure(BattleNet::BNET_AUTH_NO_GAME_ACCOUNT));
                return 1;
            }

            _selectedGameAccount = _account.GameAccounts[0];

            // Optional dev bypass for unmodified stock Battle.net.dll (disabled when UseAuthModule=1)
            if (!sBnetSocketMgr.GetConfig().UseAuthModule)
            {
                _sessionKey.fill(0);
                CompleteAuthentication();
                return 1;
            }

            // Exact Blizzard 2010 Password.dll (8f52906a.auth) Opcode 0x00 Challenge (321 bytes):
            //   [0x00][I (32B)][s (32B)][B_le (128B)][serverChallenge r_sig (128B)]
            _srp.InitChallenge(_account.Email, _account.Salt, _account.Verifier, sBnetSocketMgr.GetConfig().SchnorrPrivKey);

            std::vector<uint8> modData;
            modData.reserve(1 + 32 + 32 + 128 + 128);
            modData.push_back(BattleNet::BNET_AUTH_MOD_OP_PASSWORD_CHALLENGE);
            modData.insert(modData.end(), _srp.GetAccountHashI().begin(), _srp.GetAccountHashI().end());
            modData.insert(modData.end(), _srp.GetSalt().begin(), _srp.GetSalt().end());
            modData.insert(modData.end(), _srp.GetServerB().begin(), _srp.GetServerB().end());
            modData.insert(modData.end(), _srp.GetServerChallengeR().begin(), _srp.GetServerChallengeR().end());

            _authStage = STAGE_WAIT_SRP_PROOF;
            SendAuroraPacket(BattleNet::BuildS2C_AuthPrfSingle(BattleNet::kPasswordModuleHash, modData));
            return 1;
        }
        case BattleNet::AUTH_RECN:
        {
            BattleNet::AuthRecnC2S msg;
            if (!BattleNet::DecodeC2S_AuthRecn(r, msg))
                return r.IsIncomplete() ? 0 : -1;

            LOG_DEBUG("server.battlenet", "Auth::Recn from {}:{} email='{}' gameAccount='{}'",
                GetRemoteIpAddress().to_string(), GetRemotePort(), msg.Email, msg.GameAccountName);

            _clientOs = (msg.Header.Platform == BattleNet::MakeFourCC("OSX") || msg.Header.Platform == BattleNet::MakeFourCC("Mc64"))
                ? "OSX"
                : "Win";

            SendAuroraPacket(BattleNet::BuildS2C_ConnSVer(1));
            SendAuroraPacket(BattleNet::BuildS2C_ConnStun(0x7F000001u, 1119, 0x7F000001u, 1119));

            if (!LoadAccountByEmail(msg.Email, _account) || _account.Locked || _account.GameAccounts.empty())
            {
                SendAuroraPacket(BattleNet::BuildS2C_AuthRecnFailure(BattleNet::BNET_AUTH_CANT_RESUME_SESSION));
                return 1;
            }

            BattleNet::SessionKey64 cachedKey = {};
            if (!sBnetSocketMgr.FindReconnectSession(_account.Id, GetRemoteIpAddress().to_string(),
                msg.GameAccountRegion, msg.GameAccountName, cachedKey))
            {
                SendAuroraPacket(BattleNet::BuildS2C_AuthRecnFailure(BattleNet::BNET_AUTH_CANT_RESUME_SESSION));
                return 1;
            }

            _selectedGameAccount = _account.GameAccounts[0];
            for (auto const& ga : _account.GameAccounts)
            {
                if (ga.Region == msg.GameAccountRegion &&
                    (ga.WowUsername == msg.GameAccountName || ga.GameAccountName == msg.GameAccountName))
                {
                    _selectedGameAccount = ga;
                    break;
                }
            }

            _sessionKey = cachedKey;
            if (sBnetSocketMgr.GetConfig().EnableRC4)
            {
                Acore::Crypto::GetRandomBytes(_recnNonce.data(), _recnNonce.size());
                std::vector<uint8> challenge;
                challenge.reserve(1 + _recnNonce.size());
                challenge.push_back(BattleNet::BNET_AUTH_MOD_OP_THUMBPRINT_CHALLENGE);
                challenge.insert(challenge.end(), _recnNonce.begin(), _recnNonce.end());
                _authStage = STAGE_WAIT_RECN_PROOF;
                SendAuroraPacket(BattleNet::BuildS2C_AuthPrfSingle(BattleNet::kThumbprintModuleHash, challenge));
            }
            else
            {
                CompleteReconnection();
            }

            return 1;
        }
        case BattleNet::AUTH_PRF:
        {
            BattleNet::AuthPrfC2S msg;
            if (!BattleNet::DecodeC2S_AuthPrf(r, msg))
                return r.IsIncomplete() ? 0 : -1;

            if (msg.Responses.empty() || msg.Responses[0].empty())
            {
                SendAuroraPacket(BattleNet::BuildS2C_AuthLgonFailure(BattleNet::BNET_AUTH_INVALID_CREDENTIALS));
                return 1;
            }

            std::vector<uint8> const& resp = msg.Responses[0];
            uint8 op = resp[0];

            // Exact Blizzard 2010 Password.dll C2S Opcode 0x02 Proof (289 bytes):
            //   [0x02][A_le (128B)][M1 (32B)][clientChallenge (128B)]
            if (_authStage == STAGE_WAIT_SRP_PROOF && op == BattleNet::BNET_AUTH_MOD_OP_PASSWORD_PROOF)
            {
                if (resp.size() != 1 + 128 + 32 + 128)
                {
                    SendAuroraPacket(BattleNet::BuildS2C_AuthLgonFailure(BattleNet::BNET_AUTH_INVALID_CREDENTIALS));
                    return 1;
                }

                uint8 const* clientA = resp.data() + 1;
                uint8 const* clientM1 = resp.data() + 1 + 128;
                uint8 const* clientChallenge = resp.data() + 1 + 128 + 32;

                if (!_srp.VerifyClientProof(clientA, clientM1, clientChallenge, sBnetSocketMgr.GetConfig().SchnorrPrivKey))
                {
                    LOG_DEBUG("server.battlenet", "SRP-6a proof failed for '{}'", _account.Email);
                    SendAuroraPacket(BattleNet::BuildS2C_AuthLgonFailure(BattleNet::BNET_AUTH_INVALID_CREDENTIALS));
                    return 1;
                }

                _sessionKey = _srp.GetSessionKey();

                // Exact Blizzard 2010 Password.dll S2C Opcode 0x03 ServerProof (161 bytes):
                //   [0x03][M2 (32B)][serverSignature s_sig (128B)]
                std::vector<uint8> m2Data;
                m2Data.reserve(1 + 32 + 128);
                m2Data.push_back(BattleNet::BNET_AUTH_MOD_OP_PASSWORD_SERVER_PROOF);
                m2Data.insert(m2Data.end(), _srp.GetServerM2().begin(), _srp.GetServerM2().end());
                m2Data.insert(m2Data.end(), _srp.GetServerSignatureS().begin(), _srp.GetServerSignatureS().end());
                SendAuroraPacket(BattleNet::BuildS2C_AuthPrfSingle(BattleNet::kPasswordModuleHash, m2Data));

                if (sBnetSocketMgr.GetConfig().EnableRC4)
                    _authStage = STAGE_WAIT_EENC;
                else if (_account.GameAccounts.size() > 1)
                    SendSelectGameAccountPrompt();
                else
                    CompleteAuthentication();

                return 1;
            }

            if (_authStage == STAGE_WAIT_GAME_ACCOUNT && op == BattleNet::BNET_AUTH_MOD_OP_SELECT_ACCOUNT_CHOICE && resp.size() >= 3)
            {
                uint8 region = resp[1];
                uint8 nameLen = resp[2];
                if (resp.size() >= static_cast<std::size_t>(3 + nameLen))
                {
                    std::string chosen(reinterpret_cast<char const*>(resp.data() + 3), nameLen);
                    for (auto const& ga : _account.GameAccounts)
                    {
                        if (ga.Region == region && ga.GameAccountName == chosen)
                        {
                            _selectedGameAccount = ga;
                            break;
                        }
                    }
                }

                CompleteAuthentication();
                return 1;
            }

            if (_authStage == STAGE_WAIT_RECN_PROOF && op == BattleNet::BNET_AUTH_MOD_OP_THUMBPRINT_PROOF)
            {
                if (resp.size() != 1 + 32)
                {
                    SendAuroraPacket(BattleNet::BuildS2C_AuthRecnFailure(BattleNet::BNET_AUTH_CANT_RESUME_SESSION));
                    return 1;
                }

                auto expectedMac = Acore::Crypto::HMAC_SHA256::GetDigestOf(_sessionKey, _recnNonce.data(), _recnNonce.size());
                if (std::memcmp(resp.data() + 1, expectedMac.data(), expectedMac.size()) != 0)
                {
                    SendAuroraPacket(BattleNet::BuildS2C_AuthRecnFailure(BattleNet::BNET_AUTH_CANT_RESUME_SESSION));
                    return 1;
                }

                std::vector<uint8> okData = { BattleNet::BNET_AUTH_MOD_OP_THUMBPRINT_OK };
                _authStage = STAGE_WAIT_RECN_EENC;
                SendAuroraPacket(BattleNet::BuildS2C_AuthPrfSingle(BattleNet::kThumbprintModuleHash, okData));
                return 1;
            }

            return -1;
        }
        default:
            return -1;
    }
}

void BnetSession::SendSelectGameAccountPrompt()
{
    std::vector<uint8> sel;
    sel.push_back(BattleNet::BNET_AUTH_MOD_OP_SELECT_ACCOUNT_LIST);
    sel.push_back(static_cast<uint8>(_account.GameAccounts.size()));
    for (auto const& ga : _account.GameAccounts)
    {
        sel.push_back(ga.Region);
        sel.push_back(static_cast<uint8>(ga.GameAccountName.size()));
        sel.insert(sel.end(), ga.GameAccountName.begin(), ga.GameAccountName.end());
    }

    _authStage = STAGE_WAIT_GAME_ACCOUNT;
    SendAuroraPacket(BattleNet::BuildS2C_AuthPrfSingle(BattleNet::kSelectGameAccountModuleHash, sel));
}

std::string BnetSession::GetFallbackToonName() const
{
    std::string name = !_selectedGameAccount.WowUsername.empty()
        ? _selectedGameAccount.WowUsername
        : _selectedGameAccount.GameAccountName;
    if (name.size() < 2)
        name = Acore::StringFormat("WoW{}", _selectedGameAccount.WowAccountId);

    return name;
}

void BnetSession::ApplyLiveToonPresence(BattleNet::BnetLiveToonPresence next, bool broadcastChanges)
{
    if (next == _liveToon)
        return;

    bool wasInWorld = _liveToon.InWorld;
    bool nowInWorld = next.InWorld;
    bool nameOrRealmChanged = (wasInWorld != nowInWorld) ||
        (_liveToon.CharacterName != next.CharacterName) ||
        (_liveToon.RealmId != next.RealmId) ||
        (_liveToon.RealmName != next.RealmName);

    _liveToon = std::move(next);

    if (nowInWorld && !_liveToon.CharacterName.empty())
    {
        if (_liveToon.RealmId != 0)
            _activeToon.Realm = _liveToon.RealmId;
        if (!_liveToon.RealmName.empty())
            _activeRealmName = _liveToon.RealmName;
        _activeToon.Name = _liveToon.CharacterName;
    }
    else
    {
        _activeToon.Name = GetFallbackToonName();
    }

    if (!wasInWorld && nowInWorld)
    {
        _onlineTime = static_cast<int32>(std::time(nullptr));
        LoginDatabasePreparedStatement* onStmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_ACCOUNT_ONLINE);
        onStmt->SetData(0, static_cast<uint8>(1));
        onStmt->SetData(1, _account.Id);
        LoginDatabase.Execute(onStmt);

        if (broadcastChanges)
        {
            SendPresencePacketsTo(*this, 1);
            SendSelfToonReady();
            BroadcastPresenceToFriends(1);
        }
    }
    else if (wasInWorld && !nowInWorld)
    {
        LoginDatabasePreparedStatement* offStmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_ACCOUNT_ONLINE);
        offStmt->SetData(0, static_cast<uint8>(0));
        offStmt->SetData(1, _account.Id);
        LoginDatabase.Execute(offStmt);

        if (broadcastChanges)
        {
            SendAuroraPacket(BattleNet::BuildS2C_WoWRTLog());
            SendPresencePacketsTo(*this, 0);
            BroadcastPresenceToFriends(0);
        }
    }
    else if (nowInWorld && broadcastChanges)
    {
        SendPresencePacketsTo(*this, 1);
        if (nameOrRealmChanged)
            SendSelfToonReady();
        BroadcastPresenceToFriends(1);
    }
}

void BnetSession::CompleteAuthentication()
{
    _authStage = STAGE_AUTHENTICATED;
    _authenticated = true;
    _onlineTime = static_cast<int32>(std::time(nullptr));

    // Initialize default active toon metadata; actual online presence is gated on entering the world
    // (matching stock 2010 WoW 3.3.5a where character select does not appear online to RealID friends).
    _activeToon.Region = _account.Region;
    _activeToon.ProgramId = BattleNet::MakeFourCC("WoW");
    _activeToon.Realm = 1;
    _activeRealmName = "AzerothCore";
    if (std::shared_ptr<RealmList::RealmMap const> const realms = sRealmList->GetRealms(); realms && !realms->empty())
    {
        Realm const& firstRealm = realms->begin()->second;
        _activeToon.Realm = firstRealm.Id.Realm;
        _activeRealmName = firstRealm.Name;
    }

    _activeToon.Name = GetFallbackToonName();
    ApplyLiveToonPresence(sBnetSocketMgr.GetLiveToonPresence(_selectedGameAccount.WowAccountId), false);

    LOG_INFO("server.battlenet", "Authenticated Battle.net account '{}' (id={}, wowAccountId={}, RC4={})",
        _account.Email, _account.Id, _selectedGameAccount.WowAccountId, _encryptRC4.IsEnabled() ? "ON" : "OFF");

    LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_ACCOUNT_LOGIN);
    stmt->SetData(0, GetRemoteIpAddress().to_string());
    stmt->SetData(1, _account.Id);
    LoginDatabase.Execute(stmt);

    if (!_liveToon.InWorld)
    {
        LoginDatabasePreparedStatement* offStmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_ACCOUNT_ONLINE);
        offStmt->SetData(0, static_cast<uint8>(0));
        offStmt->SetData(1, _account.Id);
        LoginDatabase.Execute(offStmt);
    }

    // Wow.exe copies gameAccountName into BattlenetLogin::m_username and sends it in CMSG_AUTH_SESSION,
    // so send the linked acore_auth.account.username for seamless worldserver authentication.
    SendAuroraPacket(BattleNet::BuildS2C_AuthLgonSuccess(
        sBnetSocketMgr.GetConfig().PingTimeoutMs,
        _account.FullName,
        _account.Id,
        _account.Region,
        _account.Flags,
        _selectedGameAccount.Region,
        _selectedGameAccount.WowUsername,
        _selectedGameAccount.Flags,
        0));

    sBnetSocketMgr.CacheReconnectSession(_account.Id, GetRemoteIpAddress().to_string(),
        _sessionKey, _selectedGameAccount.Region, _selectedGameAccount.WowUsername);
    sBnetSocketMgr.RegisterAuthenticatedSession(shared_from_this());
    SendInitialSocialState();
    if (_liveToon.InWorld)
        BroadcastPresenceToFriends(1);
}

void BnetSession::CompleteReconnection()
{
    _authStage = STAGE_AUTHENTICATED;
    _authenticated = true;
    _onlineTime = static_cast<int32>(std::time(nullptr));

    _activeToon.Region = _account.Region;
    _activeToon.ProgramId = BattleNet::MakeFourCC("WoW");
    _activeToon.Realm = 1;
    _activeRealmName = "AzerothCore";
    if (std::shared_ptr<RealmList::RealmMap const> const realms = sRealmList->GetRealms(); realms && !realms->empty())
    {
        Realm const& firstRealm = realms->begin()->second;
        _activeToon.Realm = firstRealm.Id.Realm;
        _activeRealmName = firstRealm.Name;
    }

    _activeToon.Name = GetFallbackToonName();
    ApplyLiveToonPresence(sBnetSocketMgr.GetLiveToonPresence(_selectedGameAccount.WowAccountId), false);

    LOG_INFO("server.battlenet", "Resumed Battle.net session '{}' (id={}, wowAccountId={}, RC4={})",
        _account.Email, _account.Id, _selectedGameAccount.WowAccountId, _encryptRC4.IsEnabled() ? "ON" : "OFF");

    SendAuroraPacket(BattleNet::BuildS2C_AuthRecnSuccess(sBnetSocketMgr.GetConfig().PingTimeoutMs));

    sBnetSocketMgr.CacheReconnectSession(_account.Id, GetRemoteIpAddress().to_string(),
        _sessionKey, _selectedGameAccount.Region, _selectedGameAccount.WowUsername);
    sBnetSocketMgr.RegisterAuthenticatedSession(shared_from_this());
    SendInitialSocialState();
    if (_liveToon.InWorld)
        BroadcastPresenceToFriends(1);
}

std::vector<uint8> BnetSession::BuildToonPresencePacket(uint8 online) const
{
    std::vector<std::pair<uint32, BattleNet::PresenceFieldVal>> fields;
    std::vector<uint32> cleared;
    {
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_TOON_FULL_NAME;
        v.ToonName = _activeToon;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_TOON_FULL_NAME, v);
    }
    {
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_S32;
        v.IVal = _onlineTime;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_ONLINE_TIME, v);
    }
    {
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_S32;
        v.IVal = _onlineTime;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_FOCUS_TIME, v);
    }

    if (!_activeRealmName.empty())
    {
        BattleNet::PresenceFieldVal vRealm;
        vRealm.ValueTag = BattleNet::PRESENCE_TYPE_STRING_LITERAL;
        vRealm.SVal = _activeRealmName;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_WOW_REALM, vRealm);
    }

    std::string richPresence;
    if (_liveToon.InWorld && !_liveToon.ZoneName.empty())
        richPresence = _activeRealmName.empty() ? _liveToon.ZoneName : (_liveToon.ZoneName + " - " + _activeRealmName);
    else if (!_activeRealmName.empty())
        richPresence = _activeRealmName;

    if (!richPresence.empty())
    {
        BattleNet::PresenceFieldVal vRich;
        vRich.ValueTag = BattleNet::PRESENCE_TYPE_STRING_LITERAL;
        vRich.SVal = richPresence;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_RICH_PRESENCE, vRich);
    }

    if (_liveToon.InWorld && online != 0)
    {
        if (!_liveToon.Race.empty())
        {
            BattleNet::PresenceFieldVal v;
            v.ValueTag = BattleNet::PRESENCE_TYPE_STRING_LITERAL;
            v.SVal = _liveToon.Race;
            fields.emplace_back(BattleNet::PRESENCE_FIELD_WOW_RACE, v);
        }
        else
            cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_RACE);

        if (!_liveToon.ClassName.empty())
        {
            BattleNet::PresenceFieldVal v;
            v.ValueTag = BattleNet::PRESENCE_TYPE_STRING_LITERAL;
            v.SVal = _liveToon.ClassName;
            fields.emplace_back(BattleNet::PRESENCE_FIELD_WOW_CLASS, v);
        }
        else
            cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_CLASS);

        if (!_liveToon.GuildName.empty())
        {
            BattleNet::PresenceFieldVal v;
            v.ValueTag = BattleNet::PRESENCE_TYPE_STRING_LITERAL;
            v.SVal = _liveToon.GuildName;
            fields.emplace_back(BattleNet::PRESENCE_FIELD_WOW_GUILD, v);
        }
        else
            cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_GUILD);

        if (_liveToon.Level > 0)
        {
            BattleNet::PresenceFieldVal v;
            v.ValueTag = BattleNet::PRESENCE_TYPE_U8;
            v.UVal = _liveToon.Level;
            fields.emplace_back(BattleNet::PRESENCE_FIELD_WOW_LEVEL, v);
        }
        else
            cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_LEVEL);

        if (!_liveToon.ZoneName.empty())
        {
            BattleNet::PresenceFieldVal v;
            v.ValueTag = BattleNet::PRESENCE_TYPE_STRING_LITERAL;
            v.SVal = _liveToon.ZoneName;
            fields.emplace_back(BattleNet::PRESENCE_FIELD_WOW_ZONE, v);
        }
        else
            cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_ZONE);

        {
            BattleNet::PresenceFieldVal v;
            v.ValueTag = BattleNet::PRESENCE_TYPE_U8;
            v.UVal = _liveToon.Faction;
            fields.emplace_back(BattleNet::PRESENCE_FIELD_WOW_FACTION, v);
        }
    }
    else
    {
        cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_RACE);
        cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_CLASS);
        cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_GUILD);
        cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_LEVEL);
        cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_ZONE);
        cleared.push_back(BattleNet::PRESENCE_FIELD_WOW_FACTION);
    }

    return BattleNet::BuildS2C_PresUpdt(GetToonPresenceId(), _account.Id, online, fields, cleared);
}

std::vector<uint8> BnetSession::BuildAccountPresencePacket(uint8 online) const
{
    std::vector<std::pair<uint32, BattleNet::PresenceFieldVal>> fields;
    std::vector<uint32> cleared;
    {
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_ACCOUNT_NAME;
        v.AccountName = _account.FullName;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_ACCOUNT_NAME, v);
    }
    {
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_U32;
        v.UVal = _account.Id;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_ACCOUNT_ID, v);
    }

    if (online != 0)
    {
        {
            BattleNet::PresenceFieldVal v;
            v.ValueTag = BattleNet::PRESENCE_TYPE_S32;
            v.IVal = _onlineTime;
            fields.emplace_back(BattleNet::PRESENCE_FIELD_ONLINE_TIME, v);
        }
        {
            BattleNet::PresenceFieldVal v;
            v.ValueTag = BattleNet::PRESENCE_TYPE_TOON_FULL_NAME;
            v.ToonName = _activeToon;
            fields.emplace_back(BattleNet::PRESENCE_FIELD_TOON_FULL_NAME, v);
        }
    }
    else
    {
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_S32;
        v.IVal = static_cast<int32>(std::time(nullptr));
        fields.emplace_back(BattleNet::PRESENCE_FIELD_LAST_ONLINE, v);
        cleared.push_back(BattleNet::PRESENCE_FIELD_TOON_FULL_NAME);
    }

    {
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_BOOL;
        v.BVal = _afk;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_AFK, v);
    }
    {
        BattleNet::PresenceFieldVal v;
        v.ValueTag = BattleNet::PRESENCE_TYPE_BOOL;
        v.BVal = _dnd;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_DND, v);
    }

    if (!_account.BroadcastMsg.empty())
    {
        BattleNet::PresenceFieldVal vm;
        vm.ValueTag = BattleNet::PRESENCE_TYPE_STRING_LITERAL;
        vm.SVal = _account.BroadcastMsg;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_CUSTOM_MESSAGE, vm);

        BattleNet::PresenceFieldVal vt;
        vt.ValueTag = BattleNet::PRESENCE_TYPE_S32;
        vt.IVal = _account.BroadcastTime;
        fields.emplace_back(BattleNet::PRESENCE_FIELD_CUSTOM_MESSAGE_TIME, vt);
    }

    return BattleNet::BuildS2C_PresUpdt(_account.Id, _account.Id, online, fields, cleared);
}

void BnetSession::SendPresencePacketsTo(BnetSession& recipient, uint8 online) const
{
    recipient.SendAuroraPacket(BuildToonPresencePacket(online));
    recipient.SendAuroraPacket(BuildAccountPresencePacket(online));
}

void BnetSession::SendSelfToonReady()
{
    BattleNet::ProfileRecordAddress rec = { BattleNet::BNET_PROFILE_RECORD_ACCOUNT, _account.Id };
    BattleNet::ToonHandle handle;
    handle.Region = _activeToon.Region;
    handle.ProgramId = _activeToon.ProgramId;
    handle.Realm = _activeToon.Realm;
    handle.Id = GetToonPresenceId();
    SendAuroraPacket(BattleNet::BuildS2C_WoWRTRdy(_activeToon, rec, handle));
}

void BnetSession::SendInitialSocialState()
{
    SendAuroraPacket(BattleNet::BuildS2C_PresSpecAllWoW());
    if (_liveToon.InWorld)
    {
        SendPresencePacketsTo(*this, 1);
        SendSelfToonReady();
    }
    else
    {
        SendAuroraPacket(BuildAccountPresencePacket(0));
    }

    std::vector<BattleNet::FriendAddAccount> friends = LoadFriends(_account.Id);
    SendAuroraPacket(BattleNet::BuildS2C_FrndFLstInit(friends));

    for (auto const& fa : friends)
    {
        std::shared_ptr<BnetSession> friendSess = sBnetSocketMgr.FindSessionByAccountId(fa.AccountId);
        if (friendSess && friendSess->IsInWorld())
        {
            friendSess->SendPresencePacketsTo(*this, 1);
        }
        else
        {
            std::vector<std::pair<uint32, BattleNet::PresenceFieldVal>> fFields;
            {
                BattleNet::PresenceFieldVal v;
                v.ValueTag = BattleNet::PRESENCE_TYPE_ACCOUNT_NAME;
                v.AccountName = fa.FullName;
                fFields.emplace_back(BattleNet::PRESENCE_FIELD_ACCOUNT_NAME, v);
            }
            {
                BattleNet::PresenceFieldVal v;
                v.ValueTag = BattleNet::PRESENCE_TYPE_U32;
                v.UVal = fa.AccountId;
                fFields.emplace_back(BattleNet::PRESENCE_FIELD_ACCOUNT_ID, v);
            }
            {
                BattleNet::PresenceFieldVal v;
                v.ValueTag = BattleNet::PRESENCE_TYPE_S32;
                v.IVal = fa.LastOnline;
                fFields.emplace_back(BattleNet::PRESENCE_FIELD_LAST_ONLINE, v);
            }

            SendAuroraPacket(BattleNet::BuildS2C_PresUpdt(fa.AccountId, fa.AccountId, 0, fFields));
        }
    }

    std::vector<BattleNet::FriendInviteAdd> invites = LoadIncomingInvites(_account.Id);
    SendAuroraPacket(BattleNet::BuildS2C_FrndFrInInit(invites));

    std::vector<std::pair<uint32, BattleNet::AccountFullName>> blocks = LoadBlocks(_account.Id);
    SendAuroraPacket(BattleNet::BuildS2C_FrndBLstInit(blocks));
}

void BnetSession::BroadcastPresenceToFriends(uint8 online)
{
    std::vector<BattleNet::FriendAddAccount> friends = LoadFriends(_account.Id);
    if (friends.empty())
        return;

    std::vector<uint8> toonPkt = BuildToonPresencePacket(online);
    std::vector<uint8> acctPkt = BuildAccountPresencePacket(online);
    for (auto const& fr : friends)
    {
        if (std::shared_ptr<BnetSession> friendSess = sBnetSocketMgr.FindSessionByAccountId(fr.AccountId))
        {
            friendSess->SendAuroraPacket(toonPkt);
            friendSess->SendAuroraPacket(acctPkt);
        }
    }
}

void BnetSession::RealmListCountsCallback(PreparedQueryResult result)
{
    std::vector<std::pair<BattleNet::BnetRealmHandle, uint16>> toonCounts;
    if (result)
    {
        do
        {
            Field* fields = result->Fetch();
            BattleNet::BnetRealmHandle rh;
            rh.Region = _account.Region;
            rh.Site = 1;
            rh.Realm = fields[0].Get<uint32>();
            toonCounts.emplace_back(rh, fields[1].Get<uint8>());
        } while (result->NextRow());
    }

    SendRealmListBurst(toonCounts);
}

void BnetSession::SendRealmListBurst(std::vector<std::pair<BattleNet::BnetRealmHandle, uint16>> const& toonCounts)
{
    SendAuroraPacket(BattleNet::BuildS2C_WoWRSbRsSuccess(toonCounts));

    boost::asio::ip::address clientIp = GetRemoteIpAddress();
    if (std::shared_ptr<RealmList::RealmMap const> const realms = sRealmList->GetRealms())
    {
        for (auto const& [realmHandle, realm] : *realms)
        {
            BattleNet::BnetRealmInfo info;
            info.Id.Region = _account.Region;
            info.Id.Site = 1;
            info.Id.Realm = realm.Id.Realm;
            info.Name = realm.Name;
            info.Type = static_cast<int32>(realm.Type);
            info.Category = realm.Timezone;
            info.StateFlags = (realm.Flags & REALM_FLAG_OFFLINE)
                ? BattleNet::BNET_REALM_INFO_FLAG_OFFLINE
                : BattleNet::BNET_REALM_INFO_FLAG_NONE;
            info.InfoFlags = static_cast<uint8>(realm.Flags);
            info.Population = realm.PopulationLevel;
            info.ConfigId = realm.Id.Realm;

            if (RealmBuildInfo const* buildInfo = sRealmList->GetBuildInfo(realm.Build))
                info.Version = Acore::StringFormat("{}.{}.{}.{}",
                    buildInfo->MajorVersion, buildInfo->MinorVersion, buildInfo->BugfixVersion, buildInfo->Build);

            boost::asio::ip::tcp::endpoint ep = realm.GetAddressForClient(clientIp);
            info.IPv4HostOrder = ep.address().is_v4() ? ep.address().to_v4().to_uint() : 0x7F000001u;
            info.Port = ep.port();

            SendAuroraPacket(BattleNet::BuildS2C_WoWRUpd(info));
        }
    }

    SendAuroraPacket(BattleNet::BuildS2C_WoWRComp());
}

int BnetSession::HandleWoWR(BattleNet::BitReader& r, uint8 cmd)
{
    if (!_authenticated)
        return -1;

    switch (cmd)
    {
        case BattleNet::WOWR_SBRQ:
        {
            LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_REALM_CHARACTER_COUNTS);
            stmt->SetData(0, _selectedGameAccount.WowAccountId);
            _queryProcessor.AddCallback(LoginDatabase.AsyncQuery(stmt).WithPreparedCallback(
                std::bind(&BnetSession::RealmListCountsCallback, this, std::placeholders::_1)));
            return 1;
        }
        case BattleNet::WOWR_UNSB:
            return 1;
        case BattleNet::WOWR_JNRQ:
        case BattleNet::WOWR_JNMU:
        {
            uint32 clientSalt = 0;
            BattleNet::BnetRealmHandle requestedRealm;
            if (cmd == BattleNet::WOWR_JNRQ)
            {
                if (!BattleNet::DecodeC2S_WoWRJnRq(r, clientSalt, requestedRealm))
                    return r.IsIncomplete() ? 0 : -1;
            }
            else if (!BattleNet::DecodeC2S_WoWRJnMu(r, clientSalt))
            {
                return r.IsIncomplete() ? 0 : -1;
            }

            std::shared_ptr<RealmList::RealmMap const> const realms = sRealmList->GetRealms();
            Realm const* chosen = nullptr;
            if (realms)
            {
                if (cmd == BattleNet::WOWR_JNRQ)
                {
                    auto it = realms->find(RealmHandle(requestedRealm.Realm));
                    if (it != realms->end())
                        chosen = &it->second;
                }

                if (!chosen && !realms->empty())
                    chosen = &realms->begin()->second;
            }

            if (!chosen || (chosen->Flags & REALM_FLAG_OFFLINE))
            {
                SendAuroraPacket(BattleNet::BuildS2C_WoWRJnRsFailure(WOW_FAIL_INVALID_SERVER));
                return 1;
            }

            uint32 serverSalt = 0;
            Acore::Crypto::GetRandomBytes(reinterpret_cast<uint8*>(&serverSalt), sizeof(serverSalt));

            // Synchronously write the exact 40-byte WoW World Session Key and OS into acore_auth.account
            // before replying with WoWR::JnRs so worldserver sees the updated session_key immediately.
            BattleNet::WorldSessionKey40 worldKey = BattleNet::DeriveWoWSessionKey(_sessionKey, clientSalt, serverSalt);
            LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_WORLD_SESSION_KEY);
            stmt->SetData(0, worldKey);
            stmt->SetData(1, GetRemoteIpAddress().to_string());
            stmt->SetData(2, _clientOs);
            stmt->SetData(3, _selectedGameAccount.WowAccountId);
            LoginDatabase.DirectExecute(stmt);

            boost::asio::ip::tcp::endpoint ep = chosen->GetAddressForClient(GetRemoteIpAddress());
            uint32 ipv4HostOrder = ep.address().is_v4() ? ep.address().to_v4().to_uint() : 0x7F000001u;

            LOG_DEBUG("server.battlenet", "WoWR::JoinRealm '{}' for wowAccountId={} -> {}:{}",
                chosen->Name, _selectedGameAccount.WowAccountId, ep.address().to_string(), ep.port());

            _activeToon.Realm = chosen->Id.Realm;
            _activeRealmName = chosen->Name;
            if (_liveToon.InWorld)
            {
                SendPresencePacketsTo(*this, 1);
                SendSelfToonReady();
                BroadcastPresenceToFriends(1);
            }

            SendAuroraPacket(BattleNet::BuildS2C_WoWRJnRsSuccess(serverSalt, ipv4HostOrder, ep.port()));
            return 1;
        }
        default:
            return -1;
    }
}

int BnetSession::HandleFrnd(BattleNet::BitReader& r, uint8 cmd)
{
    if (!_authenticated)
        return -1;

    switch (cmd)
    {
        case BattleNet::FRND_FRIN:
        {
            bool isRealId = true;
            bool hasNote = false;
            BattleNet::PlayerTarget target;
            std::string note;
            uint32 token = 0;
            if (!BattleNet::DecodeC2S_FrndFrIn(r, isRealId, target, hasNote, note, token))
                return r.IsIncomplete() ? 0 : -1;

            BnetAccountInfo targetAcc;
            bool found = false;
            if (target.TargetTag == BattleNet::PlayerTarget::TAG_ACCOUNT_MAIL)
                found = LoadAccountByEmail(target.AccountMail, targetAcc);
            else if (uint32 targetId = ResolveTargetAccountId(target); targetId != 0)
                found = LoadAccountById(targetId, targetAcc);

            if (!found)
            {
                SendAuroraPacket(BattleNet::BuildS2C_FrndFrRe(token, BattleNet::BNET_FRIEND_RESULT_FAILED));
                return 1;
            }

            if (targetAcc.Id == _account.Id)
            {
                SendAuroraPacket(BattleNet::BuildS2C_FrndFrRe(token, BattleNet::BNET_FRIEND_RESULT_SELF));
                return 1;
            }

            for (auto const& fr : LoadFriends(_account.Id))
            {
                if (fr.AccountId == targetAcc.Id)
                {
                    SendAuroraPacket(BattleNet::BuildS2C_FrndFrRe(token, BattleNet::BNET_FRIEND_RESULT_ALREADY_FRIEND));
                    return 1;
                }
            }

            if (IsBlocked(_account.Id, targetAcc.Id))
            {
                SendAuroraPacket(BattleNet::BuildS2C_FrndFrRe(token, BattleNet::BNET_FRIEND_RESULT_BLOCKED));
                return 1;
            }

            // If the target has blocked us, silently report success without creating or delivering the invite
            // (matches Blizzard anti-enumeration behavior and avoids misleading "on your blocked list" errors).
            if (IsBlocked(targetAcc.Id, _account.Id))
            {
                SendAuroraPacket(BattleNet::BuildS2C_FrndFrRe(token, BattleNet::BNET_FRIEND_RESULT_OK));
                return 1;
            }

            LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_INS_BNET_INVITE);
            stmt->SetData(0, _account.Id);
            stmt->SetData(1, targetAcc.Id);
            stmt->SetData(2, hasNote ? ClampUtf8Bytes(note, 255) : "");
            LoginDatabase.DirectExecute(stmt);

            SendAuroraPacket(BattleNet::BuildS2C_FrndFrRe(token, BattleNet::BNET_FRIEND_RESULT_OK));

            if (std::shared_ptr<BnetSession> targetSess = sBnetSocketMgr.FindSessionByAccountId(targetAcc.Id))
            {
                std::vector<BattleNet::FriendInviteAdd> targetInvites = LoadIncomingInvites(targetAcc.Id);
                for (auto const& inv : targetInvites)
                {
                    if (inv.Profile.Id == _account.Id)
                    {
                        BattleNet::FriendInviteAdd toast = inv;
                        toast.PopupToast = true;
                        targetSess->SendAuroraPacket(BattleNet::BuildS2C_FrndFrInAdd(toast));
                        break;
                    }
                }
            }

            return 1;
        }
        case BattleNet::FRND_FRRS:
        {
            uint32 inviteId = 0;
            bool decline = false;
            bool hasNote = false;
            std::string note;
            if (!BattleNet::DecodeC2S_FrndFrRs(r, inviteId, decline, hasNote, note))
                return r.IsIncomplete() ? 0 : -1;

            LoginDatabasePreparedStatement* selStmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_INVITE_BY_ID);
            selStmt->SetData(0, static_cast<uint64>(inviteId));
            PreparedQueryResult res = LoginDatabase.Query(selStmt);
            if (!res)
                return 1;

            Field* fields = res->Fetch();
            uint32 inviterId = fields[1].Get<uint32>();
            uint32 targetId = fields[2].Get<uint32>();
            if (targetId != _account.Id)
                return 1;

            LoginDatabasePreparedStatement* delStmt = LoginDatabase.GetPreparedStatement(LOGIN_DEL_BNET_INVITE);
            delStmt->SetData(0, static_cast<uint64>(inviteId));
            LoginDatabase.DirectExecute(delStmt);

            SendAuroraPacket(BattleNet::BuildS2C_FrndFrInRemove(inviteId));

            if (!decline)
            {
                std::string const accepterNote = hasNote ? ClampUtf8Bytes(note, 255) : std::string();

                LoginDatabasePreparedStatement* ins1 = LoginDatabase.GetPreparedStatement(LOGIN_INS_BNET_FRIEND);
                ins1->SetData(0, inviterId);
                ins1->SetData(1, targetId);
                ins1->SetData(2, static_cast<uint8>(1));
                ins1->SetData(3, "");
                LoginDatabase.DirectExecute(ins1);

                LoginDatabasePreparedStatement* ins2 = LoginDatabase.GetPreparedStatement(LOGIN_INS_BNET_FRIEND);
                ins2->SetData(0, targetId);
                ins2->SetData(1, inviterId);
                ins2->SetData(2, static_cast<uint8>(1));
                ins2->SetData(3, accepterNote);
                LoginDatabase.DirectExecute(ins2);

                BnetAccountInfo inviterAcc;
                if (LoadAccountById(inviterId, inviterAcc))
                {
                    BattleNet::FriendAddAccount fa;
                    fa.AccountId = inviterAcc.Id;
                    fa.Region = inviterAcc.Region;
                    fa.FullName = inviterAcc.FullName;
                    fa.HasNote = hasNote && !accepterNote.empty();
                    fa.Note = accepterNote;
                    fa.Profile = { BattleNet::BNET_PROFILE_RECORD_ACCOUNT, inviterAcc.Id };
                    SendAuroraPacket(BattleNet::BuildS2C_FrndFLstAddAccount(fa));
                }

                if (std::shared_ptr<BnetSession> inviterSess = sBnetSocketMgr.FindSessionByAccountId(inviterId))
                {
                    BattleNet::FriendAddAccount fa;
                    fa.AccountId = _account.Id;
                    fa.Region = _account.Region;
                    fa.FullName = _account.FullName;
                    fa.Profile = { BattleNet::BNET_PROFILE_RECORD_ACCOUNT, _account.Id };
                    inviterSess->SendAuroraPacket(BattleNet::BuildS2C_FrndFLstAddAccount(fa));

                    // Push mutual presence reflecting each account's actual in-world status
                    if (inviterSess->IsInWorld())
                        inviterSess->SendPresencePacketsTo(*this, 1);
                    else
                        SendAuroraPacket(inviterSess->BuildAccountPresencePacket(0));

                    if (IsInWorld())
                        SendPresencePacketsTo(*inviterSess, 1);
                    else
                        inviterSess->SendAuroraPacket(BuildAccountPresencePacket(0));
                }
                else if (inviterAcc.Id != 0)
                {
                    std::vector<std::pair<uint32, BattleNet::PresenceFieldVal>> fFields;
                    {
                        BattleNet::PresenceFieldVal v;
                        v.ValueTag = BattleNet::PRESENCE_TYPE_ACCOUNT_NAME;
                        v.AccountName = inviterAcc.FullName;
                        fFields.emplace_back(BattleNet::PRESENCE_FIELD_ACCOUNT_NAME, v);
                    }
                    {
                        BattleNet::PresenceFieldVal v;
                        v.ValueTag = BattleNet::PRESENCE_TYPE_U32;
                        v.UVal = inviterAcc.Id;
                        fFields.emplace_back(BattleNet::PRESENCE_FIELD_ACCOUNT_ID, v);
                    }

                    SendAuroraPacket(BattleNet::BuildS2C_PresUpdt(inviterAcc.Id, inviterAcc.Id, 0, fFields));
                }
            }

            return 1;
        }
        case BattleNet::FRND_FRRM:
        {
            bool isChar = false;
            uint32 accountId = 0;
            BattleNet::ToonHandle toon;
            if (!BattleNet::DecodeC2S_FrndFrRm(r, isChar, accountId, toon))
                return r.IsIncomplete() ? 0 : -1;

            if (!isChar)
            {
                LoginDatabasePreparedStatement* delStmt = LoginDatabase.GetPreparedStatement(LOGIN_DEL_BNET_FRIEND);
                delStmt->SetData(0, _account.Id);
                delStmt->SetData(1, accountId);
                delStmt->SetData(2, accountId);
                delStmt->SetData(3, _account.Id);
                LoginDatabase.DirectExecute(delStmt);

                SendAuroraPacket(BattleNet::BuildS2C_FrndFLstRemoveAccount(accountId));
                if (std::shared_ptr<BnetSession> peer = sBnetSocketMgr.FindSessionByAccountId(accountId))
                    peer->SendAuroraPacket(BattleNet::BuildS2C_FrndFLstRemoveAccount(_account.Id));
            }

            return 1;
        }
        case BattleNet::FRND_FNOT:
        {
            bool isChar = false;
            uint32 accountId = 0;
            BattleNet::ToonHandle toon;
            std::string note;
            if (!BattleNet::DecodeC2S_FrndFNot(r, isChar, accountId, toon, note))
                return r.IsIncomplete() ? 0 : -1;

            if (!isChar)
            {
                LoginDatabasePreparedStatement* updStmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_FRIEND_NOTE);
                updStmt->SetData(0, ClampUtf8Bytes(note, 255));
                updStmt->SetData(1, _account.Id);
                updStmt->SetData(2, accountId);
                LoginDatabase.Execute(updStmt);
            }

            return 1;
        }
        case BattleNet::FRND_BLAD:
        {
            BattleNet::PlayerTarget pt;
            if (!BattleNet::DecodeC2S_FrndBlAdOrRm(r, pt))
                return r.IsIncomplete() ? 0 : -1;

            if (pt.TargetTag == BattleNet::PlayerTarget::TAG_TOON_NAME && !pt.ToonName.Name.empty())
            {
                SendAuroraPacket(BattleNet::BuildS2C_FrndBLstAddToon(pt.ToonName));
                uint32 targetId = ResolveTargetAccountId(pt);
                if (targetId != 0 && targetId != _account.Id)
                {
                    LoginDatabasePreparedStatement* insStmt = LoginDatabase.GetPreparedStatement(LOGIN_INS_BNET_BLOCK);
                    insStmt->SetData(0, _account.Id);
                    insStmt->SetData(1, targetId);
                    LoginDatabase.DirectExecute(insStmt);
                }

                return 1;
            }

            uint32 targetId = ResolveTargetAccountId(pt);
            if (targetId == 0 || targetId == _account.Id)
            {
                SendAuroraPacket(BattleNet::BuildS2C_FrndBlAF(BattleNet::BNET_FRIEND_RESULT_FAILED));
                return 1;
            }

            BnetAccountInfo targetAcc;
            if (!LoadAccountById(targetId, targetAcc))
            {
                SendAuroraPacket(BattleNet::BuildS2C_FrndBlAF(BattleNet::BNET_FRIEND_RESULT_FAILED));
                return 1;
            }

            LoginDatabasePreparedStatement* insStmt = LoginDatabase.GetPreparedStatement(LOGIN_INS_BNET_BLOCK);
            insStmt->SetData(0, _account.Id);
            insStmt->SetData(1, targetId);
            LoginDatabase.DirectExecute(insStmt);

            // Blocking a player also removes any existing friendship or pending invites between the accounts
            bool wasFriend = false;
            for (auto const& fr : LoadFriends(_account.Id))
            {
                if (fr.AccountId == targetId)
                {
                    wasFriend = true;
                    break;
                }
            }

            if (wasFriend)
            {
                LoginDatabasePreparedStatement* delFr = LoginDatabase.GetPreparedStatement(LOGIN_DEL_BNET_FRIEND);
                delFr->SetData(0, _account.Id);
                delFr->SetData(1, targetId);
                delFr->SetData(2, targetId);
                delFr->SetData(3, _account.Id);
                LoginDatabase.DirectExecute(delFr);

                SendAuroraPacket(BattleNet::BuildS2C_FrndFLstRemoveAccount(targetId));
                if (std::shared_ptr<BnetSession> peer = sBnetSocketMgr.FindSessionByAccountId(targetId))
                    peer->SendAuroraPacket(BattleNet::BuildS2C_FrndFLstRemoveAccount(_account.Id));
            }

            std::vector<uint32> removedInviteIds;
            for (auto const& inv : LoadIncomingInvites(_account.Id))
                if (inv.Profile.Id == targetId)
                    removedInviteIds.push_back(inv.InviteId);

            LoginDatabasePreparedStatement* delInv = LoginDatabase.GetPreparedStatement(LOGIN_DEL_BNET_INVITES_BETWEEN);
            delInv->SetData(0, _account.Id);
            delInv->SetData(1, targetId);
            delInv->SetData(2, targetId);
            delInv->SetData(3, _account.Id);
            LoginDatabase.DirectExecute(delInv);

            for (uint32 invId : removedInviteIds)
                SendAuroraPacket(BattleNet::BuildS2C_FrndFrInRemove(invId));

            SendAuroraPacket(BattleNet::BuildS2C_FrndBLstAddAccount(targetAcc.Id, targetAcc.FullName));
            LOG_DEBUG("server.battlenet", "Battle.net account {} blocked account {}", _account.Id, targetAcc.Id);
            return 1;
        }
        case BattleNet::FRND_BLRM:
        {
            BattleNet::PlayerTarget pt;
            if (!BattleNet::DecodeC2S_FrndBlAdOrRm(r, pt))
                return r.IsIncomplete() ? 0 : -1;

            if (pt.TargetTag == BattleNet::PlayerTarget::TAG_TOON_NAME && !pt.ToonName.Name.empty())
            {
                SendAuroraPacket(BattleNet::BuildS2C_FrndBLstRemoveToon(pt.ToonName));
                uint32 targetId = ResolveTargetAccountId(pt);
                if (targetId != 0)
                {
                    LoginDatabasePreparedStatement* delStmt = LoginDatabase.GetPreparedStatement(LOGIN_DEL_BNET_BLOCK);
                    delStmt->SetData(0, _account.Id);
                    delStmt->SetData(1, targetId);
                    LoginDatabase.DirectExecute(delStmt);
                }

                return 1;
            }

            uint32 targetId = ResolveTargetAccountId(pt);
            if (targetId != 0)
            {
                LoginDatabasePreparedStatement* delStmt = LoginDatabase.GetPreparedStatement(LOGIN_DEL_BNET_BLOCK);
                delStmt->SetData(0, _account.Id);
                delStmt->SetData(1, targetId);
                LoginDatabase.DirectExecute(delStmt);

                SendAuroraPacket(BattleNet::BuildS2C_FrndBLstRemoveAccount(targetId));
                LOG_DEBUG("server.battlenet", "Battle.net account {} unblocked account {}", _account.Id, targetId);
            }

            return 1;
        }
        case BattleNet::FRND_GFFR:
        {
            uint32 friendAcctId = 0;
            uint32 token = 0;
            if (!BattleNet::DecodeC2S_FrndGFFr(r, friendAcctId, token))
                return r.IsIncomplete() ? 0 : -1;

            std::vector<BattleNet::FriendAddAccount> flist = LoadFriends(friendAcctId);
            std::vector<std::pair<uint32, BattleNet::AccountFullName>> result;
            for (auto const& fr : flist)
                if (fr.AccountId != _account.Id)
                    result.emplace_back(fr.AccountId, fr.FullName);

            SendAuroraPacket(BattleNet::BuildS2C_FrndFrFr(token, BattleNet::BNET_FRIEND_RESULT_OK, result));
            return 1;
        }
        case BattleNet::FRND_SNRQ:
        {
            uint32 token = 0;
            if (!BattleNet::DecodeC2S_FrndSnTokenOnly(r, token))
                return r.IsIncomplete() ? 0 : -1;

            SendAuroraPacket(BattleNet::BuildS2C_FrndSnFr(token, 4 /* GLOBAL_NOT_IMPLEMENTED */));
            return 1;
        }
        case BattleNet::FRND_SNCN:
        {
            uint32 token = 0;
            std::string username;
            std::vector<uint8> passwordBlob;
            if (!BattleNet::DecodeC2S_FrndSnCn(r, token, username, passwordBlob))
                return r.IsIncomplete() ? 0 : -1;

            SendAuroraPacket(BattleNet::BuildS2C_FrndSnCr(token, 4 /* GLOBAL_NOT_IMPLEMENTED */));
            return 1;
        }
        case BattleNet::FRND_SNDS:
        {
            uint32 token = 0;
            if (!BattleNet::DecodeC2S_FrndSnTokenOnly(r, token))
                return r.IsIncomplete() ? 0 : -1;

            SendAuroraPacket(BattleNet::BuildS2C_FrndSnDr(token, 4 /* GLOBAL_NOT_IMPLEMENTED */));
            return 1;
        }
        case BattleNet::FRND_SCCK:
        {
            uint32 token = 0;
            if (!BattleNet::DecodeC2S_FrndSnTokenOnly(r, token))
                return r.IsIncomplete() ? 0 : -1;

            SendAuroraPacket(BattleNet::BuildS2C_FrndScCr(token, 0 /* GLOBAL_SUCCESS */, false));
            return 1;
        }
        default:
            return -1;
    }
}

int BnetSession::HandlePres(BattleNet::BitReader& r, uint8 cmd)
{
    if (!_authenticated)
        return -1;

    switch (cmd)
    {
        case BattleNet::PRES_UPDT:
        {
            uint32 handle = 0;
            uint32 pid = 0;
            BattleNet::PresenceFieldVal val;
            if (!BattleNet::DecodeC2S_PresUpdt(r, handle, pid, val))
                return r.IsIncomplete() ? 0 : -1;

            int32 now = static_cast<int32>(std::time(nullptr));
            std::vector<std::pair<uint32, BattleNet::PresenceFieldVal>> pushFields;

            if (handle == BattleNet::PRESENCE_FIELD_FOCUS_TIME && val.ValueTag == BattleNet::PRESENCE_TYPE_UNKNOWN)
            {
                // Script_BNSetFocus sends (0x10009, unknownval) to refresh focus timestamp
                val.ValueTag = BattleNet::PRESENCE_TYPE_S32;
                val.IVal = now;
            }

            if (val.ValueTag != BattleNet::PRESENCE_TYPE_UNKNOWN)
                pushFields.emplace_back(handle, val);

            if (handle == BattleNet::PRESENCE_FIELD_CUSTOM_MESSAGE && val.ValueTag == BattleNet::PRESENCE_TYPE_STRING_LITERAL)
            {
                _account.BroadcastMsg = val.SVal;
                _account.BroadcastTime = now;
                BattleNet::PresenceFieldVal vt;
                vt.ValueTag = BattleNet::PRESENCE_TYPE_S32;
                vt.IVal = now;
                pushFields.emplace_back(BattleNet::PRESENCE_FIELD_CUSTOM_MESSAGE_TIME, vt);
            }
            else if (handle == BattleNet::PRESENCE_FIELD_RICH_PRESENCE && val.ValueTag == BattleNet::PRESENCE_TYPE_STRING_LITERAL)
            {
                BattleNet::PresenceFieldVal vt;
                vt.ValueTag = BattleNet::PRESENCE_TYPE_S32;
                vt.IVal = now;
                pushFields.emplace_back(BattleNet::PRESENCE_FIELD_RICH_PRESENCE_TIME, vt);
            }
            else if (handle == BattleNet::PRESENCE_FIELD_AFK && val.ValueTag == BattleNet::PRESENCE_TYPE_BOOL)
            {
                _afk = val.BVal;
            }
            else if (handle == BattleNet::PRESENCE_FIELD_DND && val.ValueTag == BattleNet::PRESENCE_TYPE_BOOL)
            {
                _dnd = val.BVal;
            }

            if (!pushFields.empty())
            {
                uint8 online = _liveToon.InWorld ? 1 : 0;
                uint32 targetPid = (handle == BattleNet::PRESENCE_FIELD_FOCUS_TIME && _liveToon.InWorld)
                    ? GetToonPresenceId()
                    : _account.Id;
                std::vector<uint8> pkt = BattleNet::BuildS2C_PresUpdt(targetPid, _account.Id, online, pushFields);
                SendAuroraPacket(pkt);

                if (_liveToon.InWorld)
                {
                    for (auto const& fr : LoadFriends(_account.Id))
                        if (std::shared_ptr<BnetSession> peer = sBnetSocketMgr.FindSessionByAccountId(fr.AccountId))
                            peer->SendAuroraPacket(pkt);
                }
            }

            return 1;
        }
        case BattleNet::PRES_PRSU:
        {
            bool enabled = false;
            if (!r.ReadBool(enabled))
                return r.IsIncomplete() ? 0 : -1;

            return 1;
        }
        case BattleNet::PRES_PRST:
        {
            bool enabled = false;
            if (!r.ReadBool(enabled))
                return r.IsIncomplete() ? 0 : -1;

            if (enabled)
            {
                uint64 onlineUsers = sBnetSocketMgr.GetOnlineSessionCount();
                std::vector<std::pair<uint8, uint64>> stats =
                {
                    { 0, onlineUsers }, // USERS
                    { 1, onlineUsers }, // USERS_REGION
                    { 2, onlineUsers }, // USERS_PROGRAM
                    { 3, onlineUsers }  // USERS_PROGRAM_REGION
                };
                SendAuroraPacket(BattleNet::BuildS2C_PresPrSt(stats));
            }

            return 1;
        }
        default:
            return -1;
    }
}

int BnetSession::HandleChat(BattleNet::BitReader& r, uint8 cmd)
{
    if (!_authenticated)
        return -1;

    switch (cmd)
    {
        case BattleNet::CHAT_WHSP:
        {
            BattleNet::PlayerTarget target;
            std::string message;
            if (!BattleNet::DecodeC2S_ChatWhsp(r, target, message))
                return r.IsIncomplete() ? 0 : -1;

            std::shared_ptr<BnetSession> dst;
            if (target.TargetTag == BattleNet::PlayerTarget::TAG_PRESENCE_ID)
                dst = sBnetSocketMgr.FindSessionByPresenceId(target.PresenceId);
            else if (target.TargetTag == BattleNet::PlayerTarget::TAG_ACCOUNT_ID)
                dst = sBnetSocketMgr.FindSessionByAccountId(target.AccountId);
            else if (target.TargetTag == BattleNet::PlayerTarget::TAG_PROFILE_ADDRESS &&
                target.ProfileAddr.Type == BattleNet::BNET_PROFILE_RECORD_ACCOUNT)
                dst = sBnetSocketMgr.FindSessionByAccountId(static_cast<uint32>(target.ProfileAddr.Id));
            else if (target.TargetTag == BattleNet::PlayerTarget::TAG_TOON_NAME)
                dst = sBnetSocketMgr.FindSessionByToonName(target.ToonName.Name);

            if (!dst || !dst->IsInWorld())
            {
                SendAuroraPacket(BattleNet::BuildS2C_ChatWUnd(BattleNet::BNET_CHAT_WHISPER_ERR_OFFLINE, target));
                return 1;
            }

            if (IsBlockedBetween(_account.Id, dst->GetAccountId()))
            {
                SendAuroraPacket(BattleNet::BuildS2C_ChatWUnd(BattleNet::BNET_CHAT_WHISPER_ERR_BLOCKED, target));
                return 1;
            }

            BattleNet::ToonFullName senderToon = _activeToon;
            if (senderToon.Name.size() < 2)
            {
                senderToon.Region = _account.Region;
                senderToon.ProgramId = BattleNet::MakeFourCC("WoW");
                senderToon.Realm = 1;
                senderToon.Name = GetFallbackToonName();
            }

            dst->SendAuroraPacket(BattleNet::BuildS2C_ChatWhsp(message, senderToon));
            return 1;
        }
        case BattleNet::CHAT_CCIN:
        {
            uint32 token = 0;
            uint32 target2OrFlags = 0;
            uint8 chType = BattleNet::BNET_CHAT_CHANNEL_CONVO;
            BattleNet::PlayerTarget target1;
            if (!BattleNet::DecodeC2S_ChatCCIn(r, token, chType, target1, target2OrFlags))
                return r.IsIncomplete() ? 0 : -1;

            uint32 t1Id = ResolveTargetAccountId(target1);
            if (t1Id != 0 && IsBlockedBetween(_account.Id, t1Id))
                target1 = BattleNet::PlayerTarget{};

            if (target2OrFlags != 0)
            {
                uint32 t2Id = (target2OrFlags >= BattleNet::PRESENCE_TOON_ID_BASE)
                    ? (target2OrFlags - BattleNet::PRESENCE_TOON_ID_BASE)
                    : target2OrFlags;
                if (IsBlockedBetween(_account.Id, t2Id))
                    target2OrFlags = 0;
            }

            uint8 chIdx = _nextChatChannelIdx;
            _nextChatChannelIdx = static_cast<uint8>((_nextChatChannelIdx + 1) % BattleNet::MAX_BNET_CHAT_CHANNELS);
            sBnetSocketMgr.CreateConversation(shared_from_this(), chIdx, chType, token, target1, target2OrFlags);
            return 1;
        }
        case BattleNet::CHAT_CINV:
        {
            BattleNet::PlayerTarget target;
            uint32 token = 0;
            uint8 chIdx = 0;
            if (!BattleNet::DecodeC2S_ChatCInv(r, target, token, chIdx))
                return r.IsIncomplete() ? 0 : -1;

            if (chIdx >= BattleNet::MAX_BNET_CHAT_CHANNELS)
            {
                SendAuroraPacket(BattleNet::BuildS2C_ChatCIfl(BattleNet::BNET_CHAT_ERR_NOT_IN_CHANNEL, token, chIdx));
                return 1;
            }

            uint32 targetId = ResolveTargetAccountId(target);
            if (targetId != 0 && IsBlockedBetween(_account.Id, targetId))
            {
                SendAuroraPacket(BattleNet::BuildS2C_ChatCIfl(BattleNet::BNET_CHAT_ERR_IGNORED, token, chIdx));
                return 1;
            }

            sBnetSocketMgr.InviteToConversation(shared_from_this(), chIdx, target, token);
            return 1;
        }
        case BattleNet::CHAT_CLEA:
        {
            uint8 chIdx = 0;
            if (!BattleNet::DecodeC2S_ChatCLea(r, chIdx))
                return r.IsIncomplete() ? 0 : -1;

            if (chIdx < BattleNet::MAX_BNET_CHAT_CHANNELS)
                sBnetSocketMgr.LeaveConversation(shared_from_this(), chIdx);
            return 1;
        }
        case BattleNet::CHAT_CMSG:
        {
            std::string message;
            uint8 chIdx = 0;
            if (!BattleNet::DecodeC2S_ChatCMsg(r, message, chIdx))
                return r.IsIncomplete() ? 0 : -1;

            if (chIdx < BattleNet::MAX_BNET_CHAT_CHANNELS)
                sBnetSocketMgr.SendConversationMessage(shared_from_this(), chIdx, message);
            return 1;
        }
        case BattleNet::CHAT_CSPM:
        {
            BattleNet::PlayerTarget pt;
            if (!BattleNet::DecodeC2S_ChatCSpm(r, pt))
                return r.IsIncomplete() ? 0 : -1;

            uint32 targetId = ResolveTargetAccountId(pt);
            if (targetId != 0 && targetId != _account.Id)
                RecordReport(targetId, "SPAM", "");

            return 1;
        }
        default:
            return -1;
    }
}

int BnetSession::HandleSupp(BattleNet::BitReader& r, uint8 cmd)
{
    if (!_authenticated)
        return -1;

    switch (cmd)
    {
        case BattleNet::SUPP_CMPL:
        {
            uint8 code = 0;
            bool hasNote = false;
            std::string note;
            bool isPlayerTarget = false;
            BattleNet::PlayerTarget pt;
            if (!BattleNet::DecodeC2S_SuppCmpl(r, code, hasNote, note, isPlayerTarget, pt))
                return r.IsIncomplete() ? 0 : -1;

            if (!isPlayerTarget)
                return 1;

            uint32 targetId = ResolveTargetAccountId(pt);
            if (targetId == 0 || targetId == _account.Id)
                return 1;

            char const* reasonStr = "OTHER";
            switch (code)
            {
                case BattleNet::BNET_COMPLAINT_SPAM:               reasonStr = "SPAM";   break;
                case BattleNet::BNET_COMPLAINT_HARASSMENT:         reasonStr = "ABUSE";  break;
                case BattleNet::BNET_COMPLAINT_REAL_LIFE_THREAT:   reasonStr = "THREAT"; break;
                case BattleNet::BNET_COMPLAINT_INAPPROPRIATE_NAME: reasonStr = "NAME";   break;
                case BattleNet::BNET_COMPLAINT_HACKER:             reasonStr = "HACKER"; break;
                default: break;
            }

            RecordReport(targetId, reasonStr, hasNote ? note : "");
            return 1;
        }
        default:
            return -1;
    }
}

int BnetSession::HandleCach(BattleNet::BitReader& r, uint8 cmd)
{
    if (!_authenticated)
        return -1;

    switch (cmd)
    {
        case BattleNet::CACH_SVRQ:
        {
            uint32 token = 0;
            uint32 usageFcc = 0;
            uint32 regionFcc = 0;
            if (!BattleNet::DecodeC2S_CachSvRq(r, token, usageFcc, regionFcc))
                return r.IsIncomplete() ? 0 : -1;

            SendAuroraPacket(BattleNet::BuildS2C_CachSvRs(token, 4 /* GLOBAL_NOT_IMPLEMENTED */));
            return 1;
        }
        case BattleNet::CACH_CNRQ:
        {
            uint32 token = 0;
            std::array<uint8, 40> handle = {};
            if (!BattleNet::DecodeC2S_CachCnRq(r, token, handle))
                return r.IsIncomplete() ? 0 : -1;

            SendAuroraPacket(BattleNet::BuildS2C_CachCnRs(token, 4 /* GLOBAL_NOT_IMPLEMENTED */, handle));
            return 1;
        }
        case BattleNet::CACH_NEWS:
        {
            uint32 token = 0;
            uint8 maxItems = 0;
            bool hasRefTime = false;
            int32 refTime = 0;
            uint8 direction = 0;
            uint32 channelFcc = 0;
            uint32 itemNameFcc = 0;
            if (!BattleNet::DecodeC2S_CachNews(r, token, maxItems, hasRefTime, refTime, direction, channelFcc, itemNameFcc))
                return r.IsIncomplete() ? 0 : -1;

            SendAuroraPacket(BattleNet::BuildS2C_CachNews(token, 0 /* GLOBAL_SUCCESS */));
            return 1;
        }
        default:
            return -1;
    }
}

bool BnetSession::LoadAccountByEmail(std::string const& email, BnetAccountInfo& out)
{
    LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
    stmt->SetData(0, email);
    PreparedQueryResult result = LoginDatabase.Query(stmt);
    if (!result)
        return false;

    Field* fields = result->Fetch();
    out = BnetAccountInfo{};
    out.Id = fields[0].Get<uint32>();
    out.Email = fields[1].Get<std::string>();
    out.Salt = fields[2].Get<Binary, 32>();
    out.Verifier = fields[3].Get<Binary, 128>();
    out.FullName = BattleNet::SplitFullName(fields[4].Get<std::string>(), out.Email);
    out.Locked = fields[5].Get<uint8>() != 0;
    out.Flags = fields[6].Get<uint64>();

    LoginDatabasePreparedStatement* linkStmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_GAME_LINKS);
    linkStmt->SetData(0, out.Id);
    if (PreparedQueryResult links = LoginDatabase.Query(linkStmt))
    {
        do
        {
            Field* lf = links->Fetch();
            BnetGameAccountInfo ga;
            ga.WowAccountId = lf[0].Get<uint32>();
            ga.Region = out.Region;
            ga.GameAccountName = lf[1].Get<std::string>();
            ga.WowUsername = lf[2].Get<std::string>();
            // Translate classic Grunt account.Flags (Common.h AccountFlags) into 3.3.5a Battle.net
            // GameAccount::FlagValue: bits 0..10 match 1:1, while BNet inserts FLAG_PARENTAL_CONTROL at bit 11
            // (0x800), shifting bits 11..29 (REFERRAL..DEATH_KNIGHT_OK) up by one bit.
            uint32 gruntFlags = lf[4].Get<uint32>();
            ga.Flags = static_cast<uint64>(gruntFlags & 0x000007FFu) |
                (static_cast<uint64>(gruntFlags & 0x3FFFF800u) << 1);
            out.GameAccounts.push_back(std::move(ga));
        } while (links->NextRow());
    }

    return true;
}

bool BnetSession::LoadAccountById(uint32 accountId, BnetAccountInfo& out)
{
    LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_ID);
    stmt->SetData(0, accountId);
    PreparedQueryResult result = LoginDatabase.Query(stmt);
    if (!result)
        return false;

    Field* fields = result->Fetch();
    out = BnetAccountInfo{};
    out.Id = fields[0].Get<uint32>();
    out.Email = fields[1].Get<std::string>();
    out.FullName = BattleNet::SplitFullName(fields[2].Get<std::string>(), out.Email);
    return true;
}

std::vector<BattleNet::FriendAddAccount> BnetSession::LoadFriends(uint32 accountId)
{
    std::vector<BattleNet::FriendAddAccount> out;
    LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_FRIENDS);
    stmt->SetData(0, accountId);
    PreparedQueryResult result = LoginDatabase.Query(stmt);
    if (!result)
        return out;

    do
    {
        Field* fields = result->Fetch();
        BattleNet::FriendAddAccount fa;
        fa.AccountId = fields[0].Get<uint32>();
        fa.Region = _account.Region;
        std::string note = fields[2].Get<std::string>();
        fa.HasNote = !note.empty();
        fa.Note = std::move(note);
        fa.FullName = BattleNet::SplitFullName(fields[4].Get<std::string>(), fields[3].Get<std::string>());
        fa.Profile = { BattleNet::BNET_PROFILE_RECORD_ACCOUNT, fa.AccountId };
        fa.LastOnline = static_cast<int32>(fields[5].Get<uint64>());
        out.push_back(std::move(fa));
    } while (result->NextRow());

    return out;
}

uint32 BnetSession::ResolveTargetAccountId(BattleNet::PlayerTarget const& target)
{
    if (target.TargetTag == BattleNet::PlayerTarget::TAG_PRESENCE_ID)
    {
        return (target.PresenceId >= BattleNet::PRESENCE_TOON_ID_BASE)
            ? (target.PresenceId - BattleNet::PRESENCE_TOON_ID_BASE)
            : target.PresenceId;
    }

    if (target.TargetTag == BattleNet::PlayerTarget::TAG_ACCOUNT_ID)
        return target.AccountId;

    if (target.TargetTag == BattleNet::PlayerTarget::TAG_PROFILE_ADDRESS)
    {
        if (target.ProfileAddr.Type == BattleNet::BNET_PROFILE_RECORD_ACCOUNT)
            return static_cast<uint32>(target.ProfileAddr.Id);
    }

    if (target.TargetTag == BattleNet::PlayerTarget::TAG_ACCOUNT_MAIL)
    {
        BnetAccountInfo acc;
        return LoadAccountByEmail(target.AccountMail, acc) ? acc.Id : 0;
    }

    if (target.TargetTag == BattleNet::PlayerTarget::TAG_TOON_NAME)
    {
        if (std::shared_ptr<BnetSession> sess = sBnetSocketMgr.FindSessionByToonName(target.ToonName.Name))
            return sess->GetAccountId();
    }

    return 0;
}

std::vector<std::pair<uint32, BattleNet::AccountFullName>> BnetSession::LoadBlocks(uint32 accountId)
{
    std::vector<std::pair<uint32, BattleNet::AccountFullName>> out;
    LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_BLOCKS);
    stmt->SetData(0, accountId);
    PreparedQueryResult result = LoginDatabase.Query(stmt);
    if (!result)
        return out;

    do
    {
        Field* fields = result->Fetch();
        uint32 blockedId = fields[0].Get<uint32>();
        BattleNet::AccountFullName fullName = BattleNet::SplitFullName(fields[2].Get<std::string>(), fields[1].Get<std::string>());
        out.emplace_back(blockedId, std::move(fullName));
    } while (result->NextRow());

    return out;
}

bool BnetSession::IsBlocked(uint32 accountId, uint32 blockedAccountId)
{
    LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_IS_BLOCKED);
    stmt->SetData(0, accountId);
    stmt->SetData(1, blockedAccountId);
    return LoginDatabase.Query(stmt) != nullptr;
}

bool BnetSession::IsBlockedBetween(uint32 accountA, uint32 accountB)
{
    return IsBlocked(accountA, accountB) || IsBlocked(accountB, accountA);
}

void BnetSession::RecordReport(uint32 targetAccountId, std::string const& reason, std::string const& note)
{
    std::string clampedNote = ClampUtf8Bytes(note, 255);
    LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_INS_BNET_REPORT);
    stmt->SetData(0, _account.Id);
    stmt->SetData(1, targetAccountId);
    stmt->SetData(2, reason);
    stmt->SetData(3, clampedNote);
    LoginDatabase.Execute(stmt);

    LOG_INFO("server.battlenet", "Battle.net report recorded: reporterAccountId={}, targetAccountId={}, reason='{}', note='{}'",
        _account.Id, targetAccountId, reason, clampedNote);
}

std::vector<BattleNet::FriendInviteAdd> BnetSession::LoadIncomingInvites(uint32 accountId)
{
    std::vector<BattleNet::FriendInviteAdd> out;
    LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_INVITES);
    stmt->SetData(0, accountId);
    PreparedQueryResult result = LoginDatabase.Query(stmt);
    if (!result)
        return out;

    do
    {
        Field* fields = result->Fetch();
        BattleNet::FriendInviteAdd inv;
        inv.InviteId = static_cast<uint32>(fields[0].Get<uint64>());
        uint32 inviterId = fields[1].Get<uint32>();
        std::string msg = fields[3].Get<std::string>();
        inv.HasMsg = !msg.empty();
        inv.Msg = std::move(msg);
        inv.FullName = BattleNet::SplitFullName(fields[5].Get<std::string>(), fields[4].Get<std::string>());
        inv.Profile = { BattleNet::BNET_PROFILE_RECORD_ACCOUNT, inviterId };
        inv.PopupToast = false;
        inv.CreatedTime = static_cast<int32>(fields[6].Get<uint64>());
        out.push_back(std::move(inv));
    } while (result->NextRow());

    return out;
}
