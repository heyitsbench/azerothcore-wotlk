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

#ifndef AZEROTHCORE_BNET_BITSTREAM_H
#define AZEROTHCORE_BNET_BITSTREAM_H

#include "BnetDefines.h"
#include "Define.h"
#include <array>
#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace BattleNet
{
    constexpr uint32 MakeFourCC(char const* str)
    {
        uint32 value = 0;
        for (int i = 0; i < 4 && str[i] != '\0'; ++i)
            value = (value << 8) | static_cast<uint8>(str[i]);
        return value;
    }

    // Aurora 2010 arbitrary-bit-width writer (MSB-first value chunks, LSB-first intra-byte packing).
    class BitWriter
    {
    public:
        explicit BitWriter(std::size_t reserveBytes = 64);

        void WriteBits(uint64 value, int bitCount);
        void WriteBool(bool value);
        void WriteU8(uint8 value);
        void WriteU16(uint16 value);
        void WriteU32(uint32 value);
        void WriteU64(uint64 value);
        void WriteS8Biased(int8 value);
        void WriteS16Biased(int16 value);
        void WriteS32Biased(int32 value);
        void WriteS64Biased(int64 value);
        void WriteFloat(float value);
        void WriteDouble(double value);
        void WriteFourCC(uint32 value);
        void AlignByte();
        void WriteBytes(uint8 const* data, std::size_t len);
        void WriteString(std::string const& str, int lenBits, uint32 minLen = 0, uint32 maxLen = 0xFFFFFFFFu);
        void WritePadding(int bitCount);

        [[nodiscard]] std::vector<uint8> const& GetBuffer() const { return _buffer; }
        [[nodiscard]] std::vector<uint8> TakeBuffer() { return std::move(_buffer); }

    private:
        std::vector<uint8> _buffer;
        std::size_t _bitPos;
    };

    // Aurora 2010 arbitrary-bit-width reader (MSB-first value chunks, LSB-first intra-byte packing).
    class BitReader
    {
    public:
        BitReader(uint8 const* data, std::size_t len);

        bool ReadBits(int bitCount, uint64& out);
        bool ReadBool(bool& out);
        bool ReadU8(uint8& out);
        bool ReadU16(uint16& out);
        bool ReadU32(uint32& out);
        bool ReadU64(uint64& out);
        bool ReadS8Biased(int8& out);
        bool ReadS16Biased(int16& out);
        bool ReadS32Biased(int32& out);
        bool ReadS64Biased(int64& out);
        bool ReadFloat(float& out);
        bool ReadDouble(double& out);
        bool ReadFourCC(uint32& out);
        bool AlignByte();
        bool ReadBytes(uint8* out, std::size_t len);
        bool ReadString(std::string& out, int lenBits, uint32 minLen = 0, uint32 maxLen = 1024);
        bool SkipBits(int bitCount);

        [[nodiscard]] bool IsIncomplete() const { return _incomplete; }
        [[nodiscard]] std::size_t GetBytesConsumed() const;

    private:
        uint8 const* _data;
        std::size_t _byteLen;
        std::size_t _bitOffset;
        bool _incomplete;
    };

    enum ChannelId : uint8
    {
        CH_AUTH = 0,
        CH_CONN = 1,
        CH_WOWR = 2,
        CH_FRND = 3,
        CH_PRES = 4,
        CH_CHAT = 5,
        CH_SUPP = 7,
        CH_CACH = 11
    };

    enum AuthCmd : uint8
    {
        AUTH_LGON = 0,
        AUTH_RECN = 1,
        AUTH_PRF  = 2,
        AUTH_PTCH = 3,
        AUTH_LCNS = 4
    };

    enum ConnCmd : uint8
    {
        CONN_NUL  = 0,
        CONN_BOOM = 1,
        CONN_RGUP = 2,
        CONN_SVER = 3,
        CONN_STUN = 4,
        CONN_EENC = 5,
        CONN_LOUT = 6,
        CONN_DDIS = 7
    };

    enum WoWRCmd : uint8
    {
        WOWR_SBRQ = 0,
        WOWR_SBRS = 0,
        WOWR_UNSB = 1,
        WOWR_UPD  = 2,
        WOWR_COMP = 3,
        WOWR_JNRQ = 4,
        WOWR_JNRS = 4,
        WOWR_JNMU = 5,
        WOWR_TRDY = 6,
        WOWR_TLOG = 7
    };

    enum FrndCmd : uint8
    {
        FRND_FLST = 0,
        FRND_FRIN = 1,
        FRND_FRRS = 2,
        FRND_FRRE = 3,
        FRND_FRRM = 4,
        FRND_FNOT = 5,
        FRND_TOFF = 6,
        FRND_BLST = 7,
        FRND_BLAD = 8,
        FRND_BLAF = 9,
        FRND_BLRM = 10,
        FRND_GFFR = 11,
        FRND_FRFR = 12,
        FRND_SNRQ = 13,
        FRND_SNFR = 14,
        FRND_SNCN = 15,
        FRND_SNCR = 16,
        FRND_SNDS = 17,
        FRND_SNDR = 18,
        FRND_SCCK = 19,
        FRND_SCCR = 20
    };

    enum CachCmd : uint8
    {
        CACH_SVRQ = 0,
        CACH_CNRQ = 1,
        CACH_SVRS = 3,
        CACH_CNRS = 4,
        CACH_PUBL = 7,
        CACH_WRRS = 8,
        CACH_NEWS = 9
    };

    enum PresCmd : uint8
    {
        PRES_UPDT = 0,
        PRES_SPEC = 1,
        PRES_PRSU = 2,
        PRES_PRST = 3
    };

    enum ChatCmd : uint8
    {
        CHAT_CJOI = 0,
        CHAT_CMEM = 1,
        CHAT_CLEA = 2,
        CHAT_CINV = 3,
        CHAT_INVN = 4,
        CHAT_INVA = 5,
        CHAT_INVD = 6,
        CHAT_INVC = 7,
        CHAT_CKIK = 8,
        CHAT_CMOD = 9,
        CHAT_CCIN = 10,
        CHAT_CMSG = 11,
        CHAT_CUND = 12,
        CHAT_CDGM = 13,
        CHAT_CSPM = 14,
        CHAT_CIFL = 15,
        CHAT_CSYS = 16,
        CHAT_CLST = 17,
        CHAT_MSBL = 18,
        CHAT_WHSP = 19,
        CHAT_WUND = 20
    };

    enum SuppCmd : uint8
    {
        SUPP_CMPL = 0
    };

    struct FrameHeader
    {
        uint8 Command = 0;
        bool HasChannel = false;
        uint8 Channel = 0;
    };

    struct VersionEntry
    {
        uint32 Program = 0;
        uint32 Component = 0;
        uint32 Build = 0;
    };

    struct ClientHeader
    {
        uint32 Program = 0;
        uint32 Platform = 0;
        uint32 Locale = 0;
        std::vector<VersionEntry> Versions;
    };

    struct AuthLgonC2S
    {
        ClientHeader Header;
        bool HasEmail = false;
        std::string Email;
    };

    struct AuthRecnC2S
    {
        ClientHeader Header;
        std::string Email;
        uint8 GameAccountRegion = BNET_REGION_US;
        std::string GameAccountName;
    };

    struct AuthPrfC2S
    {
        std::vector<std::vector<uint8>> Responses;
    };

    struct AccountFullName
    {
        std::string GivenName;
        std::string Surname;
    };

    struct ToonFullName
    {
        uint8 Region = BNET_REGION_US;
        uint32 ProgramId = MakeFourCC("WoW");
        uint32 Realm = 1;
        std::string Name;
    };

    struct ToonHandle
    {
        uint8 Region = BNET_REGION_US;
        uint32 ProgramId = MakeFourCC("WoW");
        uint32 Realm = 1;
        uint64 Id = 0;
    };

    struct ProfileRecordAddress
    {
        uint32 Type = 0;
        uint64 Id = 0;
    };

    struct PlayerTarget
    {
        enum Tag : uint8
        {
            TAG_PRESENCE_ID     = 0,
            TAG_TOON_NAME       = 1,
            TAG_ACCOUNT_MAIL    = 2,
            TAG_ACCOUNT_ID      = 3,
            TAG_PROFILE_ADDRESS = 4
        };

        uint8 TargetTag = 0;
        uint32 PresenceId = 0;
        ToonFullName ToonName;
        std::string AccountMail;
        uint32 AccountId = 0;
        ProfileRecordAddress ProfileAddr;
    };

    struct BnetRealmHandle
    {
        uint8 Region = BNET_REGION_US;
        uint8 Site = 1;
        uint32 Realm = 1;
    };

    struct BnetRealmInfo
    {
        BnetRealmHandle Id;
        std::string Name;
        int32 Type = 0;
        uint32 Category = 1;
        uint8 StateFlags = BNET_REALM_INFO_FLAG_NONE;
        uint8 InfoFlags = BNET_REALM_INFO_FLAG_NONE;
        float Population = 0.5f;
        std::string Version = "3.3.5.12340";
        uint32 ConfigId = 1;
        uint32 IPv4HostOrder = 0x7F000001u;
        uint16 Port = 8085;
    };

    struct PresenceFieldVal
    {
        uint8 ValueTag = PRESENCE_TYPE_UNKNOWN;
        uint64 UVal = 0;
        int64 IVal = 0;
        double DVal = 0.0;
        bool BVal = false;
        uint32 FourCC = 0;
        std::string SVal;
        uint16 TableId = 0;
        uint16 TableOffset = 0;
        std::vector<uint8> Opaque;
        ToonFullName ToonName;
        AccountFullName AccountName;
        ProfileRecordAddress ProfileAddr;
        ToonHandle ToonId;
        uint32 AccountInfoId = 0;
        uint8 AccountInfoRegion = BNET_REGION_US;
        uint8 GameAcctRegion = BNET_REGION_US;
        uint32 GameAcctProgram = 0;
        uint32 GameAcctId = 0;
        uint64 AchievementId = 0;
        int32 AchievementCompletion = 0;
        uint16 MmqVersion = 0;
    };

    struct FriendAddAccount
    {
        uint32 AccountId = 0;
        uint8 Region = BNET_REGION_US;
        AccountFullName FullName;
        ProfileRecordAddress Profile;
        bool HasCustomMsg = false;
        int32 CustomMsgTime = 0;
        std::string CustomMsg;
        bool HasNote = false;
        std::string Note;
        int32 LastOnline = 0;
    };

    struct FriendInviteAdd
    {
        uint32 InviteId = 0;
        AccountFullName FullName;
        ProfileRecordAddress Profile;
        bool HasMsg = false;
        std::string Msg;
        bool PopupToast = true;
        int32 CreatedTime = 0;
    };

    // Authentic 2010 Blizzard Password.dll SHA-256 module ID, SelectGameAccount, and Thumbprint IDs.
    extern std::array<uint8, 32> const kPasswordModuleHash;
    extern std::array<uint8, 32> const kSelectGameAccountModuleHash;
    extern std::array<uint8, 32> const kThumbprintModuleHash;

    AccountFullName SplitFullName(std::string const& fullName, std::string const& fallbackEmail);

    void WriteFrameHeader(BitWriter& w, uint8 channel, uint8 command);
    bool ReadFrameHeader(BitReader& r, uint8& stickyChannel, FrameHeader& out);

    // C2S decoders
    bool DecodeC2S_AuthLgon(BitReader& r, AuthLgonC2S& out);
    bool DecodeC2S_AuthRecn(BitReader& r, AuthRecnC2S& out);
    bool DecodeC2S_AuthPrf(BitReader& r, AuthPrfC2S& out);
    bool DecodeC2S_WoWRJnRq(BitReader& r, uint32& outClientSalt, BnetRealmHandle& outRealm);
    bool DecodeC2S_WoWRJnMu(BitReader& r, uint32& outClientSalt);
    bool DecodeC2S_FrndFrIn(BitReader& r, bool& isRealId, PlayerTarget& target, bool& hasNote,
        std::string& note, uint32& token);
    bool DecodeC2S_FrndFrRs(BitReader& r, uint32& inviteId, bool& decline, bool& hasNote, std::string& note);
    bool DecodeC2S_FrndFrRm(BitReader& r, bool& isChar, uint32& accountId, ToonHandle& toon);
    bool DecodeC2S_FrndFNot(BitReader& r, bool& isChar, uint32& accountId, ToonHandle& toon, std::string& note);
    bool DecodeC2S_FrndBlAdOrRm(BitReader& r, PlayerTarget& target);
    bool DecodeC2S_FrndGFFr(BitReader& r, uint32& accountId, uint32& token);
    bool DecodeC2S_FrndSnTokenOnly(BitReader& r, uint32& token);
    bool DecodeC2S_FrndSnCn(BitReader& r, uint32& token, std::string& username, std::vector<uint8>& passwordBlob);
    bool DecodeC2S_PresUpdt(BitReader& r, uint32& handle, uint32& presenceId, PresenceFieldVal& val);
    bool DecodeC2S_ChatWhsp(BitReader& r, PlayerTarget& target, std::string& message);
    bool DecodeC2S_ChatCCIn(BitReader& r, uint32& token, uint8& channelType, PlayerTarget& target1,
        uint32& target2OrFlags);
    bool DecodeC2S_ChatCInv(BitReader& r, PlayerTarget& target, uint32& token, uint8& channelIndex);
    bool DecodeC2S_ChatCLea(BitReader& r, uint8& channelIndex);
    bool DecodeC2S_ChatCMsg(BitReader& r, std::string& message, uint8& channelIndex);
    bool DecodeC2S_ChatCSpm(BitReader& r, PlayerTarget& target);
    bool DecodeC2S_SuppCmpl(BitReader& r, uint8& code, bool& hasNote, std::string& note,
        bool& isPlayerTarget, PlayerTarget& target);
    bool DecodeC2S_CachSvRq(BitReader& r, uint32& token, uint32& usageFourCC, uint32& regionFourCC);
    bool DecodeC2S_CachCnRq(BitReader& r, uint32& token, std::array<uint8, 40>& handle);
    bool DecodeC2S_CachNews(BitReader& r, uint32& token, uint8& maxItems, bool& hasRefTime, int32& refTime,
        uint8& direction, uint32& channelFourCC, uint32& itemNameFourCC);

    // S2C packet builders
    std::vector<uint8> BuildS2C_ConnNul();
    std::vector<uint8> BuildS2C_ConnBoom(uint16 errorCode);
    std::vector<uint8> BuildS2C_ConnSVer(uint32 serverVersion);
    std::vector<uint8> BuildS2C_ConnStun(uint32 ip1, uint16 port1, uint32 ip2, uint16 port2);

    std::vector<uint8> BuildS2C_AuthPrfSingle(std::array<uint8, 32> const& moduleHash,
        std::vector<uint8> const& data);
    std::vector<uint8> BuildS2C_AuthLgonSuccess(uint32 pingTimeoutMs, AccountFullName const& fullName,
        uint32 accountId, uint8 accountRegion, uint64 accountFlags, uint8 gameAccountRegion,
        std::string const& gameAccountName, uint64 gameAccountFlags, uint32 failedLogins);
    std::vector<uint8> BuildS2C_AuthLgonFailure(uint16 errorCode, int32 waitTime = 0);
    std::vector<uint8> BuildS2C_AuthRecnSuccess(uint32 pingTimeoutMs);
    std::vector<uint8> BuildS2C_AuthRecnFailure(uint16 errorCode, int32 waitTime = 0);

    std::vector<uint8> BuildS2C_WoWRSbRsSuccess(std::vector<std::pair<BnetRealmHandle, uint16>> const& toonCounts);
    std::vector<uint8> BuildS2C_WoWRUpd(BnetRealmInfo const& realm);
    std::vector<uint8> BuildS2C_WoWRComp();
    std::vector<uint8> BuildS2C_WoWRJnRsSuccess(uint32 serverSalt, uint32 ipv4HostOrder, uint16 port);
    std::vector<uint8> BuildS2C_WoWRJnRsFailure(uint8 reasonCode);
    std::vector<uint8> BuildS2C_WoWRTRdy(ToonFullName const& toonInfo, ProfileRecordAddress const& presenceRecord,
        ToonHandle const& entityId);
    std::vector<uint8> BuildS2C_WoWRTLog();

    std::vector<uint8> BuildS2C_FrndFLstInit(std::vector<FriendAddAccount> const& friends);
    std::vector<uint8> BuildS2C_FrndFLstAddAccount(FriendAddAccount const& fr);
    std::vector<uint8> BuildS2C_FrndFLstRemoveAccount(uint32 accountId);
    std::vector<uint8> BuildS2C_FrndFrInInit(std::vector<FriendInviteAdd> const& invites);
    std::vector<uint8> BuildS2C_FrndFrInAdd(FriendInviteAdd const& inv);
    std::vector<uint8> BuildS2C_FrndFrInRemove(uint32 inviteId);
    std::vector<uint8> BuildS2C_FrndFrRe(uint32 token, uint16 resultCode);
    std::vector<uint8> BuildS2C_FrndBLstInit(std::vector<std::pair<uint32, AccountFullName>> const& ridBlocks);
    std::vector<uint8> BuildS2C_FrndBLstAddAccount(uint32 accountId, AccountFullName const& fullName);
    std::vector<uint8> BuildS2C_FrndBLstRemoveAccount(uint32 accountId);
    std::vector<uint8> BuildS2C_FrndBLstAddToon(ToonFullName const& toonName);
    std::vector<uint8> BuildS2C_FrndBLstRemoveToon(ToonFullName const& toonName);
    std::vector<uint8> BuildS2C_FrndBlAF(uint16 errorCode);
    std::vector<uint8> BuildS2C_FrndFrFr(uint32 token, uint16 resultCode,
        std::vector<std::pair<uint32, AccountFullName>> const& friends);
    std::vector<uint8> BuildS2C_FrndSnFr(uint32 token, uint16 errorCode);
    std::vector<uint8> BuildS2C_FrndSnCr(uint32 token, uint16 errorCode);
    std::vector<uint8> BuildS2C_FrndSnDr(uint32 token, uint16 errorCode);
    std::vector<uint8> BuildS2C_FrndScCr(uint32 token, uint16 errorCode, bool connected);

    std::vector<uint8> BuildS2C_PresSpecAllWoW();
    std::vector<uint8> BuildS2C_PresUpdt(uint32 idLocal, uint32 idMaster, uint8 online,
        std::vector<std::pair<uint32, PresenceFieldVal>> const& fields,
        std::vector<uint32> const& clearedHandles = {});
    std::vector<uint8> BuildS2C_PresPrSt(std::vector<std::pair<uint8, uint64>> const& stats);

    std::vector<uint8> BuildS2C_ChatWhsp(std::string const& message, ToonFullName const& sender);
    std::vector<uint8> BuildS2C_ChatWUnd(uint16 errorCode, PlayerTarget const& target);
    std::vector<uint8> BuildS2C_ChatCJoiSuccess(uint32 memberHandle, uint8 channelIndex, uint8 channelType,
        bool hasToken, uint32 token);
    std::vector<uint8> BuildS2C_ChatCJoiFailure(uint16 reason, uint8 channelType, bool hasToken, uint32 token);
    std::vector<uint8> BuildS2C_ChatCIfl(uint16 errorCode, uint32 token, uint8 channelIndex);
    std::vector<uint8> BuildS2C_ChatCMemJoin(uint8 channelIndex, bool isInitial,
        std::vector<std::pair<uint32, uint32>> const& handleAndPresence);
    std::vector<uint8> BuildS2C_ChatCMemLeave(uint8 channelIndex, uint32 memberHandle, uint16 reason);
    std::vector<uint8> BuildS2C_ChatCMsg(uint32 senderMemberHandle, std::string const& message, uint8 channelIndex);

    std::vector<uint8> BuildS2C_CachSvRs(uint32 token, uint16 errorCode);
    std::vector<uint8> BuildS2C_CachCnRs(uint32 token, uint16 errorCode, std::array<uint8, 40> const& handle);
    std::vector<uint8> BuildS2C_CachNews(uint32 token, uint16 errorCode);
}

#endif // AZEROTHCORE_BNET_BITSTREAM_H
