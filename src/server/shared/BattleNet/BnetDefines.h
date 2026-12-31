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

#ifndef AZEROTHCORE_BNET_DEFINES_H
#define AZEROTHCORE_BNET_DEFINES_H

#include "Define.h"

namespace BattleNet
{
    // 64-bit Battle.net account flags (Battlenet::Account::FlagValue::Enum in 3.3.5a.12340)
    // Sent in S2C Auth::Lgon Success as accountFlags.
    enum BnetAccountFlags : uint64
    {
        BNET_ACCOUNT_FLAG_NONE                                     = 0x00000000ULL,
        BNET_ACCOUNT_FLAG_INCOMPLETE                               = 0x00000001ULL,
        BNET_ACCOUNT_FLAG_MAIL_VERIFIED                            = 0x00000002ULL,
        BNET_ACCOUNT_FLAG_EMPLOYEE                                 = 0x00000004ULL,
        BNET_ACCOUNT_FLAG_ADMIN                                    = 0x00000008ULL,
        BNET_ACCOUNT_FLAG_SUPPORT_EMPLOYEE                         = 0x00000010ULL,
        BNET_ACCOUNT_FLAG_NEWSLETTER                               = 0x00000020ULL,
        BNET_ACCOUNT_FLAG_PARENT_AGREEMENT_KR                      = 0x00000040ULL,
        BNET_ACCOUNT_FLAG_INSIDER_SMS_KR                           = 0x00000080ULL,
        BNET_ACCOUNT_FLAG_CANCELLED_KR                             = 0x00000100ULL,
        BNET_ACCOUNT_FLAG_BETA_SIGN_UP                             = 0x00000200ULL,
        BNET_ACCOUNT_FLAG_PURCHASE_BAN                             = 0x00000400ULL,
        BNET_ACCOUNT_FLAG_LEGAL_ACCEPT                             = 0x00000800ULL,
        BNET_ACCOUNT_FLAG_PRESS                                    = 0x00001000ULL,
        BNET_ACCOUNT_FLAG_ONE_TIME_EVENT                           = 0x00002000ULL,
        BNET_ACCOUNT_FLAG_TRIAL_INCOMPLETE                         = 0x00004000ULL,
        BNET_ACCOUNT_FLAG_MARKETING_EMAIL                          = 0x00008000ULL,
        BNET_ACCOUNT_FLAG_KR_AGE_NOT_VERIFIED                      = 0x00010000ULL,
        BNET_ACCOUNT_FLAG_SEC_LOCK_MUST_RELEASE                    = 0x00020000ULL,
        BNET_ACCOUNT_FLAG_SEC_LOCKED                               = 0x00040000ULL,
        BNET_ACCOUNT_FLAG_RID_DISABLED                             = 0x00080000ULL,
        BNET_ACCOUNT_FLAG_DONT_SHOW_TO_DIRECT_FRIEND               = 0x00100000ULL,
        BNET_ACCOUNT_FLAG_PARENTAL_CONTROL                         = 0x00200000ULL,
        BNET_ACCOUNT_FLAG_PARENT_AGREE_14_KR                       = 0x00400000ULL,
        BNET_ACCOUNT_FLAG_PLAY_SUMMARY_EMAIL                       = 0x00800000ULL,
        BNET_ACCOUNT_FLAG_PRIV_NETWORK_RQD                         = 0x01000000ULL,
        BNET_ACCOUNT_FLAG_PRIMARY_RID_INVITE_REQUIRES_EMPLOYEE     = 0x02000000ULL
    };

    constexpr uint8 MAX_BNET_ACCOUNT_FLAG = 26;

    // Local Battle.net account flags (Battlenet::Account::LocalFlags::Enum in 3.3.5a.12340)
    enum BnetAccountLocalFlags : uint32
    {
        BNET_LOCAL_FLAG_NONE                        = 0x00,
        BNET_LOCAL_FLAG_BATTLESECURE_NO_FRAUD       = 0x01,
        BNET_LOCAL_FLAG_VOICE_CHAT_DISABLED         = 0x02,
        BNET_LOCAL_FLAG_VOICE_SPEAK_DISABLED        = 0x04
    };

    // 64-bit Battle.net game account flags (Battlenet::GameAccount::FlagValue::Enum in 3.3.5a.12340)
    // Sent in S2C Auth::Lgon Success as gameAccountFlags. Note that unlike classic Grunt AccountFlags,
    // FLAG_PARENTAL_CONTROL occupies bit 11 (0x800), shifting bits 12..30 by one position.
    enum BnetGameAccountFlags : uint64
    {
        BNET_GAME_ACCOUNT_FLAG_NONE                 = 0x00000000ULL,
        BNET_GAME_ACCOUNT_FLAG_GM                   = 0x00000001ULL,
        BNET_GAME_ACCOUNT_FLAG_NOKICK               = 0x00000002ULL,
        BNET_GAME_ACCOUNT_FLAG_COLLECTOR            = 0x00000004ULL,
        BNET_GAME_ACCOUNT_FLAG_TRIAL                = 0x00000008ULL,
        BNET_GAME_ACCOUNT_FLAG_CANCELLED            = 0x00000010ULL,
        BNET_GAME_ACCOUNT_FLAG_IGR                  = 0x00000020ULL,
        BNET_GAME_ACCOUNT_FLAG_WHOLESALER           = 0x00000040ULL,
        BNET_GAME_ACCOUNT_FLAG_PRIVILEGED           = 0x00000080ULL,
        BNET_GAME_ACCOUNT_FLAG_EU_FORBID_ELV        = 0x00000100ULL,
        BNET_GAME_ACCOUNT_FLAG_EU_FORBID_BILLING    = 0x00000200ULL,
        BNET_GAME_ACCOUNT_FLAG_RESTRICTED           = 0x00000400ULL,
        BNET_GAME_ACCOUNT_FLAG_PARENTAL_CONTROL     = 0x00000800ULL,
        BNET_GAME_ACCOUNT_FLAG_REFERRAL             = 0x00001000ULL,
        BNET_GAME_ACCOUNT_FLAG_BLIZZARD             = 0x00002000ULL,
        BNET_GAME_ACCOUNT_FLAG_RECURRING_BILLING    = 0x00004000ULL,
        BNET_GAME_ACCOUNT_FLAG_NOELECTUP            = 0x00008000ULL,
        BNET_GAME_ACCOUNT_FLAG_KR_CERTIFICATE       = 0x00010000ULL,
        BNET_GAME_ACCOUNT_FLAG_EXPANSION_COLLECTOR  = 0x00020000ULL,
        BNET_GAME_ACCOUNT_FLAG_DISABLE_VOICE        = 0x00040000ULL,
        BNET_GAME_ACCOUNT_FLAG_DISABLE_VOICE_SPEAK  = 0x00080000ULL,
        BNET_GAME_ACCOUNT_FLAG_REFERRAL_RESURRECT   = 0x00100000ULL,
        BNET_GAME_ACCOUNT_FLAG_EU_FORBID_CC         = 0x00200000ULL,
        BNET_GAME_ACCOUNT_FLAG_OPENBETA_DELL        = 0x00400000ULL,
        BNET_GAME_ACCOUNT_FLAG_PROPASS              = 0x00800000ULL,
        BNET_GAME_ACCOUNT_FLAG_PROPASS_LOCK         = 0x01000000ULL,
        BNET_GAME_ACCOUNT_FLAG_PENDING_UPGRADE      = 0x02000000ULL,
        BNET_GAME_ACCOUNT_FLAG_RETAIL_FROM_TRIAL    = 0x04000000ULL,
        BNET_GAME_ACCOUNT_FLAG_EXPANSION2_COLLECTOR = 0x08000000ULL,
        BNET_GAME_ACCOUNT_FLAG_OVERMIND_LINKED      = 0x10000000ULL,
        BNET_GAME_ACCOUNT_FLAG_DEMOS                = 0x20000000ULL,
        BNET_GAME_ACCOUNT_FLAG_DEATH_KNIGHT_OK      = 0x40000000ULL
    };

    // Battle.net region identifiers (Battlenet::RegionEnum::Enum in 3.3.5a.12340)
    enum BnetRegion : uint8
    {
        BNET_REGION_UNKNOWN = 0,
        BNET_REGION_US      = 1,
        BNET_REGION_EU      = 2,
        BNET_REGION_KR      = 3,
        BNET_REGION_TW      = 4,
        BNET_REGION_CN      = 5,
        BNET_REGION_BN      = 99,
        BNET_REGION_NONE    = 255
    };

    // Battle.net authentication error codes (exact 2010 Battle.net.dll localized error table)
    enum BnetAuthError : uint16
    {
        BNET_AUTH_OK                        = 0,
        BNET_AUTH_BAD_SERVER_PROOF          = 103,
        BNET_AUTH_INVALID_CREDENTIALS       = 104,
        BNET_AUTH_DISCONNECTED              = 105,
        BNET_AUTH_TIMEOUT                   = 106,
        BNET_AUTH_DISCONNECTED_ALT          = 106,
        BNET_AUTH_NO_SC2_GAME_ACCOUNT       = 107,
        BNET_AUTH_INVALID_TOKEN             = 108,
        BNET_AUTH_INVALID_PROGRAM           = 109,
        BNET_AUTH_BAD_VERSION               = 112,
        BNET_AUTH_AUTH_OUTAGE               = 113,
        BNET_AUTH_ALREADY_ONLINE            = 115,
        BNET_AUTH_UNKNOWN_ACCOUNT           = 116,
        BNET_AUTH_TOO_FAST                  = 123,
        BNET_AUTH_USE_GRUNT                 = 124,
        BNET_AUTH_NO_GAME_ACCOUNTS_REGION   = 140,
        BNET_AUTH_ACCOUNT_LOCKED            = 141,
        BNET_AUTH_CANT_RESUME_SESSION       = 142,
        BNET_AUTH_NO_GAME_ACCOUNT           = 201,
        BNET_AUTH_BANNED                    = 202,
        BNET_AUTH_SUSPENDED                 = 203,
        BNET_AUTH_GAME_ACCOUNT_LOCKED       = 204,
        BNET_AUTH_NO_TIME                   = 206,
        BNET_AUTH_EXPIRED                   = 207,
        BNET_AUTH_PARENTAL_CONTROL          = 209,
        BNET_AUTH_TRIAL_EXPIRED             = 210,
        BNET_AUTH_ANTI_INDULGENCE           = 211
    };

    // Failure detail choice discriminator inside S2C Auth::Lgon / Auth::Recn Failure
    enum BnetAuthFailureDetail : uint8
    {
        BNET_AUTH_FAIL_PATCH_REQUIRED   = 0,
        BNET_AUTH_FAIL_ERROR            = 1,
        BNET_AUTH_FAIL_VERSION_CHECK_OK = 2
    };

    // 2010 Auth::Prf module payload opcodes (Password, SelectGameAccount, Thumbprint, Token, Matrix, PIN, Survey)
    enum BnetAuthModuleOpcode : uint8
    {
        BNET_AUTH_MOD_OP_PASSWORD_CHALLENGE     = 0x00,
        BNET_AUTH_MOD_OP_PASSWORD_RESUME        = 0x01,
        BNET_AUTH_MOD_OP_PASSWORD_PROOF         = 0x02,
        BNET_AUTH_MOD_OP_PASSWORD_SERVER_PROOF  = 0x03,
        BNET_AUTH_MOD_OP_SELECT_ACCOUNT_LIST    = 0x10,
        BNET_AUTH_MOD_OP_SELECT_ACCOUNT_CHOICE  = 0x11,
        BNET_AUTH_MOD_OP_THUMBPRINT_CHALLENGE   = 0x20,
        BNET_AUTH_MOD_OP_THUMBPRINT_PROOF       = 0x21,
        BNET_AUTH_MOD_OP_THUMBPRINT_OK          = 0x22,
        BNET_AUTH_MOD_OP_TOKEN_CHALLENGE        = 0x30,
        BNET_AUTH_MOD_OP_TOKEN_RESPONSE         = 0x31,
        BNET_AUTH_MOD_OP_MATRIX_CHALLENGE       = 0x40,
        BNET_AUTH_MOD_OP_MATRIX_RESPONSE        = 0x41,
        BNET_AUTH_MOD_OP_PIN_CHALLENGE          = 0x50,
        BNET_AUTH_MOD_OP_PIN_RESPONSE           = 0x51,
        BNET_AUTH_MOD_OP_SURVEY_SHOW            = 0x60,
        BNET_AUTH_MOD_OP_SURVEY_COMPLETE        = 0x61
    };

    // WoWRealm::RealmInfoFlagsEnum::Enum in 3.3.5a.12340
    enum BnetRealmInfoFlags : uint8
    {
        BNET_REALM_INFO_FLAG_NONE             = 0x00,
        BNET_REALM_INFO_FLAG_VERSION_MISMATCH = 0x01,
        BNET_REALM_INFO_FLAG_OFFLINE          = 0x02
    };

    // Presence field handles (Battlenet::Presence::HandleDef::Enum in 3.3.5a.12340)
    enum BnetPresenceField : uint32
    {
        PRESENCE_FIELD_IDTYPE                = 0x10001,
        PRESENCE_FIELD_ONLINE                = 0x10002,
        PRESENCE_FIELD_ONLINE_TIME           = 0x10003,
        PRESENCE_FIELD_ACCOUNT_NAME          = 0x10004,
        PRESENCE_FIELD_ACCOUNT_ID            = 0x10005,
        PRESENCE_FIELD_ACCOUNT_PROFILE       = 0x10006,
        PRESENCE_FIELD_LAST_ONLINE           = 0x10007,
        PRESENCE_FIELD_NOTE                  = 0x10008,
        PRESENCE_FIELD_FOCUS_TIME            = 0x10009,
        PRESENCE_FIELD_RICH_PRESENCE         = 0x1000A,
        PRESENCE_FIELD_RICH_PRESENCE_TIME    = 0x1000B,
        PRESENCE_FIELD_CUSTOM_MESSAGE        = 0x1000C,
        PRESENCE_FIELD_CUSTOM_MESSAGE_TIME   = 0x1000D,
        PRESENCE_FIELD_TOON_FULL_NAME        = 0x1000E,
        PRESENCE_FIELD_HAS_VOICE             = 0x1000F,
        PRESENCE_FIELD_AFK                   = 0x10010,
        PRESENCE_FIELD_DND                   = 0x10011,
        PRESENCE_FIELD_WOW_REALM             = 0x30001,
        PRESENCE_FIELD_WOW_RACE              = 0x30002,
        PRESENCE_FIELD_WOW_CLASS             = 0x30003,
        PRESENCE_FIELD_WOW_GUILD             = 0x30004,
        PRESENCE_FIELD_WOW_LEVEL             = 0x30005,
        PRESENCE_FIELD_WOW_ZONE              = 0x30006,
        PRESENCE_FIELD_WOW_FACTION           = 0x40001
    };

    // Presence field value type tags (Battlenet::Presence::TypeEnum::Enum & C2S FieldVal tags in 3.3.5a.12340)
    enum BnetPresenceValueType : uint8
    {
        PRESENCE_TYPE_UNKNOWN                = 0,
        PRESENCE_TYPE_U8                     = 1,
        PRESENCE_TYPE_S8                     = 2,
        PRESENCE_TYPE_U16                    = 3,
        PRESENCE_TYPE_S16                    = 4,
        PRESENCE_TYPE_U32                    = 5,
        PRESENCE_TYPE_S32                    = 6,
        PRESENCE_TYPE_U64                    = 7,
        PRESENCE_TYPE_S64                    = 8,
        PRESENCE_TYPE_FLOAT32                = 9,
        PRESENCE_TYPE_FLOAT64                = 10,
        PRESENCE_TYPE_BOOL                   = 11,
        PRESENCE_TYPE_FOURCC                 = 12,
        PRESENCE_TYPE_STRING_LITERAL         = 13,
        PRESENCE_TYPE_STRING_TABLE_ENTRY     = 14,
        PRESENCE_TYPE_IMAGE_TABLE_ENTRY      = 15,
        PRESENCE_TYPE_OPAQUE_DATA            = 16,
        PRESENCE_TYPE_TOON_FULL_NAME         = 17,
        PRESENCE_TYPE_ACCOUNT_NAME           = 18,
        PRESENCE_TYPE_PROFILE_ADDRESS        = 19,
        PRESENCE_TYPE_S2_GAME_INFO           = 20,
        PRESENCE_TYPE_ACCOUNT_INFO           = 21,
        PRESENCE_TYPE_TOON_HANDLE            = 22,
        PRESENCE_TYPE_GAME_ACCOUNT_HANDLE    = 23,
        PRESENCE_TYPE_ACHIEVEMENT            = 24,
        PRESENCE_TYPE_FIELDVAL_S2_MAP_HANDLE = 20, // C2S Presence::FieldVal union tag for S2Map::Handle
        PRESENCE_TYPE_FIELDVAL_S2_GAME_INFO  = 21, // C2S Presence::FieldVal union tag for S2GameInfo
        PRESENCE_TYPE_FIELDVAL_S2_ADVERT     = 22, // C2S Presence::FieldVal union tag for S2GameAdvert
        PRESENCE_TYPE_FIELDVAL_ACCOUNT_INFO  = 23, // C2S Presence::FieldVal union tag for AccountInfo
        PRESENCE_TYPE_FIELDVAL_TOON_HANDLE   = 24, // C2S Presence::FieldVal union tag for Toon::Handle
        PRESENCE_TYPE_FIELDVAL_GAME_ACCOUNT  = 25, // C2S Presence::FieldVal union tag for GameAccount::Handle
        PRESENCE_TYPE_FIELDVAL_ACCOUNT_ID    = 26, // C2S Presence::FieldVal union tag for Account::Id
        PRESENCE_TYPE_FIELDVAL_ACHIEVEMENT   = 27, // C2S Presence::FieldVal union tag for Achievement
        PRESENCE_TYPE_FIELDVAL_MMQ           = 28  // C2S Presence::FieldVal union tag for MatchMakerQueue
    };

    // Friend invitation response choice in C2S Frnd::FrRs (1-bit wire choice: 0=Accept, 1=Decline)
    enum BnetFriendInviteChoice : uint8
    {
        BNET_FRIEND_INVITE_ACCEPT  = 0,
        BNET_FRIEND_INVITE_DECLINE = 1
    };

    // Friend operation result codes in S2C Frnd::FrRe / Frnd::FrFr
    // Verified against Wow.exe 3.3.5a.12340 BattlenetUI::FriendInviteSentCB::Invoke (0x00537D40)
    enum BnetFriendResult : uint16
    {
        BNET_FRIEND_RESULT_OK             = 0,
        BNET_FRIEND_RESULT_FAILED         = 1,
        BNET_FRIEND_RESULT_ALREADY_FRIEND = 0x25C,
        BNET_FRIEND_RESULT_SELF           = 0x269,
        BNET_FRIEND_RESULT_BLOCKED        = 0x26F
    };

    // Support complaint reason codes (Battlenet::Support::ComplaintCode::Enum in 3.3.5a.12340)
    enum BnetComplaintCode : uint8
    {
        BNET_COMPLAINT_SPAM               = 0,
        BNET_COMPLAINT_HARASSMENT         = 1,
        BNET_COMPLAINT_REAL_LIFE_THREAT   = 2,
        BNET_COMPLAINT_INAPPROPRIATE_NAME = 3,
        BNET_COMPLAINT_HACKER             = 4
    };

    // Profile record address types
    enum BnetProfileRecordType : uint32
    {
        BNET_PROFILE_RECORD_ACCOUNT = 1
    };

    // Chat channel types (Battlenet::Chat::ChannelType::Enum in 3.3.5a.12340)
    enum BnetChatChannelType : uint8
    {
        BNET_CHAT_CHANNEL_UNKNOWN = 0,
        BNET_CHAT_CHANNEL_NAMED   = 1,
        BNET_CHAT_CHANNEL_CONVO   = 2,
        BNET_CHAT_CHANNEL_PARTY   = 3
    };

    // Chat membership change operations in S2C Chat::CMem
    enum BnetChatMemberOp : uint8
    {
        BNET_CHAT_MEMBER_OP_LEAVE         = 0,
        BNET_CHAT_MEMBER_OP_JOIN          = 1,
        BNET_CHAT_MEMBER_OP_UPDATE_STATUS = 2
    };

    // Battlenet::Chat::ClientChannelIndex is u3 [0..6] (7 active channel slots)
    constexpr uint8 MAX_BNET_CHAT_CHANNELS = 7;

    // Base offset separating synthetic character presence IDs from account presence IDs
    constexpr uint32 PRESENCE_TOON_ID_BASE = 0x100000u;

    // Chat whisper & conversation error codes in S2C Chat::WUnd / Chat::CJoi / Chat::CIfl
    enum BnetChatWhisperError : uint16
    {
        BNET_CHAT_WHISPER_ERR_OK             = 0,
        BNET_CHAT_WHISPER_ERR_OFFLINE        = 0x13E,
        BNET_CHAT_WHISPER_ERR_BLOCKED        = 0x13F,
        BNET_CHAT_ERR_NOT_IN_CHANNEL         = 0x12C,
        BNET_CHAT_ERR_CHANNEL_FULL           = 0x12D,
        BNET_CHAT_ERR_MAX_CONVOS             = 0x12E,
        BNET_CHAT_ERR_ALREADY_IN_CONVO       = 0x12F,
        BNET_CHAT_ERR_PEER_MAX_CONVOS        = 0x130,
        BNET_CHAT_ERR_INVITE_FAILED          = 0x131,
        BNET_CHAT_ERR_IGNORED                = 0x132,
        BNET_CHAT_ERR_CREATE_FAILED          = 0x140
    };

    // Leave reason codes in S2C Chat::CMem LeaveChannel
    enum BnetChatLeaveReason : uint16
    {
        BNET_CHAT_LEAVE_NORMAL               = 0,
        BNET_CHAT_LEAVE_CONVERTED_TO_WHISPER = 1
    };
}

#endif // AZEROTHCORE_BNET_DEFINES_H
