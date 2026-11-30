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

#include "BnetDefines.h"
#include "BnetSRP6.h"
#include "Chat.h"
#include "CommandScript.h"
#include "DatabaseEnv.h"
#include "RBAC.h"
#include "StringConvert.h"
#include "StringFormat.h"
#include "Util.h"
#include <array>
#include <set>
#include <string>
#include <string_view>

using namespace Acore::ChatCommands;

struct BnetAccountFlagName
{
    char const* full;
    char const* shortName;
};

static constexpr std::array<BnetAccountFlagName, BattleNet::MAX_BNET_ACCOUNT_FLAG> bnetAccountFlagNames =
{{
    { "BNET_ACCOUNT_FLAG_INCOMPLETE",                           "INCOMPLETE" },
    { "BNET_ACCOUNT_FLAG_MAIL_VERIFIED",                        "MAIL_VERIFIED" },
    { "BNET_ACCOUNT_FLAG_EMPLOYEE",                             "EMPLOYEE" },
    { "BNET_ACCOUNT_FLAG_ADMIN",                                "ADMIN" },
    { "BNET_ACCOUNT_FLAG_SUPPORT_EMPLOYEE",                     "SUPPORT_EMPLOYEE" },
    { "BNET_ACCOUNT_FLAG_NEWSLETTER",                           "NEWSLETTER" },
    { "BNET_ACCOUNT_FLAG_PARENT_AGREEMENT_KR",                  "PARENT_AGREEMENT_KR" },
    { "BNET_ACCOUNT_FLAG_INSIDER_SMS_KR",                       "INSIDER_SMS_KR" },
    { "BNET_ACCOUNT_FLAG_CANCELLED_KR",                         "CANCELLED_KR" },
    { "BNET_ACCOUNT_FLAG_BETA_SIGN_UP",                         "BETA_SIGN_UP" },
    { "BNET_ACCOUNT_FLAG_PURCHASE_BAN",                         "PURCHASE_BAN" },
    { "BNET_ACCOUNT_FLAG_LEGAL_ACCEPT",                         "LEGAL_ACCEPT" },
    { "BNET_ACCOUNT_FLAG_PRESS",                                "PRESS" },
    { "BNET_ACCOUNT_FLAG_ONE_TIME_EVENT",                       "ONE_TIME_EVENT" },
    { "BNET_ACCOUNT_FLAG_TRIAL_INCOMPLETE",                     "TRIAL_INCOMPLETE" },
    { "BNET_ACCOUNT_FLAG_MARKETING_EMAIL",                      "MARKETING_EMAIL" },
    { "BNET_ACCOUNT_FLAG_KR_AGE_NOT_VERIFIED",                  "KR_AGE_NOT_VERIFIED" },
    { "BNET_ACCOUNT_FLAG_SEC_LOCK_MUST_RELEASE",                "SEC_LOCK_MUST_RELEASE" },
    { "BNET_ACCOUNT_FLAG_SEC_LOCKED",                           "SEC_LOCKED" },
    { "BNET_ACCOUNT_FLAG_RID_DISABLED",                         "RID_DISABLED" },
    { "BNET_ACCOUNT_FLAG_DONT_SHOW_TO_DIRECT_FRIEND",           "DONT_SHOW_TO_DIRECT_FRIEND" },
    { "BNET_ACCOUNT_FLAG_PARENTAL_CONTROL",                     "PARENTAL_CONTROL" },
    { "BNET_ACCOUNT_FLAG_PARENT_AGREE_14_KR",                   "PARENT_AGREE_14_KR" },
    { "BNET_ACCOUNT_FLAG_PLAY_SUMMARY_EMAIL",                   "PLAY_SUMMARY_EMAIL" },
    { "BNET_ACCOUNT_FLAG_PRIV_NETWORK_RQD",                     "PRIV_NETWORK_RQD" },
    { "BNET_ACCOUNT_FLAG_PRIMARY_RID_INVITE_REQUIRES_EMPLOYEE", "PRIMARY_RID_INVITE_REQUIRES_EMPLOYEE" }
}};

static std::string TrimWhitespace(std::string_view input)
{
    std::size_t first = input.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos)
        return {};

    std::size_t last = input.find_last_not_of(" \t\r\n");
    return std::string(input.substr(first, last - first + 1));
}

static Optional<uint8> ParseBnetAccountFlagBit(std::string_view input)
{
    if (Optional<uint8> bit = Acore::StringTo<uint8>(input))
    {
        if (*bit < BattleNet::MAX_BNET_ACCOUNT_FLAG)
            return *bit;

        return std::nullopt;
    }

    for (uint8 i = 0; i < BattleNet::MAX_BNET_ACCOUNT_FLAG; ++i)
        if (StringEqualI(input, bnetAccountFlagNames[i].full) || StringEqualI(input, bnetAccountFlagNames[i].shortName))
            return i;

    return std::nullopt;
}

static Optional<bool> ParseBoolToken(std::string_view input)
{
    if (StringEqualI(input, "1") || StringEqualI(input, "on") || StringEqualI(input, "true") || StringEqualI(input, "yes"))
        return true;

    if (StringEqualI(input, "0") || StringEqualI(input, "off") || StringEqualI(input, "false") || StringEqualI(input, "no"))
        return false;

    return std::nullopt;
}

class bnetaccount_commandscript : public CommandScript
{
public:
    bnetaccount_commandscript() : CommandScript("bnetaccount_commandscript") { }

    ChatCommandTable GetCommands() const override
    {
        static ChatCommandTable bnetAccountSetCommandTable =
        {
            { "password",   HandleBnetAccountSetPasswordCommand,  rbac::RBAC_PERM_COMMAND_BNETACCOUNT_SET_PASSWORD,  Console::Yes },
            { "name",       HandleBnetAccountSetNameCommand,      rbac::RBAC_PERM_COMMAND_BNETACCOUNT_SET_NAME,      Console::Yes },
            { "lock",       HandleBnetAccountSetLockCommand,      rbac::RBAC_PERM_COMMAND_BNETACCOUNT_SET_LOCK,      Console::Yes }
        };

        static ChatCommandTable bnetAccountFlagCommandTable =
        {
            { "list",       HandleBnetAccountFlagListCommand,     rbac::RBAC_PERM_COMMAND_BNETACCOUNT_FLAG_LIST,     Console::Yes },
            { "add",        HandleBnetAccountFlagAddCommand,      rbac::RBAC_PERM_COMMAND_BNETACCOUNT_FLAG_ADD,      Console::Yes },
            { "remove",     HandleBnetAccountFlagRemoveCommand,   rbac::RBAC_PERM_COMMAND_BNETACCOUNT_FLAG_REMOVE,   Console::Yes }
        };

        static ChatCommandTable bnetAccountCommandTable =
        {
            { "create",     HandleBnetAccountCreateCommand,       rbac::RBAC_PERM_COMMAND_BNETACCOUNT_CREATE,        Console::Yes },
            { "delete",     HandleBnetAccountDeleteCommand,       rbac::RBAC_PERM_COMMAND_BNETACCOUNT_DELETE,        Console::Yes },
            { "info",       HandleBnetAccountInfoCommand,         rbac::RBAC_PERM_COMMAND_BNETACCOUNT_INFO,          Console::Yes },
            { "link",       HandleBnetAccountLinkCommand,         rbac::RBAC_PERM_COMMAND_BNETACCOUNT_LINK,          Console::Yes },
            { "unlink",     HandleBnetAccountUnlinkCommand,       rbac::RBAC_PERM_COMMAND_BNETACCOUNT_UNLINK,        Console::Yes },
            { "set",        bnetAccountSetCommandTable                                                                            },
            { "flag",       bnetAccountFlagCommandTable                                                                           }
        };

        static ChatCommandTable commandTable =
        {
            { "bnetaccount", bnetAccountCommandTable }
        };

        return commandTable;
    }

    static bool HandleBnetAccountCreateCommand(ChatHandler* handler, std::string email, std::string password, Optional<Tail> fullName)
    {
        if (email.find('@') == std::string::npos)
        {
            handler->SendErrorMessage("Battle.net account email '{}' must contain '@'.", email);
            return false;
        }

        if (email.size() > 255)
        {
            handler->SendErrorMessage("Battle.net account email cannot exceed 255 characters.");
            return false;
        }

        if (password.empty() || password.size() > 64)
        {
            handler->SendErrorMessage("Password must be between 1 and 64 characters.");
            return false;
        }

        std::string trimmedName = fullName ? TrimWhitespace(*fullName) : std::string();
        if (trimmedName.size() > 128)
        {
            handler->SendErrorMessage("Full name cannot exceed 128 characters.");
            return false;
        }

        LoginDatabasePreparedStatement* checkStmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
        checkStmt->SetData(0, email);
        if (LoginDatabase.Query(checkStmt))
        {
            handler->SendErrorMessage("Battle.net account '{}' already exists.", email);
            return false;
        }

        auto [salt, verifier] = BattleNet::MakeRegistrationData(email, password);

        LoginDatabasePreparedStatement* insStmt = LoginDatabase.GetPreparedStatement(LOGIN_INS_BNET_ACCOUNT);
        insStmt->SetData(0, email);
        insStmt->SetData(1, salt);
        insStmt->SetData(2, verifier);
        insStmt->SetData(3, trimmedName);
        LoginDatabase.DirectExecute(insStmt);

        uint32 createdId = 0;
        LoginDatabasePreparedStatement* idStmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
        idStmt->SetData(0, email);
        if (PreparedQueryResult idResult = LoginDatabase.Query(idStmt))
            createdId = idResult->Fetch()[0].Get<uint32>();

        if (!trimmedName.empty())
            handler->PSendSysMessage("Battle.net account '{}' (ID: {}, Name: '{}') created.", email, createdId, trimmedName);
        else
            handler->PSendSysMessage("Battle.net account '{}' (ID: {}) created.", email, createdId);

        handler->PSendSysMessage("Use '.bnetaccount link {} <wowAccount> [gameAccountName]' to link a WoW game account.", email);
        return true;
    }

    static bool HandleBnetAccountDeleteCommand(ChatHandler* handler, std::string email)
    {
        LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
        stmt->SetData(0, email);
        PreparedQueryResult result = LoginDatabase.Query(stmt);
        if (!result)
        {
            handler->SendErrorMessage("Battle.net account '{}' does not exist.", email);
            return false;
        }

        Field* fields = result->Fetch();
        uint32 bnetId = fields[0].Get<uint32>();
        std::string storedEmail = fields[1].Get<std::string>();

        LoginDatabasePreparedStatement* delStmt = LoginDatabase.GetPreparedStatement(LOGIN_DEL_BNET_ACCOUNT);
        delStmt->SetData(0, bnetId);
        LoginDatabase.DirectExecute(delStmt);

        handler->PSendSysMessage("Battle.net account '{}' (ID: {}) deleted (linked WoW accounts were unlinked, not deleted).", storedEmail, bnetId);
        return true;
    }

    static bool HandleBnetAccountInfoCommand(ChatHandler* handler, std::string email)
    {
        LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_INFO);
        stmt->SetData(0, email);
        PreparedQueryResult result = LoginDatabase.Query(stmt);
        if (!result)
        {
            handler->SendErrorMessage("Battle.net account '{}' does not exist.", email);
            return false;
        }

        Field* fields = result->Fetch();
        uint32 bnetId = fields[0].Get<uint32>();
        std::string storedEmail = fields[1].Get<std::string>();
        std::string fullName = fields[2].Get<std::string>();
        std::string lastIp = fields[3].Get<std::string>();
        std::string lastLogin = fields[4].Get<std::string>();
        bool online = fields[5].Get<uint8>() != 0;
        bool locked = fields[6].Get<uint8>() != 0;
        uint64 flags = fields[7].Get<uint64>();
        std::string joinDate = fields[8].Get<std::string>();

        handler->PSendSysMessage("Battle.net Account: {} (ID: {})", storedEmail, bnetId);
        handler->PSendSysMessage("  Full Name: {}", fullName.empty() ? "<not set>" : fullName);
        handler->PSendSysMessage("  Status: {} | Locked: {}", online ? "Online" : "Offline", locked ? "Yes" : "No");
        handler->PSendSysMessage("  Join Date: {} | Last Login: {} | Last IP: {}", joinDate, lastLogin, lastIp);
        handler->PSendSysMessage("  Flags: 0x{:08X}", flags);

        if (flags != 0)
        {
            for (uint8 i = 0; i < BattleNet::MAX_BNET_ACCOUNT_FLAG; ++i)
                if (flags & (uint64(1) << i))
                    handler->PSendSysMessage("    - {} (bit {})", bnetAccountFlagNames[i].full, uint32(i));
        }

        LoginDatabasePreparedStatement* linkStmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_GAME_LINKS);
        linkStmt->SetData(0, bnetId);
        PreparedQueryResult linkResult = LoginDatabase.Query(linkStmt);
        if (!linkResult)
        {
            handler->PSendSysMessage("  Linked WoW Accounts: None");
            return true;
        }

        handler->PSendSysMessage("  Linked WoW Accounts ({}):", uint32(linkResult->GetRowCount()));
        do
        {
            Field* linkFields = linkResult->Fetch();
            uint32 wowAccountId = linkFields[0].Get<uint32>();
            std::string gameAccountName = linkFields[1].Get<std::string>();
            std::string wowUsername = linkFields[2].Get<std::string>();
            uint8 expansion = linkFields[3].Get<uint8>();
            uint8 wowLocked = linkFields[5].Get<uint8>();

            handler->PSendSysMessage("    - {} -> WoW '{}' (ID: {}, Expansion: {}, Locked: {})",
                gameAccountName, wowUsername, wowAccountId, uint32(expansion), wowLocked ? "Yes" : "No");
        }
        while (linkResult->NextRow());

        return true;
    }

    static bool HandleBnetAccountLinkCommand(ChatHandler* handler, std::string email, AccountIdentifier wowAccount, Optional<std::string> gameAccountName)
    {
        LoginDatabasePreparedStatement* bnetStmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
        bnetStmt->SetData(0, email);
        PreparedQueryResult bnetResult = LoginDatabase.Query(bnetStmt);
        if (!bnetResult)
        {
            handler->SendErrorMessage("Battle.net account '{}' does not exist.", email);
            return false;
        }

        Field* bnetFields = bnetResult->Fetch();
        uint32 bnetId = bnetFields[0].Get<uint32>();
        std::string storedEmail = bnetFields[1].Get<std::string>();

        uint32 wowAccountId = wowAccount.GetID();
        std::string wowUsername = wowAccount.GetName();

        LoginDatabasePreparedStatement* existStmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_LINK_BY_WOW_ID);
        existStmt->SetData(0, wowAccountId);
        if (PreparedQueryResult existResult = LoginDatabase.Query(existStmt))
        {
            Field* existFields = existResult->Fetch();
            std::string linkedGameName = existFields[1].Get<std::string>();
            std::string linkedEmail = existFields[2].Get<std::string>();
            handler->SendErrorMessage("WoW account '{}' (ID: {}) is already linked to Battle.net account '{}' as '{}'. Unlink it first.",
                wowUsername, wowAccountId, linkedEmail, linkedGameName);
            return false;
        }

        std::string resolvedGameName;
        if (gameAccountName)
        {
            resolvedGameName = *gameAccountName;
            if (resolvedGameName.empty() || resolvedGameName.size() > 32)
            {
                handler->SendErrorMessage("Game account name must be between 1 and 32 characters.");
                return false;
            }
        }
        else
        {
            std::set<std::string> usedNames;
            LoginDatabasePreparedStatement* linksStmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_GAME_LINKS);
            linksStmt->SetData(0, bnetId);
            if (PreparedQueryResult linksResult = LoginDatabase.Query(linksStmt))
            {
                do
                {
                    usedNames.insert(linksResult->Fetch()[1].Get<std::string>());
                }
                while (linksResult->NextRow());
            }

            uint32 index = 1;
            do
            {
                resolvedGameName = Acore::StringFormat("WoW{}", index);
                ++index;
            }
            while (usedNames.count(resolvedGameName) != 0);
        }

        LoginDatabasePreparedStatement* insStmt = LoginDatabase.GetPreparedStatement(LOGIN_INS_BNET_ACCOUNT_LINK);
        insStmt->SetData(0, bnetId);
        insStmt->SetData(1, wowAccountId);
        insStmt->SetData(2, resolvedGameName);
        LoginDatabase.DirectExecute(insStmt);

        handler->PSendSysMessage("Linked WoW account '{}' (ID: {}) to Battle.net account '{}' (ID: {}) as '{}'.",
            wowUsername, wowAccountId, storedEmail, bnetId, resolvedGameName);
        return true;
    }

    static bool HandleBnetAccountUnlinkCommand(ChatHandler* handler, AccountIdentifier wowAccount)
    {
        uint32 wowAccountId = wowAccount.GetID();
        std::string wowUsername = wowAccount.GetName();

        LoginDatabasePreparedStatement* checkStmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_LINK_BY_WOW_ID);
        checkStmt->SetData(0, wowAccountId);
        PreparedQueryResult result = LoginDatabase.Query(checkStmt);
        if (!result)
        {
            handler->SendErrorMessage("WoW account '{}' (ID: {}) is not linked to any Battle.net account.", wowUsername, wowAccountId);
            return false;
        }

        Field* fields = result->Fetch();
        std::string gameAccountName = fields[1].Get<std::string>();
        std::string bnetEmail = fields[2].Get<std::string>();

        LoginDatabasePreparedStatement* delStmt = LoginDatabase.GetPreparedStatement(LOGIN_DEL_BNET_ACCOUNT_LINK);
        delStmt->SetData(0, wowAccountId);
        LoginDatabase.DirectExecute(delStmt);

        handler->PSendSysMessage("Unlinked WoW account '{}' (ID: {}, '{}') from Battle.net account '{}'.",
            wowUsername, wowAccountId, gameAccountName, bnetEmail);
        return true;
    }

    static bool HandleBnetAccountSetPasswordCommand(ChatHandler* handler, std::string email, std::string newPassword, Optional<std::string> confirmPassword)
    {
        if (newPassword.empty() || newPassword.size() > 64)
        {
            handler->SendErrorMessage("Password must be between 1 and 64 characters.");
            return false;
        }

        if (confirmPassword && newPassword != *confirmPassword)
        {
            handler->SendErrorMessage("Passwords do not match.");
            return false;
        }

        LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
        stmt->SetData(0, email);
        PreparedQueryResult result = LoginDatabase.Query(stmt);
        if (!result)
        {
            handler->SendErrorMessage("Battle.net account '{}' does not exist.", email);
            return false;
        }

        Field* fields = result->Fetch();
        uint32 bnetId = fields[0].Get<uint32>();
        std::string storedEmail = fields[1].Get<std::string>();

        auto [salt, verifier] = BattleNet::MakeRegistrationData(storedEmail, newPassword);

        LoginDatabasePreparedStatement* updStmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_ACCOUNT_PASSWORD);
        updStmt->SetData(0, salt);
        updStmt->SetData(1, verifier);
        updStmt->SetData(2, bnetId);
        LoginDatabase.DirectExecute(updStmt);

        handler->PSendSysMessage("Password updated for Battle.net account '{}' (ID: {}).", storedEmail, bnetId);
        return true;
    }

    static bool HandleBnetAccountSetNameCommand(ChatHandler* handler, std::string email, Optional<Tail> fullName)
    {
        std::string trimmedName = fullName ? TrimWhitespace(*fullName) : std::string();
        if (trimmedName.size() > 128)
        {
            handler->SendErrorMessage("Full name cannot exceed 128 characters.");
            return false;
        }

        LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
        stmt->SetData(0, email);
        PreparedQueryResult result = LoginDatabase.Query(stmt);
        if (!result)
        {
            handler->SendErrorMessage("Battle.net account '{}' does not exist.", email);
            return false;
        }

        Field* fields = result->Fetch();
        uint32 bnetId = fields[0].Get<uint32>();
        std::string storedEmail = fields[1].Get<std::string>();

        LoginDatabasePreparedStatement* updStmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_ACCOUNT_FULLNAME);
        updStmt->SetData(0, trimmedName);
        updStmt->SetData(1, bnetId);
        LoginDatabase.DirectExecute(updStmt);

        if (trimmedName.empty())
            handler->PSendSysMessage("Cleared full name for Battle.net account '{}' (ID: {}).", storedEmail, bnetId);
        else
            handler->PSendSysMessage("Set full name for Battle.net account '{}' (ID: {}) to '{}'.", storedEmail, bnetId, trimmedName);

        return true;
    }

    static bool HandleBnetAccountSetLockCommand(ChatHandler* handler, std::string email, std::string_view lockArg)
    {
        Optional<bool> lockVal = ParseBoolToken(lockArg);
        if (!lockVal)
        {
            handler->SendErrorMessage("Invalid lock value '{}'. Expected on/off, 1/0, true/false, or yes/no.", lockArg);
            return false;
        }

        LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
        stmt->SetData(0, email);
        PreparedQueryResult result = LoginDatabase.Query(stmt);
        if (!result)
        {
            handler->SendErrorMessage("Battle.net account '{}' does not exist.", email);
            return false;
        }

        Field* fields = result->Fetch();
        uint32 bnetId = fields[0].Get<uint32>();
        std::string storedEmail = fields[1].Get<std::string>();

        LoginDatabasePreparedStatement* updStmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_ACCOUNT_LOCK);
        updStmt->SetData(0, uint8(*lockVal ? 1 : 0));
        updStmt->SetData(1, bnetId);
        LoginDatabase.DirectExecute(updStmt);

        handler->PSendSysMessage("Battle.net account '{}' (ID: {}) is now {}.", storedEmail, bnetId, *lockVal ? "locked" : "unlocked");
        return true;
    }

    static bool HandleBnetAccountFlagListCommand(ChatHandler* handler, Optional<std::string> email)
    {
        if (!email)
        {
            handler->PSendSysMessage("Available Battle.net account flags ({}):", uint32(BattleNet::MAX_BNET_ACCOUNT_FLAG));
            for (uint8 i = 0; i < BattleNet::MAX_BNET_ACCOUNT_FLAG; ++i)
                handler->PSendSysMessage("  [{:2}] 0x{:08X} {} ({})",
                    uint32(i), uint64(1) << i, bnetAccountFlagNames[i].full, bnetAccountFlagNames[i].shortName);

            return true;
        }

        LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
        stmt->SetData(0, *email);
        PreparedQueryResult result = LoginDatabase.Query(stmt);
        if (!result)
        {
            handler->SendErrorMessage("Battle.net account '{}' does not exist.", *email);
            return false;
        }

        Field* fields = result->Fetch();
        uint32 bnetId = fields[0].Get<uint32>();
        std::string storedEmail = fields[1].Get<std::string>();
        uint64 flags = fields[6].Get<uint64>();

        if (flags == 0)
        {
            handler->PSendSysMessage("Battle.net account '{}' (ID: {}) has no flags set.", storedEmail, bnetId);
            return true;
        }

        handler->PSendSysMessage("Flags for Battle.net account '{}' (ID: {}, mask: 0x{:08X}):", storedEmail, bnetId, flags);
        for (uint8 i = 0; i < BattleNet::MAX_BNET_ACCOUNT_FLAG; ++i)
            if (flags & (uint64(1) << i))
                handler->PSendSysMessage("  - {} (bit {})", bnetAccountFlagNames[i].full, uint32(i));

        return true;
    }

    static bool ChangeBnetAccountFlag(ChatHandler* handler, std::string const& email, std::string_view flagArg, bool add)
    {
        Optional<uint8> bit = ParseBnetAccountFlagBit(flagArg);
        if (!bit)
        {
            handler->SendErrorMessage("Unknown Battle.net account flag '{}'. Use '.bnetaccount flag list' to view valid flags.", flagArg);
            return false;
        }

        LoginDatabasePreparedStatement* stmt = LoginDatabase.GetPreparedStatement(LOGIN_SEL_BNET_ACCOUNT_BY_EMAIL);
        stmt->SetData(0, email);
        PreparedQueryResult result = LoginDatabase.Query(stmt);
        if (!result)
        {
            handler->SendErrorMessage("Battle.net account '{}' does not exist.", email);
            return false;
        }

        Field* fields = result->Fetch();
        uint32 bnetId = fields[0].Get<uint32>();
        std::string storedEmail = fields[1].Get<std::string>();
        uint64 flags = fields[6].Get<uint64>();

        uint64 mask = uint64(1) << *bit;
        if (add)
            flags |= mask;
        else
            flags &= ~mask;

        LoginDatabasePreparedStatement* updStmt = LoginDatabase.GetPreparedStatement(LOGIN_UPD_BNET_ACCOUNT_FLAGS);
        updStmt->SetData(0, flags);
        updStmt->SetData(1, bnetId);
        LoginDatabase.DirectExecute(updStmt);

        handler->PSendSysMessage("{} flag {} on Battle.net account '{}' (ID: {}, mask: 0x{:08X}).",
            add ? "Added" : "Removed", bnetAccountFlagNames[*bit].full, storedEmail, bnetId, flags);
        return true;
    }

    static bool HandleBnetAccountFlagAddCommand(ChatHandler* handler, std::string email, std::string_view flagArg)
    {
        return ChangeBnetAccountFlag(handler, email, flagArg, true);
    }

    static bool HandleBnetAccountFlagRemoveCommand(ChatHandler* handler, std::string email, std::string_view flagArg)
    {
        return ChangeBnetAccountFlag(handler, email, flagArg, false);
    }
};

void AddSC_bnetaccount_commandscript()
{
    new bnetaccount_commandscript();
}
