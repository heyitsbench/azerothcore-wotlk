-- Help text for Battle.net (Aurora 2010) account management commands.
DELETE FROM `command` WHERE `name` IN ('bnetaccount', 'bnetaccount create', 'bnetaccount delete', 'bnetaccount info', 'bnetaccount link', 'bnetaccount unlink', 'bnetaccount set', 'bnetaccount set password', 'bnetaccount set name', 'bnetaccount set battletag', 'bnetaccount set lock', 'bnetaccount flag', 'bnetaccount flag list', 'bnetaccount flag add', 'bnetaccount flag remove');
INSERT INTO `command` (`name`, `security`, `help`) VALUES
('bnetaccount', 3, 'Syntax: .bnetaccount $subcommand\nType .help bnetaccount $subcommand to see info on a subcommand.'),
('bnetaccount create', 3, 'Syntax: .bnetaccount create $email $password [$fullName]\nCreates a Battle.net (Aurora 2010) account with a Blizzard SRP-6a salt and verifier and optional RealID full name.'),
('bnetaccount delete', 3, 'Syntax: .bnetaccount delete $email\nDeletes a Battle.net account and unlinks its WoW game accounts (the WoW game accounts themselves are preserved).'),
('bnetaccount info', 3, 'Syntax: .bnetaccount info $email\nDisplays details, flags, and linked WoW game accounts for a Battle.net account.'),
('bnetaccount link', 3, 'Syntax: .bnetaccount link $email $wowAccount [$gameAccountName]\nLinks an existing WoW game account (username or ID) to a Battle.net account. Defaults $gameAccountName to the next free WoW1, WoW2, ... label.'),
('bnetaccount unlink', 3, 'Syntax: .bnetaccount unlink $wowAccount\nUnlinks a WoW game account (username or ID) from its Battle.net account.'),
('bnetaccount set', 3, 'Syntax: .bnetaccount set $subcommand\nType .help bnetaccount set $subcommand to see info on a subcommand.'),
('bnetaccount set password', 3, 'Syntax: .bnetaccount set password $email $newPassword [$confirmPassword]\nChanges the password (regenerates salt and SRP-6a verifier) for a Battle.net account.'),
('bnetaccount set name', 3, 'Syntax: .bnetaccount set name $email [$fullName]\nSets or clears the RealID full name for a Battle.net account.'),
('bnetaccount set lock', 3, 'Syntax: .bnetaccount set lock $email <on|off|1|0>\nLocks or unlocks a Battle.net account.'),
('bnetaccount flag', 3, 'Syntax: .bnetaccount flag $subcommand\nType .help bnetaccount flag $subcommand to see info on a subcommand.'),
('bnetaccount flag list', 3, 'Syntax: .bnetaccount flag list [$email]\nLists all available Battle.net account flags, or the flags currently set on $email.'),
('bnetaccount flag add', 3, 'Syntax: .bnetaccount flag add $email $flag\nAdds a Battle.net account flag by full name, short name, or bit index.'),
('bnetaccount flag remove', 3, 'Syntax: .bnetaccount flag remove $email $flag\nRemoves a Battle.net account flag by full name, short name, or bit index.');
