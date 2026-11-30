CREATE TABLE IF NOT EXISTS `battlenet_accounts` (
  `id` int unsigned NOT NULL AUTO_INCREMENT COMMENT 'Battle.net account ID',
  `email` varchar(255) NOT NULL,
  `salt` binary(32) NOT NULL COMMENT 'Blizzard 2010 Password.dll SRP-6a salt (32 bytes)',
  `verifier` binary(128) NOT NULL COMMENT 'Blizzard 2010 Password.dll SRP-6a verifier v = 2^x mod N (128 bytes LE)',
  `full_name` varchar(128) NOT NULL DEFAULT '',
  `last_ip` varchar(15) NOT NULL DEFAULT '127.0.0.1',
  `last_login` timestamp NULL DEFAULT NULL,
  `online` tinyint unsigned NOT NULL DEFAULT '0',
  `locked` tinyint unsigned NOT NULL DEFAULT '0',
  `Flags` bigint unsigned NOT NULL DEFAULT '0',
  `joindate` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Battle.net (Aurora 2010) Accounts';

CREATE TABLE IF NOT EXISTS `battlenet_account_links` (
  `bnet_account_id` int unsigned NOT NULL,
  `wow_account_id` int unsigned NOT NULL,
  `game_account_name` varchar(32) NOT NULL DEFAULT 'WoW1',
  PRIMARY KEY (`bnet_account_id`, `wow_account_id`),
  UNIQUE KEY `idx_wow_account_id` (`wow_account_id`),
  CONSTRAINT `fk_bnet_links_bnet` FOREIGN KEY (`bnet_account_id`) REFERENCES `battlenet_accounts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_bnet_links_wow` FOREIGN KEY (`wow_account_id`) REFERENCES `account` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Maps Battle.net accounts to WoW game accounts';

CREATE TABLE IF NOT EXISTS `battlenet_friends` (
  `account_id` int unsigned NOT NULL,
  `friend_account_id` int unsigned NOT NULL,
  `is_realid` tinyint unsigned NOT NULL DEFAULT '1',
  `note` varchar(255) NOT NULL DEFAULT '',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`account_id`, `friend_account_id`),
  CONSTRAINT `fk_bnet_friends_acct` FOREIGN KEY (`account_id`) REFERENCES `battlenet_accounts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_bnet_friends_friend` FOREIGN KEY (`friend_account_id`) REFERENCES `battlenet_accounts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Battle.net RealID friends';

CREATE TABLE IF NOT EXISTS `battlenet_friend_invites` (
  `id` bigint unsigned NOT NULL AUTO_INCREMENT,
  `inviter_account_id` int unsigned NOT NULL,
  `target_account_id` int unsigned NOT NULL,
  `message` varchar(255) NOT NULL DEFAULT '',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_pair` (`inviter_account_id`, `target_account_id`),
  CONSTRAINT `fk_bnet_invites_inviter` FOREIGN KEY (`inviter_account_id`) REFERENCES `battlenet_accounts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_bnet_invites_target` FOREIGN KEY (`target_account_id`) REFERENCES `battlenet_accounts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Pending Battle.net RealID friend invitations';

CREATE TABLE IF NOT EXISTS `battlenet_blocks` (
  `account_id` int unsigned NOT NULL,
  `blocked_account_id` int unsigned NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`account_id`, `blocked_account_id`),
  CONSTRAINT `fk_bnet_blocks_acct` FOREIGN KEY (`account_id`) REFERENCES `battlenet_accounts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_bnet_blocks_target` FOREIGN KEY (`blocked_account_id`) REFERENCES `battlenet_accounts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Battle.net RealID blocked accounts';

CREATE TABLE IF NOT EXISTS `battlenet_reports` (
  `id` bigint unsigned NOT NULL AUTO_INCREMENT,
  `reporter_account_id` int unsigned NOT NULL,
  `target_account_id` int unsigned NOT NULL,
  `reason` varchar(32) NOT NULL DEFAULT 'SPAM',
  `note` varchar(255) NOT NULL DEFAULT '',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_target` (`target_account_id`),
  CONSTRAINT `fk_bnet_reports_reporter` FOREIGN KEY (`reporter_account_id`) REFERENCES `battlenet_accounts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Battle.net player and invite reports';

DELETE FROM `rbac_permissions` WHERE `id` BETWEEN 947 AND 958;
INSERT INTO `rbac_permissions` (`id`, `name`) VALUES
(947, 'Command: bnetaccount create'),
(948, 'Command: bnetaccount delete'),
(949, 'Command: bnetaccount info'),
(950, 'Command: bnetaccount link'),
(951, 'Command: bnetaccount unlink'),
(952, 'Command: bnetaccount set password'),
(953, 'Command: bnetaccount set name'),
(954, 'Command: bnetaccount set lock'),
(955, 'Command: bnetaccount flag list'),
(956, 'Command: bnetaccount flag add'),
(957, 'Command: bnetaccount flag remove');

DELETE FROM `rbac_linked_permissions` WHERE `id` = 196 AND `linkedId` BETWEEN 947 AND 958;
INSERT INTO `rbac_linked_permissions` (`id`, `linkedId`) VALUES
(196, 947),
(196, 948),
(196, 949),
(196, 950),
(196, 951),
(196, 952),
(196, 953),
(196, 954),
(196, 955),
(196, 956),
(196, 957);
