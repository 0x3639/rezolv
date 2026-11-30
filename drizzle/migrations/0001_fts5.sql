-- Custom SQL migration file: FTS5 virtual table for fail-closed encrypted/blind-token ticket search
CREATE VIRTUAL TABLE `ticket_search_fts` USING fts5(
	`organization_id` UNINDEXED,
	`ticket_id` UNINDEXED,
	`content`,
	tokenize='unicode61 remove_diacritics 2'
);
