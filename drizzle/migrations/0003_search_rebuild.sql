-- Custom SQL migration file: indexes every ticket again. The search index now tells words that occur
-- only in internal notes from words that customers may see, and MCP search finds only the latter.
-- Starts an hour later, so that the new version does the work and not the one it replaces.
INSERT INTO `maintenance_tasks` (`id`, `kind`, `organization_id`, `status`, `next_attempt_at`, `created_at`, `updated_at`)
SELECT 'mnt_' || lower(hex(randomblob(16))), 'search', `id`, 'pending', (unixepoch() + 3600) * 1000, unixepoch() * 1000, unixepoch() * 1000
FROM `organizations`;
