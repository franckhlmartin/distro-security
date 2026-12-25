-- Add CNA description for CVE pages (schema contract 1.1).
-- Owned and applied exclusively by cmd/distrosecurity.

ALTER TABLE cves ADD COLUMN description TEXT NULL;
