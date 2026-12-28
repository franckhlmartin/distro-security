-- Add CNA title for CVE pages (schema contract 1.2).
-- Owned and applied exclusively by cmd/distrosecurity.

ALTER TABLE cves ADD COLUMN title TEXT NULL;
