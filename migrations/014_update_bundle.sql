-- Durable continuation for a two-component update. The second job is created
-- in the same transaction that finishes the first successfully.
ALTER TABLE update_jobs ADD COLUMN follow_agent boolean NOT NULL DEFAULT false;
ALTER TABLE update_jobs ADD CONSTRAINT helper_before_agent CHECK (NOT follow_agent OR component='helper');
