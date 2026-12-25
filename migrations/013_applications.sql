CREATE TABLE application_defaults (
 project_id uuid PRIMARY KEY REFERENCES projects ON DELETE CASCADE,
 settings jsonb NOT NULL, cloudflare bytea
);
CREATE TABLE application_devices (
 node_id uuid PRIMARY KEY REFERENCES nodes ON DELETE CASCADE,
 seen_at timestamptz NOT NULL, installed boolean NOT NULL
);
CREATE TABLE application_jobs (
 id uuid PRIMARY KEY, node_id uuid NOT NULL REFERENCES nodes ON DELETE CASCADE,
 initiator text NOT NULL, operation text NOT NULL CHECK(operation IN ('check','install')),
 settings jsonb NOT NULL, protected bytea, stage text NOT NULL DEFAULT 'queued',
 reason text NOT NULL DEFAULT '', progress jsonb NOT NULL DEFAULT '{}',
 created_at timestamptz NOT NULL DEFAULT now(), changed_at timestamptz NOT NULL DEFAULT now(),
 finished_at timestamptz
);
CREATE UNIQUE INDEX application_active ON application_jobs(node_id) WHERE finished_at IS NULL;
CREATE INDEX application_history ON application_jobs(node_id,created_at DESC);
CREATE FUNCTION revoke_applications() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.key_digest IS NULL THEN
  DELETE FROM backend.application_devices WHERE node_id=NEW.id;
  UPDATE backend.application_jobs SET protected=NULL,stage='failed',reason='revoked',changed_at=now(),finished_at=now()
    WHERE node_id=NEW.id AND finished_at IS NULL;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER application_access AFTER UPDATE OF key_digest ON nodes
 FOR EACH ROW EXECUTE FUNCTION revoke_applications();
