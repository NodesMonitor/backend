CREATE TABLE update_devices (
    node_id uuid PRIMARY KEY REFERENCES nodes ON DELETE CASCADE,
    arch text NOT NULL,
    agent text NOT NULL,
    helper text NOT NULL,
    seen_at timestamptz NOT NULL
);
CREATE TABLE update_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid NOT NULL REFERENCES nodes ON DELETE CASCADE,
    component text NOT NULL CHECK(component IN ('agent','helper')),
    version text NOT NULL,
    previous text NOT NULL,
    installed text,
    stage text NOT NULL DEFAULT 'queued',
    reason text NOT NULL DEFAULT '',
    rolled_back boolean NOT NULL DEFAULT false,
    initiator text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    changed_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);
CREATE UNIQUE INDEX update_active ON update_jobs(node_id) WHERE finished_at IS NULL;
CREATE INDEX update_history ON update_jobs(node_id,created_at DESC);
CREATE TABLE update_audit (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    job_id uuid NOT NULL,
    node_id uuid NOT NULL,
    initiator text NOT NULL,
    component text NOT NULL,
    version text NOT NULL,
    stage text NOT NULL,
    reason text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION audit_update() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO backend.update_audit(project_id,job_id,node_id,initiator,component,version,stage,reason)
    SELECT project_id,NEW.id,NEW.node_id,NEW.initiator,NEW.component,NEW.version,NEW.stage,NEW.reason
    FROM backend.nodes WHERE id=NEW.node_id;
    RETURN NEW;
END $$;
CREATE TRIGGER record_update AFTER INSERT OR UPDATE OF stage ON update_jobs
    FOR EACH ROW EXECUTE FUNCTION audit_update();
