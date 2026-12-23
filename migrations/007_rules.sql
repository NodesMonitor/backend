CREATE TABLE alert_rules (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    source text NOT NULL CHECK (source IN ('cpu','ram','disk')),
    enabled boolean NOT NULL,
    threshold int NOT NULL CHECK (threshold BETWEEN 1 AND 99),
    hold_minutes int NOT NULL CHECK (hold_minutes BETWEEN 0 AND 1440),
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (project_id,source)
);

CREATE FUNCTION backend.enabled_rules()
RETURNS TABLE(node_id uuid, source text, threshold int, hold_minutes int, revision uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT n.id,r.source,r.threshold,r.hold_minutes,r.revision
    FROM backend.nodes n JOIN backend.alert_rules r USING(project_id)
    WHERE r.enabled AND n.enrolled_at IS NOT NULL AND n.key_digest IS NOT NULL
$$;
REVOKE ALL ON FUNCTION backend.enabled_rules() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION backend.enabled_rules() TO monitoring;

ALTER TABLE incidents DROP CONSTRAINT incidents_source_check,
    ADD CONSTRAINT incidents_source_check CHECK(source IN ('heartbeat','tcp','cpu','ram','disk')),
    ADD COLUMN reading double precision,
    ADD COLUMN threshold int,
    ADD COLUMN hold_minutes int;
DROP INDEX one_active_incident;
CREATE UNIQUE INDEX one_active_incident ON incidents(node_id,source,(CASE WHEN source='disk' THEN target ELSE '' END))
    WHERE ended_at IS NULL;
