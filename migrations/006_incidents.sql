CREATE TABLE processed_events (
    event_id uuid PRIMARY KEY,
    processed_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION backend.event_processed(event uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$ SELECT EXISTS (SELECT 1 FROM backend.processed_events WHERE event_id=event) $$;
REVOKE ALL ON FUNCTION backend.event_processed(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION backend.event_processed(uuid) TO monitoring;

CREATE TABLE incidents (
    id uuid PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES nodes ON DELETE CASCADE,
    source text NOT NULL CHECK (source IN ('heartbeat','tcp')),
    target text NOT NULL,
    started_at timestamptz NOT NULL,
    detected_at timestamptz NOT NULL,
    ended_at timestamptz,
    resolution text CHECK (resolution IN ('recovered','disabled')),
    CHECK (started_at <= detected_at AND ended_at >= started_at)
);
CREATE UNIQUE INDEX one_active_incident ON incidents(node_id,source) WHERE ended_at IS NULL;
CREATE INDEX incident_history ON incidents(node_id,detected_at DESC);
