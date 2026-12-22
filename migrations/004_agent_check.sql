-- Allow the receiver to verify enrolled agents during an API outage.
-- No roles outside Backend receive access to the underlying tables.
CREATE FUNCTION backend.agent_authorized(node uuid, candidate bytea) RETURNS boolean
LANGUAGE sql STABLE STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM backend.nodes
        WHERE id = node AND key_digest = candidate AND enrolled_at IS NOT NULL
    )
$$;
REVOKE ALL ON FUNCTION backend.agent_authorized(uuid, bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA backend TO monitoring;
GRANT EXECUTE ON FUNCTION backend.agent_authorized(uuid, bytea) TO monitoring;
