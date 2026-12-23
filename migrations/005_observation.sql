CREATE FUNCTION backend.observation_targets()
RETURNS TABLE (node_id uuid, enrolled_at timestamptz, tcp_target text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT id, enrolled_at, tcp_target FROM backend.nodes
$$;
REVOKE ALL ON FUNCTION backend.observation_targets() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION backend.observation_targets() TO monitoring;
