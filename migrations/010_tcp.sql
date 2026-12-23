ALTER TABLE nodes
    ADD COLUMN tcp_extra text[] NOT NULL DEFAULT '{}' CHECK (cardinality(tcp_extra) <= 4),
    ADD COLUMN tcp_interval int NOT NULL DEFAULT 30 CHECK (tcp_interval IN (30,60,120,300)),
    ADD COLUMN tcp_timeout int NOT NULL DEFAULT 3 CHECK (tcp_timeout BETWEEN 1 AND 3),
    ADD COLUMN tcp_failures int NOT NULL DEFAULT 1 CHECK (tcp_failures BETWEEN 1 AND 5),
    ADD COLUMN tcp_peer inet,
    ADD COLUMN tcp_seen timestamptz;

-- Only the trusted gRPC receiver can associate an address with a current credential.
CREATE FUNCTION backend.observe_peer(node uuid, candidate bytea, address inet)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    UPDATE backend.nodes SET tcp_peer=address, tcp_seen=now()
    WHERE id=node AND key_digest=candidate AND enrolled_at IS NOT NULL
      AND (tcp_peer IS DISTINCT FROM address OR tcp_seen IS NULL OR tcp_seen < now()-interval '5 minutes')
$$;
REVOKE ALL ON FUNCTION backend.observe_peer(uuid,bytea,inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION backend.observe_peer(uuid,bytea,inet) TO monitoring;

CREATE VIEW tcp_nodes AS
SELECT id, enrolled_at, tcp_target, tcp_extra, tcp_interval, tcp_timeout, tcp_failures,
       CASE WHEN enrolled_at IS NOT NULL AND tcp_seen >= enrolled_at
                 AND tcp_seen > now()-interval '24 hours' THEN host(tcp_peer) ELSE '' END AS peer
FROM nodes;

CREATE FUNCTION backend.probe_targets()
RETURNS SETOF backend.tcp_nodes LANGUAGE sql STABLE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$ SELECT * FROM backend.tcp_nodes $$;
REVOKE ALL ON FUNCTION backend.probe_targets() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION backend.probe_targets() TO monitoring;

DROP INDEX one_active_incident;
CREATE UNIQUE INDEX one_active_incident ON incidents(node_id,source,
    (CASE WHEN source IN ('tcp','disk') THEN target ELSE '' END)) WHERE ended_at IS NULL;
