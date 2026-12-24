def read_snapshot(db):
    # Both queries must reflect the same enrollment and project membership.
    db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
    nodes = db.execute("""
        SELECT id::text AS node_id, (extract(epoch FROM enrolled_at)*1000000)::bigint AS enrolled_unix_us,
               array_remove(array_prepend(tcp_target,tcp_extra),'') AS tcp_endpoints,
               coalesce(peer,'') AS peer, tcp_interval AS interval_seconds,
               tcp_timeout AS timeout_seconds, tcp_failures AS failures
        FROM tcp_nodes ORDER BY id
    """).fetchall()
    rules = db.execute("""
        SELECT node_id::text,source,threshold AS threshold_percent,hold_minutes,revision::text
        FROM enabled_rules() ORDER BY node_id,source
    """).fetchall()
    return nodes, rules
