CREATE TABLE nodes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    name text NOT NULL,
    group_name text NOT NULL DEFAULT '',
    country text NOT NULL DEFAULT '',
    provider text NOT NULL DEFAULT '',
    tcp_target text NOT NULL DEFAULT '',
    token_digest bytea,
    token_expires timestamptz,
    key_digest bytea,
    enrolled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(project_id, name)
);
