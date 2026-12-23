CREATE TABLE telegram_channels (
    project_id uuid PRIMARY KEY REFERENCES projects ON DELETE CASCADE,
    chat_id text NOT NULL,
    secret bytea NOT NULL,
    enabled boolean NOT NULL,
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    tested_at timestamptz
);

CREATE TABLE deliveries (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    revision uuid NOT NULL,
    event_id uuid UNIQUE,
    kind text NOT NULL CHECK(kind IN ('test','open','recovered','disabled')),
    message text NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','sent','failed','cancelled')),
    attempts int NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    next_at timestamptz DEFAULT now(),
    sent_at timestamptz,
    error text
);
CREATE INDEX delivery_queue ON deliveries(project_id,id) WHERE state='pending';
CREATE INDEX delivery_history ON deliveries(project_id,id DESC);
