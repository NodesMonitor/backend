CREATE TABLE node_groups (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    name text NOT NULL CHECK (name <> ''),
    UNIQUE (project_id, name)
);

INSERT INTO node_groups (project_id, name)
SELECT DISTINCT project_id, group_name FROM nodes WHERE group_name <> '';

ALTER TABLE nodes ALTER COLUMN group_name DROP NOT NULL,
                  ALTER COLUMN group_name DROP DEFAULT,
                  ADD COLUMN ip inet;
UPDATE nodes SET group_name=NULL WHERE group_name='';
ALTER TABLE nodes ADD CONSTRAINT nodes_group_fk
    FOREIGN KEY (project_id, group_name) REFERENCES node_groups(project_id, name)
    ON UPDATE CASCADE ON DELETE SET NULL (group_name);

CREATE TABLE pins (
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    node_id uuid NOT NULL REFERENCES nodes ON DELETE CASCADE,
    PRIMARY KEY (user_id, node_id)
);
