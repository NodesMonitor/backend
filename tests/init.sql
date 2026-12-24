\getenv password TEST_PASSWORD
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE ROLE backend LOGIN PASSWORD :'password';
CREATE ROLE monitoring NOLOGIN;
CREATE SCHEMA backend AUTHORIZATION backend;
ALTER ROLE backend SET search_path TO backend;
