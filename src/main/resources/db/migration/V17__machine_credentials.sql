ALTER TABLE api_keys ADD COLUMN consumer_id VARCHAR(128);
ALTER TABLE api_keys ADD COLUMN service_account BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE api_keys ADD COLUMN subject_id VARCHAR(64);
ALTER TABLE api_keys ADD COLUMN retired_ms BIGINT;
ALTER TABLE api_keys ADD COLUMN successor_id BIGINT;
-- JDBC tables
CREATE TABLE key_request (
    id VARCHAR(36) PRIMARY KEY, owner_id BIGINT NOT NULL, requested_name VARCHAR(100) NOT NULL,
    consumer_id VARCHAR(128) NOT NULL, service_account BOOLEAN NOT NULL, reason VARCHAR(240) NOT NULL,
    expires_ms BIGINT NOT NULL, created_ms BIGINT NOT NULL, approved_by BIGINT, decided_ms BIGINT,
    status VARCHAR(16) NOT NULL
);
CREATE INDEX ix_key_request_owner ON key_request(owner_id,status);
