-- JDBC tables
-- All bearer material and identity/request details are inside AES-GCM ciphertext.
-- 'tag' columns contain key-separated HMAC-SHA-256 hex digests for exact lookups.
CREATE TABLE oauth_grant_key (
    slot_id INTEGER PRIMARY KEY,
    key_tag CHAR(64) NOT NULL
);

CREATE TABLE oauth_grant (
    grant_id VARCHAR(64) PRIMARY KEY,
    revision BIGINT NOT NULL,
    registered_id BIGINT NOT NULL,
    user_id BIGINT,
    principal_tag CHAR(64),
    device_tag CHAR(64),
    state_tag CHAR(64) UNIQUE,
    code_tag CHAR(64) UNIQUE,
    access_tag CHAR(64) UNIQUE,
    refresh_tag CHAR(64) UNIQUE,
    id_tag CHAR(64) UNIQUE,
    expires_ms BIGINT NOT NULL,
    payload MEDIUMBLOB NOT NULL
);
CREATE INDEX ix_oauth_grant_subject ON oauth_grant (principal_tag, registered_id);
CREATE INDEX ix_oauth_grant_device ON oauth_grant (device_tag);
CREATE INDEX ix_oauth_grant_expiry ON oauth_grant (expires_ms);

-- A consumed refresh credential can only identify its still-living family.
CREATE TABLE oauth_grant_used (
    refresh_tag CHAR(64) PRIMARY KEY,
    grant_id VARCHAR(64) NOT NULL,
    expires_ms BIGINT NOT NULL,
    CONSTRAINT fk_oauth_used_grant FOREIGN KEY (grant_id) REFERENCES oauth_grant(grant_id) ON DELETE CASCADE
);
CREATE INDEX ix_oauth_grant_used_expiry ON oauth_grant_used (expires_ms);

-- No usernames, session IDs, request values, tokens or client secrets in audit rows.
CREATE TABLE oauth_grant_event (
    event_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    grant_id VARCHAR(64) NOT NULL,
    revision BIGINT NOT NULL,
    registered_id BIGINT NOT NULL,
    user_id BIGINT,
    action_name VARCHAR(32) NOT NULL,
    occurred_ms BIGINT NOT NULL
);
CREATE INDEX ix_oauth_grant_event_grant ON oauth_grant_event (grant_id, event_id);
CREATE INDEX ix_oauth_grant_event_user ON oauth_grant_event (user_id, occurred_ms);
CREATE INDEX ix_oauth_grant_event_time ON oauth_grant_event (occurred_ms);
-- End JDBC
