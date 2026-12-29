-- JDBC tables
-- Five-minute account confirmation, consent, account switch and consent handoff.
-- Only purpose-separated HMAC tags are searched. The payload is authenticated and encrypted.
CREATE TABLE oauth_flow_ticket (
    lookup_tag CHAR(64) PRIMARY KEY,
    purpose VARCHAR(20) NOT NULL,
    expires_ms BIGINT NOT NULL,
    payload MEDIUMBLOB NOT NULL
);
CREATE INDEX ix_oauth_flow_expiry ON oauth_flow_ticket (expires_ms);
-- End JDBC
