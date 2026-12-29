-- JDBC tables
-- A high-water mark survives authorization-server restarts and later client TTL reductions.
CREATE TABLE issued_token_deadline (
    user_id BIGINT NOT NULL PRIMARY KEY,
    expires_ms BIGINT NOT NULL
);
