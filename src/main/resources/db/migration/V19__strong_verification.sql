-- JDBC tables
CREATE TABLE user_entities (
    id VARBINARY(160) PRIMARY KEY, name VARCHAR(100) NOT NULL UNIQUE, display_name VARCHAR(160) NOT NULL
);
CREATE TABLE user_credentials (
    credential_id VARBINARY(1400) PRIMARY KEY, user_entity_user_id VARBINARY(160) NOT NULL,
    public_key BLOB NOT NULL, signature_count BIGINT NOT NULL,
    uv_initialized BOOLEAN NOT NULL, backup_eligible BOOLEAN NOT NULL,
    authenticator_transports VARCHAR(240) NOT NULL, public_key_credential_type VARCHAR(40) NOT NULL,
    backup_state BOOLEAN NOT NULL, attestation_object BLOB, attestation_client_data_json BLOB,
    created DATETIME(6) NOT NULL, last_used DATETIME(6), label VARCHAR(100) NOT NULL
);
CREATE INDEX ix_credential_account ON user_credentials(user_entity_user_id);
CREATE TABLE session_proof (
    session_id VARCHAR(64) PRIMARY KEY, user_id BIGINT NOT NULL, verified_ms BIGINT NOT NULL, method VARCHAR(20) NOT NULL
);
CREATE INDEX ix_proof_user ON session_proof(user_id);
CREATE TABLE recovery_code (
    user_id BIGINT NOT NULL, code_hash CHAR(64) NOT NULL, created_ms BIGINT NOT NULL, PRIMARY KEY(user_id,code_hash)
);
CREATE TABLE identity_notice (
    id VARCHAR(36) PRIMARY KEY, user_id BIGINT NOT NULL,
    kind VARCHAR(64) NOT NULL, at_ms BIGINT NOT NULL, delivered BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX ix_notice_user ON identity_notice(user_id,at_ms);
