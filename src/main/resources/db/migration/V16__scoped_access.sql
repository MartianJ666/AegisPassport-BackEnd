ALTER TABLE roles ADD COLUMN organization_id BIGINT NULL;
ALTER TABLE roles ADD CONSTRAINT fk_role_scope FOREIGN KEY (organization_id) REFERENCES organizations(id);
-- JDBC tables
CREATE TABLE access_review (
    id VARCHAR(36) PRIMARY KEY, user_id BIGINT NOT NULL, client_id VARCHAR(128) NOT NULL,
    requested_by BIGINT NOT NULL, approved_by BIGINT, hours_valid INT NOT NULL,
    reason VARCHAR(240) NOT NULL, policy_version VARCHAR(64) NOT NULL, status VARCHAR(20) NOT NULL,
    created_ms BIGINT NOT NULL, decided_ms BIGINT, expires_ms BIGINT
);
CREATE INDEX ix_review_status ON access_review(status,created_ms);
CREATE TABLE access_change (
    id VARCHAR(36) PRIMARY KEY, user_id BIGINT NOT NULL, actor_id BIGINT,
    from_org BIGINT, to_org BIGINT, policy_version VARCHAR(64) NOT NULL,
    changes TEXT NOT NULL, created_ms BIGINT NOT NULL
);
CREATE INDEX ix_change_user ON access_change(user_id,created_ms);
