ALTER TABLE users ADD COLUMN access_version BIGINT NOT NULL DEFAULT 0;
-- JDBC tables
CREATE TABLE lifecycle_change (
    id VARCHAR(36) PRIMARY KEY, user_id BIGINT NOT NULL, actor_id BIGINT,
    revision BIGINT NOT NULL, action_name VARCHAR(24) NOT NULL,
    created_ms BIGINT NOT NULL, UNIQUE(user_id,revision)
);
CREATE INDEX ix_lifecycle_time ON lifecycle_change(created_ms);
CREATE TABLE app_receipt (
    task_id VARCHAR(36) PRIMARY KEY, change_id VARCHAR(36) NOT NULL,
    user_id BIGINT NOT NULL, revision BIGINT NOT NULL, app VARCHAR(40) NOT NULL,
    operation VARCHAR(24) NOT NULL, state VARCHAR(20) NOT NULL, attempts INT NOT NULL,
    next_ms BIGINT NOT NULL, created_ms BIGINT NOT NULL, lease VARCHAR(36),
    confirmed_ms BIGINT, confirmed_by BIGINT, detail VARCHAR(240), wait_until_ms BIGINT,
    UNIQUE(change_id,app,operation),
    CONSTRAINT fk_receipt_change FOREIGN KEY (change_id) REFERENCES lifecycle_change(id)
);
CREATE INDEX ix_receipt_work ON app_receipt(state,next_ms);
CREATE INDEX ix_receipt_account ON app_receipt(user_id,app,revision);
CREATE TABLE delivery_attempt (
    id VARCHAR(36) PRIMARY KEY, task_id VARCHAR(36) NOT NULL,
    state VARCHAR(20) NOT NULL, at_ms BIGINT NOT NULL, detail VARCHAR(240), actor_id BIGINT
);
CREATE INDEX ix_delivery_attempt ON delivery_attempt(task_id,at_ms);
