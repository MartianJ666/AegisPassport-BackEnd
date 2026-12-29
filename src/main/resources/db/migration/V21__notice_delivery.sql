-- JDBC tables
ALTER TABLE identity_notice ADD COLUMN mail_state VARCHAR(16) NOT NULL DEFAULT 'LOCAL_ONLY';
UPDATE identity_notice SET mail_state='SENT' WHERE delivered=TRUE;
CREATE INDEX ix_notice_delivery ON identity_notice(mail_state,at_ms);
