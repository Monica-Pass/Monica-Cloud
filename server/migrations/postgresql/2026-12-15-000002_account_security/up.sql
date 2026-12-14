-- Email verification, authenticator-app second factor and Argon2id key derivation parameters.
ALTER TABLE users ADD COLUMN email_verified            BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE users ADD COLUMN email_verification_hash    TEXT;
ALTER TABLE users ADD COLUMN email_verification_sent_at TIMESTAMP;
ALTER TABLE users ADD COLUMN totp_secret               TEXT;
ALTER TABLE users ADD COLUMN kdf_memory                INTEGER;
ALTER TABLE users ADD COLUMN kdf_parallelism           INTEGER;
