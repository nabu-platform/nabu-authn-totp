CREATE TABLE subject_totp_setups (
	id uuid PRIMARY KEY,
	created_at timestamptz NOT NULL,
	subject_id uuid NOT NULL REFERENCES subjects(id),
	subject_authentication_id uuid REFERENCES subject_authentications(id),
	recovery_enrollment_id uuid UNIQUE,
	confirmation_attempts integer NOT NULL DEFAULT 0 CHECK (confirmation_attempts BETWEEN 0 AND 5),
	expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
	seed_key_id varchar(64) COLLATE "C" NOT NULL CHECK (seed_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
	seed_nonce bytea NOT NULL CHECK (octet_length(seed_nonce) = 12),
	encrypted_seed bytea NOT NULL CHECK (octet_length(encrypted_seed) = 36),
	CHECK (subject_authentication_id IS NULL OR recovery_enrollment_id IS NULL),
	FOREIGN KEY (recovery_enrollment_id) REFERENCES recovery_enrollments(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX subject_totp_setups_session_admission ON subject_totp_setups (subject_id, expires_at)
	WHERE subject_authentication_id IS NOT NULL;

CREATE INDEX subject_totp_setups_expiry_idx ON subject_totp_setups (expires_at);

CREATE TABLE subject_credential_totp (
	id uuid PRIMARY KEY REFERENCES subject_credentials(id),
	created_at timestamptz NOT NULL,
	seed_key_id varchar(64) COLLATE "C" NOT NULL CHECK (seed_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
	seed_nonce bytea NOT NULL CHECK (octet_length(seed_nonce) = 12),
	encrypted_seed bytea NOT NULL CHECK (octet_length(encrypted_seed) = 36),
	last_accepted_step bigint NOT NULL CHECK (last_accepted_step >= 0)
);

CREATE INDEX subject_totp_setups_seed_key_idx ON subject_totp_setups (seed_key_id, id);
CREATE INDEX subject_credential_totp_seed_key_idx ON subject_credential_totp (seed_key_id, id);
