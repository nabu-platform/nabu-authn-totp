package be.nabu.authn.totp.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

import be.nabu.authn.persistence.Row;
import be.nabu.authn.persistence.Subject;
import be.nabu.authn.persistence.SubjectAuthentication;

@Entity(name = "TotpSetup")
@Table(name = "subject_totp_setups")
public class TotpSetup extends Row {
	@ManyToOne(optional = false)
	@JoinColumn(name = "subject_id", nullable = false, updatable = false)
	private Subject subject;

	@ManyToOne
	@JoinColumn(name = "subject_authentication_id", updatable = false)
	private SubjectAuthentication authentication;

	@Column(name = "recovery_enrollment_id", updatable = false)
	private UUID recoveryId;

	@Column(name = "confirmation_attempts", nullable = false)
	private int confirmationAttempts;

	@Column(name = "expires_at", nullable = false, updatable = false)
	private Instant expiresAt;

	@Column(name = "seed_key_id", nullable = false, length = 64)
	private String seedKeyId;

	@Column(name = "seed_nonce", nullable = false)
	private byte[] seedNonce;

	@Column(name = "encrypted_seed", nullable = false)
	private byte[] encryptedSeed;

	public Subject getSubject() { return subject; }
	public void setSubject(Subject subject) { this.subject = subject; }
	public SubjectAuthentication getAuthentication() { return authentication; }
	public void setAuthentication(SubjectAuthentication authentication) { this.authentication = authentication; }
	public UUID getRecoveryId() { return recoveryId; }
	public void setRecoveryId(UUID recoveryId) { this.recoveryId = recoveryId; }
	public int getConfirmationAttempts() { return confirmationAttempts; }
	public void setConfirmationAttempts(int confirmationAttempts) { this.confirmationAttempts = confirmationAttempts; }

	public Instant getExpiresAt() { return expiresAt; }
	public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
	public String getSeedKeyId() { return seedKeyId; }
	public void setSeedKeyId(String seedKeyId) { this.seedKeyId = seedKeyId; }
	public byte[] getSeedNonce() { return seedNonce; }
	public void setSeedNonce(byte[] seedNonce) { this.seedNonce = seedNonce; }
	public byte[] getEncryptedSeed() { return encryptedSeed; }
	public void setEncryptedSeed(byte[] encryptedSeed) { this.encryptedSeed = encryptedSeed; }
}
