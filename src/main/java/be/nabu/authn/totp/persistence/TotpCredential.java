package be.nabu.authn.totp.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.MapsId;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;
import java.util.Objects;

import be.nabu.authn.persistence.Row;
import be.nabu.authn.persistence.SubjectCredential;

@Entity(name = "TotpCredential")
@Table(name = "subject_credential_totp")
public class TotpCredential extends Row {
	@MapsId
	@OneToOne(optional = false)
	@JoinColumn(name = "id")
	private SubjectCredential credential;

	@Column(name = "seed_key_id", nullable = false, length = 64)
	private String seedKeyId;

	@Column(name = "seed_nonce", nullable = false)
	private byte[] seedNonce;

	@Column(name = "encrypted_seed", nullable = false)
	private byte[] encryptedSeed;

	@Column(name = "last_accepted_step", nullable = false)
	private long lastAcceptedStep;

	protected TotpCredential() {}

	public TotpCredential(SubjectCredential credential) {
		setId(Objects.requireNonNull(credential.getId(), "Credential id"));
		this.credential = credential;
	}

	public SubjectCredential getCredential() { return credential; }
	public String getSeedKeyId() { return seedKeyId; }
	public void setSeedKeyId(String seedKeyId) { this.seedKeyId = seedKeyId; }
	public byte[] getSeedNonce() { return seedNonce; }
	public void setSeedNonce(byte[] seedNonce) { this.seedNonce = seedNonce; }
	public byte[] getEncryptedSeed() { return encryptedSeed; }
	public void setEncryptedSeed(byte[] encryptedSeed) { this.encryptedSeed = encryptedSeed; }
	public long getLastAcceptedStep() { return lastAcceptedStep; }
	public void setLastAcceptedStep(long lastAcceptedStep) { this.lastAcceptedStep = lastAcceptedStep; }
}
