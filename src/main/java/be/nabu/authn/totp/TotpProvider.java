package be.nabu.authn.totp;

import be.nabu.authn.totp.persistence.TotpCredential;
import be.nabu.authn.totp.persistence.TotpSetup;
import be.nabu.authn.Directory;
import be.nabu.authn.RecoveryEnrollments;
import be.nabu.authn.SignIn;
import be.nabu.authn.api.Factor;
import be.nabu.authn.api.LoginEnrollmentProvider;
import be.nabu.authn.api.RecoveryEnrollmentProvider;
import be.nabu.authn.persistence.Subject;
import be.nabu.authn.persistence.SubjectAuthentication;
import be.nabu.authn.persistence.SubjectCredential;

import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.transaction.Transactional;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.apache.commons.codec.binary.Base32;

@ApplicationScoped
public class TotpProvider implements LoginEnrollmentProvider, RecoveryEnrollmentProvider {
	public static final Key KEY = new Key("nabu.totp");
	public static final String STRENGTH = "nabu.totp";
	private static final int PERIOD_SECONDS = 30;
	private static final int SEED_BYTES = 20;
	private static final int NONCE_BYTES = 12;
	private static final long SETUP_SECONDS = 300;
	private static final int MAX_CONFIRMATIONS = 5;
	private static final byte SETUP_CONTEXT = 1;
	private static final byte CREDENTIAL_CONTEXT = 2;
	private static final Pattern CODE_FORMAT = Pattern.compile("[0-9]{6}");
	private static final SecureRandom RANDOM = new SecureRandom();
	private static final TimeBasedOneTimePasswordGenerator GENERATOR = new TimeBasedOneTimePasswordGenerator();

	@Inject
	private EntityManager em;

	@Inject
	private Configuration configuration;

	@Inject
	private Directory directory;

	public static final class Configuration {
		public static final String LEGACY_KEY_ID = "legacy";
		private static final Pattern KEY_ID_FORMAT = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
		private final String writerKeyId;
		private final Map<String, SecretKeySpec> keys;
		private final Clock clock;

		public Configuration(byte[] encryptionKey) {
			this(encryptionKey, Clock.systemUTC());
		}

		Configuration(byte[] encryptionKey, Clock clock) {
			this(LEGACY_KEY_ID, java.util.Collections.singletonMap(LEGACY_KEY_ID, encryptionKey), clock);
		}

		public Configuration(String writerKeyId, Map<String, byte[]> keys) {
			this(writerKeyId, keys, Clock.systemUTC());
		}

		Configuration(String writerKeyId, Map<String, byte[]> keys, Clock clock) {
			validateKeyId(writerKeyId);
			var copy = new HashMap<String, SecretKeySpec>();
			Objects.requireNonNull(keys).forEach((id, bytes) -> {
				validateKeyId(id);
				if (bytes == null || bytes.length != 32) {
					throw new IllegalArgumentException("TOTP requires a 32-byte host key");
				}
				copy.put(id, new SecretKeySpec(bytes, "AES"));
			});
			if (!copy.containsKey(writerKeyId)) {
				throw new IllegalArgumentException("TOTP writer key not configured");
			}
			this.keys = Map.copyOf(copy);
			this.writerKeyId = writerKeyId;
			this.clock = Objects.requireNonNull(clock);
		}

		private static void validateKeyId(String id) {
			if (id == null || !KEY_ID_FORMAT.matcher(id).matches()) {
				throw new IllegalArgumentException("Invalid TOTP key ID");
			}
		}
	}

	public enum SeedRow { SETUP, CREDENTIAL }

	/**
	 * Trusted maintenance only. Each call commits one row. Returns false if the row is absent
	 * (including a consumed setup) or no longer on the source key. Never follows a setup to a credential.
	 */
	@Transactional(Transactional.TxType.REQUIRES_NEW)
	public boolean rotateSeed(SeedRow kind, UUID id, String sourceKeyId, String targetKeyId) {
		Configuration.validateKeyId(sourceKeyId);
		if (!configuration.writerKeyId.equals(targetKeyId) || sourceKeyId.equals(targetKeyId)) {
			throw new IllegalArgumentException("TOTP rotation requires a distinct current writer key");
		}
		Objects.requireNonNull(id);
		switch (kind) {
			case SETUP -> {
				var row = lockSetup(id);
				if (row == null || !sourceKeyId.equals(row.getSeedKeyId())) {
					return false;
				}
				var nonce = random(NONCE_BYTES);
				var encrypted = reencrypt(SETUP_CONTEXT, id, row.getSubject().getId(), sourceKeyId,
					row.getSeedNonce(), row.getEncryptedSeed(), nonce);
				row.setSeedKeyId(targetKeyId);
				row.setSeedNonce(nonce);
				row.setEncryptedSeed(encrypted);
			}
			case CREDENTIAL -> {
				var row = em.find(TotpCredential.class, id, LockModeType.PESSIMISTIC_WRITE);
				if (row == null || !sourceKeyId.equals(row.getSeedKeyId())) {
					return false;
				}
				var nonce = random(NONCE_BYTES);
				var encrypted = reencrypt(CREDENTIAL_CONTEXT, id, row.getCredential().getSubject().getId(), sourceKeyId,
					row.getSeedNonce(), row.getEncryptedSeed(), nonce);
				row.setSeedKeyId(targetKeyId);
				row.setSeedNonce(nonce);
				row.setEncryptedSeed(encrypted);
			}
		}
		return true;
	}

	private byte[] reencrypt(byte context, UUID id, UUID owner, String sourceKeyId, byte[] nonce, byte[] encrypted, byte[] newNonce) {
		var seed = crypt(Cipher.DECRYPT_MODE, context, id, owner, sourceKeyId, nonce, encrypted);
		try {
			return crypt(Cipher.ENCRYPT_MODE, context, id, owner, configuration.writerKeyId, newNonce, seed);
		}
		finally {
			Arrays.fill(seed, (byte) 0);
		}
	}

	/** The seed is exposed only in this result. Never log or cache it. */
	public record Setup(UUID id, String base32Secret, Instant expiresAt) implements LoginEnrollmentProvider.Setup, RecoveryEnrollmentProvider.Setup {
		@Override
		public String toString() { return "TotpSetup[redacted]"; }
	}

	public record Confirmation(UUID setupId, String code) {
		@Override
		public String toString() { return "TotpConfirmation[redacted]"; }
	}

	@Override
	public Descriptor descriptor() {
		return new Descriptor(KEY, null);
	}

	@Override
	public Optional<SecondFactor> secondFactor() {
		return Optional.of(new SecondFactor(Factor.POSSESSION, STRENGTH));
	}

	/** Trusted host primitive. The host independently authorizes the actor and exact subject. */
	@Transactional(Transactional.TxType.REQUIRES_NEW)
	public Setup beginSetup(UUID subjectId) {
		var subject = em.find(Subject.class, subjectId, LockModeType.PESSIMISTIC_WRITE);
		if (subject == null || subject.getDisabledAt() != null) {
			throw new IllegalArgumentException("TOTP setup unavailable");
		}
		var now = now();
		return beginSetup(subject, null, null, now, now.plusSeconds(SETUP_SECONDS));
	}

	/** Called only by the authorized host action, with the subject already locked. */
	@Transactional(Transactional.TxType.MANDATORY)
	public Optional<Setup> beginSessionSetup(SignIn.Identity identity) {
		var subject = em.find(Subject.class, identity.subjectId());
		var authentication = em.find(SubjectAuthentication.class, identity.authenticationId());
		var now = now();
		if (hasTotp(subject) || em.createQuery("select count(s) from TotpSetup s where s.subject = :subject "
				+ "and s.authentication.succeededAt is not null and s.expiresAt > :now", Long.class)
				.setParameter("subject", subject).setParameter("now", now).getSingleResult() != 0) {
			return Optional.empty();
		}
		return Optional.of(beginSetup(subject, authentication, null, now, now.plusSeconds(SETUP_SECONDS)));
	}

	@Override
	@Transactional(Transactional.TxType.MANDATORY)
	public Optional<Setup> startLoginEnrollment(LoginEnrollmentProvider.Context context) {
		var auth = em.find(SubjectAuthentication.class, context.authenticationId());
		var now = now();
		if (auth == null || !auth.isEnrollmentRequired() || !context.subjectId().equals(auth.getSubject().getId())
				|| !now.isBefore(context.expiresAt()) || hasTotp(auth.getSubject())
				|| em.createQuery("select count(s) from TotpSetup s where s.authentication = :auth", Long.class)
					.setParameter("auth", auth).getSingleResult() != 0) {
			return Optional.empty();
		}
		var limit = now.plusSeconds(SETUP_SECONDS);
		return Optional.of(beginSetup(auth.getSubject(), auth, null, now, limit.isBefore(context.expiresAt()) ? limit : context.expiresAt()));
	}

	@Override
	@Transactional(Transactional.TxType.MANDATORY)
	public Optional<Activation> confirmLoginEnrollment(LoginEnrollmentProvider.Context context, UUID setupId, String response) {
		return confirmBoundSetup(context.subjectId(), context.authenticationId(), null, new Confirmation(setupId, response));
	}

	@Override
	@Transactional(Transactional.TxType.MANDATORY)
	public Optional<Setup> startRecoveryEnrollment(RecoveryEnrollments.Context context) {
		var subject = em.find(Subject.class, context.subjectId());
		var now = now();
		if (hasTotp(subject) || !now.isBefore(context.expiresAt())) {
			return Optional.empty();
		}
		var limit = now.plusSeconds(SETUP_SECONDS);
		return Optional.of(beginSetup(subject, null, context.ceremonyId(), now, limit.isBefore(context.expiresAt()) ? limit : context.expiresAt()));
	}

	@Override
	@Transactional(Transactional.TxType.MANDATORY)
	public Optional<UUID> confirmRecoveryEnrollment(RecoveryEnrollments.Context context, UUID setupId, String response) {
		return confirmBoundSetup(context.subjectId(), null, context.ceremonyId(), new Confirmation(setupId, response)).map(Activation::credentialId);
	}

	private Setup beginSetup(Subject subject, SubjectAuthentication authentication, UUID recoveryId, Instant now, Instant expiresAt) {
		var row = new TotpSetup();
		row.setCreatedAt(now);
		row.setAuthentication(authentication);
		row.setRecoveryId(recoveryId);
		row.setSubject(subject);
		row.setExpiresAt(expiresAt);
		row.setSeedKeyId(configuration.writerKeyId);
		row.setSeedNonce(random(NONCE_BYTES));
		var seed = random(SEED_BYTES);
		try {
			row.setEncryptedSeed(crypt(Cipher.ENCRYPT_MODE, SETUP_CONTEXT, row.getId(), subject.getId(), row.getSeedKeyId(), row.getSeedNonce(), seed));
			em.persist(row);
			return new Setup(row.getId(), new Base32().encodeAsString(seed), row.getExpiresAt());
		}
		finally {
			Arrays.fill(seed, (byte) 0);
		}
	}

	/** Invoked by Directory in its transaction before activation. */
	@Override
	public Optional<OperationProof> operationProof() {
		return Optional.of(new OperationProof(Factor.POSSESSION, STRENGTH));
	}

	/** Called only by the authorized host action, with the subject already locked. */
	@Transactional(Transactional.TxType.MANDATORY)
	public boolean confirmSessionSetup(SignIn.Identity identity, Confirmation confirmation) {
		return confirmBoundSetup(identity.subjectId(), identity.authenticationId(), null, confirmation).isPresent();
	}

	private Optional<Activation> confirmBoundSetup(UUID subjectId, UUID authenticationId, UUID recoveryId, Confirmation confirmation) {
		var setup = lockSetup(confirmation.setupId());
		var observedAt = now();
		if (!open(setup, subjectId, observedAt) || !Objects.equals(recoveryId, setup.getRecoveryId())
				|| !Objects.equals(authenticationId, setup.getAuthentication() == null ? null : setup.getAuthentication().getId())
				|| setup.getConfirmationAttempts() >= MAX_CONFIRMATIONS || hasTotp(setup.getSubject())) {
			return Optional.empty();
		}
		setup.setConfirmationAttempts(setup.getConfirmationAttempts() + 1);
		try (var accepted = confirm(setup, confirmation.code(), observedAt)) {
			if (accepted.step < 0) {
				return Optional.empty();
			}
			var credentialId = directory.enrollSecondFactorInAction(subjectId, KEY, accepted);
			em.flush();
			checkActivationDeadline(setup);
			return Optional.of(new Activation(credentialId, setup.getExpiresAt()));
		}
	}

	private boolean hasTotp(Subject subject) {
		// A committed activation blocks another setup even if the core clock is ahead of this provider's clock.
		return em.createQuery("select count(c) from SubjectCredential c where c.subject = :subject and c.provider.name = :method "
				+ "and c.activatedAt is not null and (c.revokedAt is null or c.revokedAt > :now)", Long.class)
			.setParameter("subject", subject).setParameter("method", KEY.name()).setParameter("now", now()).getSingleResult() != 0;
	}

	private TotpSetup lockSetup(UUID id) {
		Objects.requireNonNull(id);
		// Acquire the physical row lock before ORM eager loads; confirmation can delete the setup while we wait.
		if (em.createNativeQuery("select id from subject_totp_setups where id = :id for update")
				.setParameter("id", id).getResultList().isEmpty()) {
			return null;
		}
		return em.find(TotpSetup.class, id);
	}

	private static boolean open(TotpSetup setup, UUID subject, Instant now) {
		return setup != null && setup.getSubject().getId().equals(subject) && now.isBefore(setup.getExpiresAt());
	}

	private record AcceptedSetup(TotpSetup setup, byte[] seed, long step, Instant observedAt) implements AutoCloseable {
		@Override public void close() { Arrays.fill(seed, (byte) 0); }
	}

	private AcceptedSetup confirm(TotpSetup setup, String code, Instant observedAt) {
		var seed = crypt(Cipher.DECRYPT_MODE, SETUP_CONTEXT, setup.getId(), setup.getSubject().getId(), setup.getSeedKeyId(), setup.getSeedNonce(), setup.getEncryptedSeed());
		boolean retained = false;
		try {
			var accepted = new AcceptedSetup(setup, seed, isCode(code) ? match(seed, code, observedAt, -1) : -1, observedAt);
			retained = true;
			return accepted;
		}
		finally {
			if (!retained) {
				Arrays.fill(seed, (byte) 0);
			}
		}
	}

	@Override
	public void enroll(Credential credential, Object enrollment) {
		var base = em.find(SubjectCredential.class, credential.id());
		if (!bound(base, credential) || base.getActivatedAt() != null) {
			throw new IllegalArgumentException("TOTP confirmation rejected");
		}
		if (enrollment instanceof AcceptedSetup accepted
				&& (accepted.setup.getAuthentication() != null || accepted.setup.getRecoveryId() != null)
				&& accepted.setup.getSubject().getId().equals(credential.subjectId())) {
			activate(base, credential.subjectId(), accepted);
			return;
		}
		if (!(enrollment instanceof Confirmation confirmation) || confirmation.setupId() == null || !isCode(confirmation.code())) {
			throw new IllegalArgumentException("TOTP confirmation rejected");
		}
		var setup = lockSetup(confirmation.setupId());
		var observedAt = now();
		if (!open(setup, credential.subjectId(), observedAt) || setup.getAuthentication() != null || setup.getRecoveryId() != null) {
			throw new IllegalArgumentException("TOTP confirmation rejected");
		}
		try (var accepted = confirm(setup, confirmation.code(), observedAt)) {
			activate(base, credential.subjectId(), accepted);
		}
	}

	private void activate(SubjectCredential base, UUID subjectId, AcceptedSetup accepted) {
		if (accepted.step < 0) {
			throw new IllegalArgumentException("TOTP confirmation rejected");
		}
		var row = new TotpCredential(base);
		row.setCreatedAt(accepted.observedAt);
		row.setSeedKeyId(configuration.writerKeyId);
		row.setSeedNonce(random(NONCE_BYTES));
		row.setEncryptedSeed(crypt(Cipher.ENCRYPT_MODE, CREDENTIAL_CONTEXT, row.getId(), subjectId, row.getSeedKeyId(), row.getSeedNonce(), accepted.seed));
		row.setLastAcceptedStep(accepted.step);
		checkActivationDeadline(accepted.setup);
		em.persist(row);
		em.remove(accepted.setup);
	}

	private void checkActivationDeadline(TotpSetup setup) {
		var now = now();
		var auth = setup.getAuthentication();
		if (!now.isBefore(setup.getExpiresAt()) || (auth != null && auth.isEnrollmentRequired() && !now.isBefore(auth.getExpiresAt()))) {
			throw new LoginEnrollmentProvider.Expired();
		}
	}

	@Override
	public Optional<Evidence> verify(Check check, Object response) {
		if (check.credential() == null || !(response instanceof String code) || !isCode(code)) {
			return Optional.empty();
		}
		var binding = check.credential();
		// Lock the credential extension, not a flow-local proof, until the ambient transaction commits.
		var row = em.find(TotpCredential.class, binding.id(), LockModeType.PESSIMISTIC_WRITE);
		if (row == null || !bound(row.getCredential(), binding) || row.getCredential().getActivatedAt() == null) {
			return Optional.empty();
		}
		var observedAt = now();
		var seed = crypt(Cipher.DECRYPT_MODE, CREDENTIAL_CONTEXT, row.getId(), binding.subjectId(), row.getSeedKeyId(), row.getSeedNonce(), row.getEncryptedSeed());
		try {
			long accepted = match(seed, code, observedAt, row.getLastAcceptedStep());
			if (accepted < 0) {
				return Optional.empty();
			}
			row.setLastAcceptedStep(accepted);
			return Optional.of(new Evidence(Factor.POSSESSION, STRENGTH, binding.id(), observedAt));
		}
		finally {
			Arrays.fill(seed, (byte) 0);
		}
	}

	private static boolean bound(SubjectCredential base, Credential credential) {
		return base != null && base.isSecondFactor() && base.getContact() == null && base.getRevokedAt() == null
			&& KEY.name().equals(base.getProvider().getName()) && credential.subjectId().equals(base.getSubject().getId());
	}

	private static boolean isCode(String code) {
		return code != null && CODE_FORMAT.matcher(code).matches();
	}

	static long match(byte[] seed, String code, Instant time, long lastAccepted) {
		long step = Math.floorDiv(time.getEpochSecond(), PERIOD_SECONDS);
		if (step < 0) {
			return -1;
		}
		var key = new SecretKeySpec(seed, GENERATOR.getAlgorithm());
		long accepted = -1;
		boolean replay = false;
		try {
			for (long candidate = Math.max(0, step - 1); candidate <= step; candidate++) {
				if (GENERATOR.validateOneTimePassword(key, Instant.ofEpochSecond(candidate * PERIOD_SECONDS), code)) {
					// Adjacent steps can produce the same digits. A consumed step blocks reuse in the overlap.
					replay |= candidate <= lastAccepted;
					accepted = candidate;
				}
			}
			return replay ? -1 : accepted;
		}
		catch (InvalidKeyException error) {
			System.getLogger(TotpProvider.class.getName()).log(System.Logger.Level.ERROR, "TOTP key initialization failed", error);
			throw new IllegalStateException("TOTP verification unavailable");
		}
	}

	private byte[] crypt(int mode, byte context, UUID id, UUID owner, String keyId, byte[] nonce, byte[] input) {
		var key = keyId == null ? null : configuration.keys.get(keyId);
		if (key == null) {
			System.getLogger(TotpProvider.class.getName()).log(System.Logger.Level.ERROR, "TOTP seed key unavailable");
			throw new IllegalStateException("TOTP seed unavailable");
		}
		try {
			var cipher = Cipher.getInstance("AES/GCM/NoPadding");
			cipher.init(mode, key, new GCMParameterSpec(128, nonce));
			cipher.updateAAD(ByteBuffer.allocate(33).put(context)
				.putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits())
				.putLong(owner.getMostSignificantBits()).putLong(owner.getLeastSignificantBits()).array());
			// The reserved ID preserves the original 33-byte AAD for explicitly mapped legacy rows.
			if (!Configuration.LEGACY_KEY_ID.equals(keyId)) {
				cipher.updateAAD(keyId.getBytes(StandardCharsets.US_ASCII));
			}
			return cipher.doFinal(input);
		}
		catch (GeneralSecurityException error) {
			System.getLogger(TotpProvider.class.getName()).log(System.Logger.Level.ERROR, "TOTP seed cryptography failed");
			throw new IllegalStateException("TOTP seed unavailable");
		}
	}

	private Instant now() {
		return configuration.clock.instant().truncatedTo(ChronoUnit.MICROS);
	}

	private static byte[] random(int size) {
		var bytes = new byte[size];
		RANDOM.nextBytes(bytes);
		return bytes;
	}
}
