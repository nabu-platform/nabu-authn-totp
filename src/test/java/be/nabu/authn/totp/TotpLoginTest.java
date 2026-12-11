package be.nabu.authn.totp;

import be.nabu.authn.FixtureClock;
import be.nabu.authn.totp.rest.TotpEnrollmentResource;
import be.nabu.authn.totp.rest.TotpLoginEnrollmentResource;
import be.nabu.authn.AuthMigrations;
import be.nabu.authn.Catalog;
import be.nabu.authn.DatabaseAttemptLimiter;
import be.nabu.authn.Directory;
import be.nabu.authn.LoginThrottle;
import be.nabu.authn.PasswordProvider;
import be.nabu.authn.PasswordResets;
import be.nabu.authn.PhoneContactType;
import be.nabu.authn.RecoveryEnrollments;
import be.nabu.authn.SignIn;
import be.nabu.authn.api.Factor;
import be.nabu.authn.api.MfaEnrollmentState;
import be.nabu.authn.api.ProofProvider;
import be.nabu.authn.persistence.AuthenticationProvider;
import be.nabu.authn.persistence.ContactType;
import be.nabu.authn.persistence.RecoveryEnrollment;
import be.nabu.authn.persistence.Subject;
import be.nabu.authn.persistence.SubjectAuthentication;
import be.nabu.authn.persistence.SubjectContact;
import be.nabu.authn.persistence.SubjectContactPhone;
import be.nabu.authn.persistence.SubjectCredential;
import be.nabu.authn.persistence.SubjectToken;
import be.nabu.authn.totp.persistence.TotpCredential;
import be.nabu.authn.totp.persistence.TotpSetup;
import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.context.RequestScoped;
import jakarta.enterprise.context.control.RequestContextController;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import jakarta.interceptor.AroundInvoke;
import jakarta.interceptor.Interceptor;
import jakarta.interceptor.InvocationContext;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Persistence;
import jakarta.transaction.Transactional;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import javax.crypto.spec.SecretKeySpec;
import org.apache.commons.codec.binary.Base32;
import org.jboss.weld.environment.se.Weld;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.postgresql.ds.PGSimpleDataSource;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class TotpLoginTest {
	private static final SignIn.Boundary APP = new SignIn.Boundary("test.totp", Set.of(), true, SignIn.DeviceMode.OFF, 600, 120);
	private static final String USER = "totp-fixture";
	private static final String PASSWORD = "fixture independent passphrase";
	private static final ThreadLocal<EntityManager> EM = new ThreadLocal<>();
	private static EntityManagerFactory factory;
	private static TotpProvider.Configuration configuration;

	private static final java.util.concurrent.atomic.AtomicReference<Runnable> AFTER_FLUSH = new java.util.concurrent.atomic.AtomicReference<>();
	private static final java.util.concurrent.atomic.AtomicReference<Runnable> BEFORE_COMMIT = new java.util.concurrent.atomic.AtomicReference<>();
	private static final java.util.concurrent.atomic.AtomicBoolean ROLLBACK_ENROLLMENT = new java.util.concurrent.atomic.AtomicBoolean();

	private static final java.util.concurrent.atomic.AtomicReference<CountDownLatch> ENROLLMENT_RACE = new java.util.concurrent.atomic.AtomicReference<>();
	private static final java.util.concurrent.atomic.AtomicReference<Runnable> BEFORE_FIXTURE_ENROLLMENT = new java.util.concurrent.atomic.AtomicReference<>();

	@Test
	@Timeout(60)
	void provisionAndSignInWithPasswordAndTotp() throws Exception {
		var db = disposablePostgres();
		var core = AuthMigrations.configure(db, "public");
		assertEquals(1, core.migrate().migrationsExecuted);
		var totp = TotpMigrations.configure(db, "public");
		assertEquals(1, totp.migrate().migrationsExecuted);
		assertEquals("1", totp.info().current().getVersion().getVersion());
		assertEquals(0, core.migrate().migrationsExecuted);
		assertEquals("nabu_auth_totp_history", totp.getConfiguration().getTable());
		assertEquals(0, totp.migrate().migrationsExecuted);
		core.validate();
		totp.validate();

		try (var emf = Persistence.createEntityManagerFactory("nabu-auth-totp-test", Map.of(
				"jakarta.persistence.nonJtaDataSource", db, "jakarta.persistence.schema-generation.database.action", "validate",
				"hibernate.hbm2ddl.halt_on_error", "true", "hibernate.jpa.compliance.query", "true"))) {
			factory = emf;
			try (var cdi = new Weld().disableDiscovery().addBeanClasses(Catalog.class, Directory.class, SignIn.class, LoginThrottle.class, DatabaseAttemptLimiter.class,
					FixtureClock.baseBean(), FixtureClock.class, PasswordProvider.class, TotpProvider.class, LocalTransaction.class, Beans.class).initialize()) {
				var clock = cdi.select(FixtureClock.class).get();
				var key = new byte[32];
				new SecureRandom().nextBytes(key);
				configuration = new TotpProvider.Configuration(key, new Clock() {
					@Override public ZoneId getZone() { return ZoneOffset.UTC; }
					@Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant(), zone); }
					@Override public Instant instant() { return clock.read(); }
				});
				Arrays.fill(key, (byte) 0);
				var catalog = cdi.select(Catalog.class).get();
				catalog.reconcile();
				catalog.reconcile();
				var provider = cdi.select(TotpProvider.class).get();
				var directory = cdi.select(Directory.class).get();
				var signIn = cdi.select(SignIn.class).get();
				var passwordSlot = new Directory.Requirement(1, Factor.KNOWLEDGE,
					PasswordProvider.KEY.name(), 120, Set.of(PasswordProvider.KEY));
				var freshTotp = new Directory.Requirement(2, Factor.POSSESSION,
					TotpProvider.STRENGTH, 30, Set.of(TotpProvider.KEY));
				var reusablePassword = new Directory.Requirement(1, Factor.KNOWLEDGE,
					PasswordProvider.KEY.name(), 150, Set.of(PasswordProvider.KEY), true, false);
				var smsFixtureAlternative = new Directory.Requirement(2, Factor.POSSESSION,
					"test.phone-possession", 30, Set.of());
				var policy = directory.publishPolicy("test.totp-modes", Map.of(
					"login", List.of(new Directory.EvidencePath(false, List.of(passwordSlot))),
					"confirm", List.of(new Directory.EvidencePath(false, List.of(smsFixtureAlternative, freshTotp, reusablePassword)))), null);
				var subject = directory.provision(policy, null, USER);
				var other = directory.provision(null, null, "other-fixture");
				verifySharedIdentity(emf, subject);
				usePassword(password -> directory.enroll(subject, PasswordProvider.KEY, password));
				clock.set(Instant.ofEpochSecond((Instant.now().getEpochSecond() / 30 + 1) * 30 + 5));
				var setup = provider.beginSetup(subject);
				var initial = clock.read();
				try (var em = emf.createEntityManager()) {
					var stored = em.find(TotpSetup.class, setup.id());
					assertEquals(setup.id(), stored.getId());
					assertNotEquals(subject, stored.getId());
					assertEquals(subject, stored.getSubject().getId());
					assertEquals(initial, stored.getCreatedAt());
					assertEquals(initial.plusSeconds(300), stored.getExpiresAt());
				}
				var seed = new Base32().decode(setup.base32Secret());
				var first = code(seed, initial);
				var confirmation = new TotpProvider.Confirmation(setup.id(), first);
				assertFalse(setup.toString().contains(setup.base32Secret()));
				assertFalse(confirmation.toString().contains(first));
				assertThrows(IllegalArgumentException.class, () -> directory.enroll(subject, TotpProvider.KEY, confirmation));
				assertThrows(IllegalArgumentException.class, () -> directory.enrollSecondFactor(other, TotpProvider.KEY, confirmation));
				var wrong = new TotpProvider.Confirmation(setup.id(), wrongCode(first, code(seed, initial.minusSeconds(30))));
				assertThrows(IllegalArgumentException.class, () -> directory.enrollSecondFactor(subject, TotpProvider.KEY, wrong));
				var oldFlow = passwordFlow(signIn);
				assertFalse(signIn.check(APP, oldFlow, null, TotpProvider.KEY, null, first));
				var before = signIn.finish(APP, oldFlow, null).orElseThrow();
				assertTrue(signIn.validate(APP, before, null).isPresent());

				var credential = directory.enrollSecondFactor(subject, TotpProvider.KEY, confirmation);
				assertThrows(IllegalArgumentException.class, () -> directory.enrollSecondFactor(subject, TotpProvider.KEY, confirmation));
				assertTrue(signIn.validate(APP, before, null).isPresent());
				directory.forceLoginMfaAndRevoke(subject);
				assertTrue(signIn.validate(APP, before, null).isEmpty());
				assertNotEquals(setup.id(), credential);
				verifyStored(db, credential, seed, initial);
				var wrongPassword = signIn.begin(APP, USER, null).orElseThrow();
				assertFalse(signIn.check(APP, wrongPassword, null, PasswordProvider.KEY, null, new char[0]));
				assertTrue(signIn.finish(APP, wrongPassword, null).isEmpty());
				var flow = passwordFlow(signIn);
				assertTrue(signIn.finish(APP, flow, null).isEmpty());
				assertFalse(signIn.check(APP, flow, null, TotpProvider.KEY, credential, first));
				clock.set(initial.plusSeconds(90));
				var current = code(seed, clock.read());
				var previous = code(seed, clock.read().minusSeconds(30));
				// Use a genuine out-of-window code, excluding coincidental six-digit collisions.
				var stale = first;
				for (int offset = 30; (stale.equals(current) || stale.equals(previous)) && offset <= 120; offset += 30) {
					stale = code(seed, initial.minusSeconds(offset));
				}
				assertFalse(signIn.check(APP, flow, null, TotpProvider.KEY, credential, stale));
				assertFalse(signIn.check(APP, flow, null, TotpProvider.KEY, credential, wrongCode(current, previous)));
				assertTrue(signIn.check(APP, flow, null, TotpProvider.KEY, credential, current));
				assertFalse(signIn.check(APP, flow, null, TotpProvider.KEY, credential, current));
				var token = signIn.finish(APP, flow, null).orElseThrow();
				var identity = signIn.validate(APP, token, null).orElseThrow();
				assertEquals(subject, identity.subjectId());
				assertEquals(Set.of(PasswordProvider.KEY, TotpProvider.KEY),
					Set.copyOf(identity.proofs().stream().map(SignIn.Proof::provider).toList()));
				assertTrue(signIn.finish(APP, flow, null).isEmpty());
				var replay = passwordFlow(signIn);
				assertFalse(signIn.check(APP, replay, null, TotpProvider.KEY, credential, current));
				assertTrue(signIn.finish(APP, replay, null).isEmpty());
				var step = signIn.authorize(APP, token, null, "confirm", "change-account", null);
				assertEquals(SignIn.Outcome.STEP_UP, step.outcome());
				assertFalse(signIn.checkOperation(APP, token, null, step.challenge(), TotpProvider.KEY, credential, current));
				clock.set(clock.read().plusSeconds(30));
				assertTrue(signIn.checkOperation(APP, token, null, step.challenge(), TotpProvider.KEY, credential, code(seed, clock.read())));
				assertEquals(SignIn.Outcome.ALLOWED, signIn.authorize(APP, token, null, "confirm", "change-account", step.challenge()).outcome());
				assertEquals(SignIn.Outcome.DENIED, signIn.authorize(APP, token, null, "confirm", "change-account", step.challenge()).outcome());

				var blocked = signIn.begin(APP, USER, null).orElseThrow();
				var fresh = code(seed, clock.read().plusSeconds(30));
				clock.set(clock.read().plusSeconds(30));
				assertFalse(signIn.check(APP, blocked, null, TotpProvider.KEY, credential, fresh));
				clock.set(initial.plusSeconds(300));
				var totpOnly = signIn.begin(APP, USER, null).orElseThrow();
				assertTrue(signIn.check(APP, totpOnly, null, TotpProvider.KEY, credential, code(seed, clock.read())));
				assertTrue(signIn.finish(APP, totpOnly, null).isEmpty());
				clock.set(clock.read().plusSeconds(60));
				var racingCode = code(seed, clock.read());
				var a = passwordFlow(signIn);
				var b = passwordFlow(signIn);
				var ready = new CountDownLatch(2);
				try (var pool = Executors.newFixedThreadPool(2)) {
					var one = pool.submit(() -> race(signIn, a, credential, racingCode, ready));
					var two = pool.submit(() -> race(signIn, b, credential, racingCode, ready));
					assertNotEquals(one.get(15, TimeUnit.SECONDS), two.get(15, TimeUnit.SECONDS));
				}
				var expired = provider.beginSetup(subject);
				clock.set(expired.expiresAt());
				var expiredCode = code(new Base32().decode(expired.base32Secret()), clock.read());
				assertThrows(IllegalArgumentException.class, () -> directory.replaceSecondFactor(subject, credential, TotpProvider.KEY,
					new TotpProvider.Confirmation(expired.id(), expiredCode)));
				var stillEnrolled = passwordFlow(signIn);
				assertTrue(signIn.finish(APP, stillEnrolled, null).isEmpty());
				assertTrue(signIn.check(APP, stillEnrolled, null, TotpProvider.KEY, credential, code(seed, clock.read())));
				assertTrue(signIn.finish(APP, stillEnrolled, null).isPresent());
				Arrays.fill(seed, (byte) 0);
			}
		}
	}

	@Test
	@Timeout(60)
	void rotatesLegacyRowsAndRetiresKeyAcrossRestarts() throws Exception {
		var db = disposablePostgres();
		AuthMigrations.configure(db, "public").migrate();
		TotpMigrations.configure(db, "public").migrate();
		var legacyId = TotpProvider.Configuration.LEGACY_KEY_ID;
		var nextId = "fixture-next";
		var legacyKey = new SecureRandom().generateSeed(32);
		var nextKey = new SecureRandom().generateSeed(32);
		// Directory provisioning uses wall time for activation, including the recovery subject.
		var time = Instant.ofEpochSecond((Instant.now().getEpochSecond() / 30 + 5) * 30 + 5);
		try (var emf = Persistence.createEntityManagerFactory("nabu-auth-totp-test", Map.of(
				"jakarta.persistence.nonJtaDataSource", db, "jakarta.persistence.schema-generation.database.action", "validate"))) {
			factory = emf;
			UUID subject;
			UUID credential;
			TotpProvider.Setup pending;
			RecoveryEnrollments.Started recoveryOffer;
			byte[] seed;
			configuration = new TotpProvider.Configuration(legacyKey, Clock.fixed(time, ZoneOffset.UTC));
			try (var cdi = rotationFixture().initialize()) {
				cdi.select(FixtureClock.class).get().set(time);
				cdi.select(Catalog.class).get().reconcile();
				var directory = cdi.select(Directory.class).get();
				var provider = cdi.select(TotpProvider.class).get();
				subject = directory.provision(null, null, USER);
				usePassword(chars -> directory.enroll(subject, PasswordProvider.KEY, chars));
				var setup = provider.beginSetup(subject);
				seed = new Base32().decode(setup.base32Secret());
				credential = directory.enrollSecondFactor(subject, TotpProvider.KEY,
					new TotpProvider.Confirmation(setup.id(), code(seed, time)));
				directory.forceLoginMfaAndRevoke(subject);
				pending = provider.beginSetup(subject);
				var recovering = directory.provision(null, null, "rotation-recovery");
				usePassword(chars -> directory.enroll(recovering, PasswordProvider.KEY, chars));
				directory.enrollSecondFactor(recovering, ExistingFactor.KEY, ExistingFactor.RESPONSE);
				var recoveryCode = directory.regenerateRecoveryCodes(recovering).getFirst();
				var recovery = cdi.select(RecoveryEnrollments.class).get();
				recoveryOffer = usePassword(chars -> recovery.setup(APP, TotpProvider.KEY, null, "rotation-recovery", recoveryCode, chars)).orElseThrow();
			}
			var pendingSeed = new Base32().decode(pending.base32Secret());
			var recoverySetup = (TotpProvider.Setup) recoveryOffer.setup();
			var recoverySeed = new Base32().decode(recoverySetup.base32Secret());
			try {
				// Independently reproduce a pre-key-ID seed envelope, then apply its explicit legacy label.
				var nonce = new SecureRandom().generateSeed(12);
				var cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
				cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, new SecretKeySpec(legacyKey, "AES"),
					new javax.crypto.spec.GCMParameterSpec(128, nonce));
				cipher.updateAAD(java.nio.ByteBuffer.allocate(33).put((byte) 2)
					.putLong(credential.getMostSignificantBits()).putLong(credential.getLeastSignificantBits())
					.putLong(subject.getMostSignificantBits()).putLong(subject.getLeastSignificantBits()).array());
				var ciphertext = cipher.doFinal(seed);
				emf.runInTransaction(em -> {
					var row = em.find(TotpCredential.class, credential);
					assertEquals(legacyId, row.getSeedKeyId());
					row.setSeedNonce(nonce);
					row.setEncryptedSeed(ciphertext);
				});
				var nextTime = time.plusSeconds(60);
				var ring = new java.util.HashMap<>(Map.of(legacyId, legacyKey, nextId, nextKey));
				configuration = new TotpProvider.Configuration(nextId, ring, Clock.fixed(nextTime, ZoneOffset.UTC));
				ring.clear();
				Arrays.fill(legacyKey, (byte) 0);
				try (var cdi = rotationFixture().initialize()) {
					cdi.select(FixtureClock.class).get().set(nextTime);
					var provider = cdi.select(TotpProvider.class).get();
					var signIn = cdi.select(SignIn.class).get();
					var newSetup = provider.beginSetup(subject);
					assertEquals(nextId, emf.callInTransaction(em -> em.find(TotpSetup.class, newSetup.id()).getSeedKeyId()));
					var setupKind = TotpProvider.SeedRow.SETUP;
					var credentialKind = TotpProvider.SeedRow.CREDENTIAL;
					BEFORE_COMMIT.set(() -> {
						EM.get().flush();
						throw new IllegalStateException("Fixture rotation rollback");
					});
					assertThrows(IllegalStateException.class, () -> provider.rotateSeed(credentialKind, credential, legacyId, nextId));
					emf.runInTransaction(em -> {
						var row = em.find(TotpCredential.class, credential);
						assertEquals(legacyId, row.getSeedKeyId());
						assertTrue(Arrays.equals(nonce, row.getSeedNonce()));
						assertTrue(Arrays.equals(ciphertext, row.getEncryptedSeed()));
					});
					var oldFlow = passwordFlow(signIn);
					assertFalse(signIn.check(APP, oldFlow, null, TotpProvider.KEY, credential,
						wrongCode(code(seed, nextTime), code(seed, nextTime.minusSeconds(30)))));
					var flow = passwordFlow(signIn);
					var digits = code(seed, nextTime);
					var ready = new CountDownLatch(3);
					java.util.concurrent.Callable<Boolean> rotate = () -> {
						ready.countDown();
						assertTrue(ready.await(10, TimeUnit.SECONDS));
						return provider.rotateSeed(credentialKind, credential, legacyId, nextId);
					};
					try (var pool = Executors.newFixedThreadPool(3)) {
						var check = pool.submit(() -> race(signIn, flow, credential, digits, ready));
						var one = pool.submit(rotate);
						var two = pool.submit(rotate);
						assertNotEquals(one.get(15, TimeUnit.SECONDS), two.get(15, TimeUnit.SECONDS));
						assertTrue(check.get(15, TimeUnit.SECONDS));
					}
					var beforeSetupRotation = emf.callInTransaction(em -> em.find(TotpSetup.class, pending.id()));
					BEFORE_COMMIT.set(() -> {
						EM.get().flush();
						throw new IllegalStateException("Fixture setup rotation rollback");
					});
					assertThrows(IllegalStateException.class, () -> provider.rotateSeed(setupKind, pending.id(), legacyId, nextId));
					emf.runInTransaction(em -> {
						var row = em.find(TotpSetup.class, pending.id());
						assertEquals(legacyId, row.getSeedKeyId());
						assertTrue(Arrays.equals(beforeSetupRotation.getSeedNonce(), row.getSeedNonce()));
						assertTrue(Arrays.equals(beforeSetupRotation.getEncryptedSeed(), row.getEncryptedSeed()));
					});
					assertTrue(provider.rotateSeed(setupKind, pending.id(), legacyId, nextId));
					assertTrue(provider.rotateSeed(setupKind, recoverySetup.id(), legacyId, nextId));
					assertFalse(provider.rotateSeed(setupKind, pending.id(), legacyId, nextId));
					emf.runInTransaction(em -> {
						var row = em.find(TotpCredential.class, credential);
						assertEquals(nextId, row.getSeedKeyId());
						assertFalse(Arrays.equals(nonce, row.getSeedNonce()));
						assertFalse(Arrays.equals(ciphertext, row.getEncryptedSeed()));
						assertEquals(nextTime.getEpochSecond() / 30, row.getLastAcceptedStep());
						assertEquals(time, row.getCreatedAt());
						var setup = em.find(TotpSetup.class, pending.id());
						assertEquals(nextId, setup.getSeedKeyId());
						assertEquals(subject, setup.getSubject().getId());
						assertEquals(pending.expiresAt(), setup.getExpiresAt());
					});
				}
				var now = new java.util.concurrent.atomic.AtomicReference<>(nextTime);
				configuration = new TotpProvider.Configuration(nextId, Map.of(nextId, nextKey), new Clock() {
					@Override public ZoneId getZone() { return ZoneOffset.UTC; }
					@Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant(), zone); }
					@Override public Instant instant() { return now.get(); }
				});
				Arrays.fill(nextKey, (byte) 0);
				try (var cdi = rotationFixture().initialize()) {
					cdi.select(FixtureClock.class).get().set(nextTime);
					var provider = cdi.select(TotpProvider.class).get();
					var signIn = cdi.select(SignIn.class).get();
					assertFalse(provider.rotateSeed(TotpProvider.SeedRow.CREDENTIAL, credential, legacyId, nextId));
					assertFalse(signIn.check(APP, passwordFlow(signIn), null, TotpProvider.KEY, credential, code(seed, nextTime)));
					var later = nextTime.plusSeconds(30);
					now.set(later);
					cdi.select(FixtureClock.class).get().set(later);
					var flow = passwordFlow(signIn);
					assertTrue(signIn.check(APP, flow, null, TotpProvider.KEY, credential, code(seed, later)));
					assertTrue(signIn.finish(APP, flow, null).isPresent());
					var directory = cdi.select(Directory.class).get();
					var recovery = cdi.select(RecoveryEnrollments.class).get();
					var recoveryDigits = code(recoverySeed, later);
					assertTrue(recovery.confirm(APP, TotpProvider.KEY, null, recoveryOffer.handle(), recoverySetup.id(), recoveryDigits));
					assertFalse(recovery.confirm(APP, TotpProvider.KEY, null, recoveryOffer.handle(), recoverySetup.id(), recoveryDigits));
					var replacement = directory.replaceSecondFactor(subject, credential, TotpProvider.KEY,
						new TotpProvider.Confirmation(pending.id(), code(pendingSeed, later)));
					assertEquals(nextId, emf.callInTransaction(em -> em.find(TotpCredential.class, replacement).getSeedKeyId()));
					var badSetup = provider.beginSetup(subject);
					var badSeed = new Base32().decode(badSetup.base32Secret());
					try {
						emf.runInTransaction(em -> em.find(TotpSetup.class, badSetup.id()).setSeedKeyId(legacyId));
						var confirmation = new TotpProvider.Confirmation(badSetup.id(), code(badSeed, later));
						assertThrows(IllegalStateException.class, () -> directory.replaceSecondFactor(subject, replacement, TotpProvider.KEY, confirmation));
						assertThrows(IllegalStateException.class, () -> provider.rotateSeed(TotpProvider.SeedRow.SETUP, badSetup.id(), legacyId, nextId));
						emf.runInTransaction(em -> {
							assertNull(em.find(SubjectCredential.class, replacement).getRevokedAt());
							assertEquals(legacyId, em.find(TotpSetup.class, badSetup.id()).getSeedKeyId());
						});
					}
					finally {
						Arrays.fill(badSeed, (byte) 0);
					}
				}
			}
			finally {
				Arrays.fill(seed, (byte) 0);
				Arrays.fill(pendingSeed, (byte) 0);
				Arrays.fill(recoverySeed, (byte) 0);
				BEFORE_COMMIT.set(null);
			}
		}
		finally {
			Arrays.fill(legacyKey, (byte) 0);
			Arrays.fill(nextKey, (byte) 0);
		}
	}

	@ParameterizedTest(name = "confirmation commits first: {0}")
	@ValueSource(booleans = {true, false})
	@Timeout(60)
	void rotationAndConfirmationUseCommittedSetup(boolean confirmationFirst) throws Exception {
		var db = disposablePostgres();
		AuthMigrations.configure(db, "public").migrate();
		TotpMigrations.configure(db, "public").migrate();
		var legacyId = TotpProvider.Configuration.LEGACY_KEY_ID;
		var nextId = "race-next";
		var legacyKey = new SecureRandom().generateSeed(32);
		var nextKey = new SecureRandom().generateSeed(32);
		// Directory provisioning uses wall time for activation, including the recovery subject.
		var time = Instant.ofEpochSecond((Instant.now().getEpochSecond() / 30 + 5) * 30 + 5);
		var held = new CountDownLatch(1);
		var release = new java.util.concurrent.CompletableFuture<Void>();
		var waiting = new CountDownLatch(1);
		var observeLock = new java.util.concurrent.atomic.AtomicBoolean();
		var firstSetupSql = new java.util.concurrent.atomic.AtomicReference<String>();
		org.hibernate.resource.jdbc.spi.StatementInspector inspect = sql -> {
			if (observeLock.get() && sql.contains("subject_totp_setups")) {
				firstSetupSql.compareAndSet(null, sql);
				if ((sql.contains(" for update") || sql.contains(" for no key update")) && observeLock.compareAndSet(true, false)) {
					waiting.countDown();
				}
			}
			return sql;
		};
		try (var emf = Persistence.createEntityManagerFactory("nabu-auth-totp-test", Map.of(
				"jakarta.persistence.nonJtaDataSource", db, "hibernate.session_factory.statement_inspector", inspect))) {
			factory = emf;
			UUID subject;
			TotpProvider.Setup setup;
			configuration = new TotpProvider.Configuration(legacyKey, Clock.fixed(time, ZoneOffset.UTC));
			try (var cdi = rotationFixture().initialize()) {
				cdi.select(FixtureClock.class).get().set(time);
				cdi.select(Catalog.class).get().reconcile();
				var directory = cdi.select(Directory.class).get();
				subject = directory.provision(null, null, USER);
				usePassword(chars -> directory.enroll(subject, PasswordProvider.KEY, chars));
				setup = cdi.select(TotpProvider.class).get().beginSetup(subject);
			}
			var seed = new Base32().decode(setup.base32Secret());
			var now = new java.util.concurrent.atomic.AtomicReference<>(time);
			configuration = new TotpProvider.Configuration(nextId, Map.of(legacyId, legacyKey, nextId, nextKey), new Clock() {
				@Override public ZoneId getZone() { return ZoneOffset.UTC; }
				@Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant(), zone); }
				@Override public Instant instant() { return now.get(); }
			});
			try (var cdi = rotationFixture().initialize(); var pool = Executors.newFixedThreadPool(2)) {
				var clock = cdi.select(FixtureClock.class).get();
				clock.set(time);
				var directory = cdi.select(Directory.class).get();
				var provider = cdi.select(TotpProvider.class).get();
				var digits = code(seed, time);
				var confirmation = new TotpProvider.Confirmation(setup.id(), digits);
				java.util.concurrent.Callable<UUID> confirm = () -> directory.enrollSecondFactor(subject, TotpProvider.KEY, confirmation);
				java.util.concurrent.Callable<Boolean> rotate = () -> provider.rotateSeed(TotpProvider.SeedRow.SETUP, setup.id(), legacyId, nextId);
				var firstEnvelope = new java.util.concurrent.atomic.AtomicReference<TotpCredential>();
				BEFORE_COMMIT.set(() -> {
					var em = EM.get();
					em.flush();
					if (confirmationFirst) {
						assertNull(em.find(TotpSetup.class, setup.id()));
						firstEnvelope.set(em.createQuery("select c from TotpCredential c", TotpCredential.class).getSingleResult());
					}
					else {
						assertEquals(nextId, em.find(TotpSetup.class, setup.id()).getSeedKeyId());
					}
					held.countDown();
					release.orTimeout(10, TimeUnit.SECONDS).join();
				});
				java.util.concurrent.Future<UUID> confirmed;
				java.util.concurrent.Future<Boolean> rotated;
				try {
					if (confirmationFirst) {
						confirmed = pool.submit(confirm);
						assertTrue(held.await(10, TimeUnit.SECONDS), "Confirmation must flush its delete first");
						observeLock.set(true);
						rotated = pool.submit(rotate);
					}
					else {
						rotated = pool.submit(rotate);
						assertTrue(held.await(10, TimeUnit.SECONDS), "Rotation must flush its update first");
						observeLock.set(true);
						confirmed = pool.submit(confirm);
					}
					assertTrue(waiting.await(10, TimeUnit.SECONDS), "Second transaction must reach the setup row lock before release");
				}
				finally {
					release.complete(null);
				}
				assertEquals(!confirmationFirst, rotated.get(15, TimeUnit.SECONDS));
				var credential = confirmed.get(15, TimeUnit.SECONDS);
				assertTrue(firstSetupSql.get().startsWith("select id from subject_totp_setups "),
					"The waiter must lock the physical setup row before its first ORM load");
				emf.runInTransaction(em -> {
					assertNull(em.find(TotpSetup.class, setup.id()));
					var row = em.createQuery("select c from TotpCredential c", TotpCredential.class).getSingleResult();
					assertEquals(credential, row.getId());
					assertEquals(nextId, row.getSeedKeyId());
					assertEquals(time.getEpochSecond() / 30, row.getLastAcceptedStep());
					if (confirmationFirst) {
						assertTrue(Arrays.equals(firstEnvelope.get().getEncryptedSeed(), row.getEncryptedSeed()));
						assertTrue(Arrays.equals(firstEnvelope.get().getSeedNonce(), row.getSeedNonce()));
					}
				});
				directory.forceLoginMfaAndRevoke(subject);
				var signIn = cdi.select(SignIn.class).get();
				assertFalse(signIn.check(APP, passwordFlow(signIn), null, TotpProvider.KEY, credential, digits));
				var later = time.plusSeconds(60);
				now.set(later);
				clock.set(later);
				var flow = passwordFlow(signIn);
				assertTrue(signIn.check(APP, flow, null, TotpProvider.KEY, credential, code(seed, later)));
				assertTrue(signIn.finish(APP, flow, null).isPresent());
			}
			finally {
				Arrays.fill(seed, (byte) 0);
				BEFORE_COMMIT.set(null);
			}
		}
		finally {
			Arrays.fill(legacyKey, (byte) 0);
			Arrays.fill(nextKey, (byte) 0);
		}
	}

	private static Weld rotationFixture() {
		return new Weld().disableDiscovery().addBeanClasses(Catalog.class, Directory.class, SignIn.class, LoginThrottle.class,
			DatabaseAttemptLimiter.class, FixtureClock.baseBean(), FixtureClock.class, PasswordProvider.class, TotpProvider.class,
			LocalTransaction.class, Beans.class, RecoveryEnrollments.class, ExistingFactor.class);
	}

	@Test
	@Timeout(120)
	void enrollmentRestRequiresFreshProofAndTheOriginalSession() throws Exception {
		var db = disposablePostgres();
		var core = AuthMigrations.configure(db, "public");
		var totp = TotpMigrations.configure(db, "public");
		assertEquals(1, core.migrate().migrationsExecuted);
		assertEquals(1, totp.migrate().migrationsExecuted);
		assertEquals(0, core.migrate().migrationsExecuted);
		assertEquals(0, totp.migrate().migrationsExecuted);
		core.validate();
		totp.validate();
		try (var emf = Persistence.createEntityManagerFactory("nabu-auth-totp-test", Map.of(
				"jakarta.persistence.nonJtaDataSource", db, "jakarta.persistence.schema-generation.database.action", "validate"))) {
			factory = emf;
			try (var cdi = new Weld().disableDiscovery().addBeanClasses(Catalog.class, Directory.class, SignIn.class, LoginThrottle.class,
					DatabaseAttemptLimiter.class, FixtureClock.baseBean(), FixtureClock.class, PasswordProvider.class, TotpProvider.class,
					LocalTransaction.class, Beans.class, ExistingFactor.class, RecoveryEnrollments.class).initialize()) {
				var clock = cdi.select(FixtureClock.class).get();
				var key = new byte[32];
				new SecureRandom().nextBytes(key);
				configuration = new TotpProvider.Configuration("fixture-http", Map.of("fixture-http", key), new Clock() {
					@Override public ZoneId getZone() { return ZoneOffset.UTC; }
					@Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant(), zone); }
					@Override public Instant instant() { return clock.read(); }
				});
				Arrays.fill(key, (byte) 0);
				cdi.select(Catalog.class).get().reconcile();
				var directory = cdi.select(Directory.class).get();
				var signIn = cdi.select(SignIn.class).get();
				var password = new Directory.Requirement(1, Factor.KNOWLEDGE, PasswordProvider.KEY.name(), 90, Set.of(PasswordProvider.KEY));
				var fresh = List.of(new Directory.EvidencePath(false, List.of(password)));
				var reused = List.of(new Directory.EvidencePath(false, List.of(new Directory.Requirement(1, Factor.KNOWLEDGE,
					PasswordProvider.KEY.name(), 600, Set.of(PasswordProvider.KEY), true, false))));
				var alternatives = List.of(reused.getFirst(), fresh.getFirst());
				var policy = directory.publishPolicy("test.totp-enrollment", Map.of("login", fresh,
					"totp-setup", alternatives, "totp-confirm", alternatives), null);
				var denied = directory.publishPolicy("test.totp-enrollment-denied", Map.of("login", fresh, "totp-setup", reused), null);
				var user = directory.provision(policy, null, USER);
				var other = directory.provision(denied, null, "denied-fixture");
				usePassword(chars -> directory.enroll(user, PasswordProvider.KEY, chars));
				usePassword(chars -> directory.enroll(other, PasswordProvider.KEY, chars));
				clock.set(Instant.now().plusSeconds(2).truncatedTo(java.time.temporal.ChronoUnit.SECONDS));
				var recovery = cdi.select(RecoveryEnrollments.class).get();
				verifyRecoveryRollback(recovery, directory, clock);
				verifyRecoveryBindings(recovery, directory, signIn, clock);
				var admissions = new java.util.concurrent.atomic.AtomicInteger();
				var app = SignIn.Boundary.builder(APP.audience(), 600, 900).realms(Set.of(), true).refresh(600)
					.loginEnrollment(TotpProvider.KEY, null).loginAdmissionFilter(context -> {
						admissions.incrementAndGet();
						return be.nabu.authn.api.LoginAdmissionFilter.Decision.ALLOW;
					}).build();
				var oidc = new ProofProvider.Key("test.onboarding-oidc");
				var issuer = "https://oidc.example.invalid";
				directory.configureOidcProvider(oidc, issuer, "fixture-client");
				var federatedPolicy = directory.publishLoginPolicy("test.onboarding-oidc-policy", List.of(List.of(
					Directory.Requirement.providerLogin(1, oidc, 90), new Directory.Requirement(2, Factor.KNOWLEDGE,
						PasswordProvider.KEY.name(), 90, Set.of(PasswordProvider.KEY)))));
				var federatedSubject = directory.provision(federatedPolicy, null, "onboarding-federated");
				usePassword(chars -> directory.enroll(federatedSubject, PasswordProvider.KEY, chars));
				directory.bindOidcIdentity(federatedSubject, oidc, issuer, "fixture-subject");
				var federatedApp = SignIn.Boundary.builder(APP.audience(), 600, 900).realms(Set.of(), true)
					.loginEnrollment(TotpProvider.KEY, null).build();
				var federated = signIn.acceptOidc(federatedApp, null,
					new SignIn.VerifiedOidc(oidc, issuer, "fixture-client", "fixture-subject", clock.read(), null, null), Set.of(PasswordProvider.KEY));
				assertNotNull(federated.flow());
				directory.setLoginMfaMandated(federatedSubject, true);
				var incomplete = (SignIn.LoginProgress) usePassword(chars -> signIn.submitDirectLoginProof(federatedApp, federated.flow(), null,
					PasswordProvider.KEY, chars, Set.of(PasswordProvider.KEY, TotpProvider.KEY)));
				assertNull(incomplete.tokens());
				assertFalse(incomplete.enrollmentRequired());
				assertFalse(incomplete.directContinuation());
				assertTrue(signIn.startLoginEnrollment(federatedApp, federated.flow(), null, TotpProvider.KEY).isEmpty());
				var browserOrigin = java.net.URI.create("https://fixture.example.invalid");
				var transport = new be.nabu.authn.rest.TokenTransport(browserOrigin);
				var second = signIn.finish(app, passwordFlow(signIn), null).orElseThrow();
				var deniedFlow = signIn.begin(app, "denied-fixture", null).orElseThrow();
				assertTrue((boolean) usePassword(chars -> signIn.check(app, deniedFlow, null, PasswordProvider.KEY, null, chars)));
				var deniedBearer = signIn.finish(app, deniedFlow, null).orElseThrow();
				var methods = Set.of(PasswordProvider.KEY, TotpProvider.KEY);
				var provider = cdi.select(TotpProvider.class).get();
				var resource = new TotpEnrollmentResource(signIn, provider, app, new TotpEnrollmentResource.Configuration("totp-setup", "totp-confirm"), methods, transport.credentials());
				var config = new org.glassfish.jersey.server.ResourceConfig().registerInstances(resource,
					new TotpLoginEnrollmentResource(signIn, app, transport),
					new be.nabu.authn.rest.OperationProofResource(signIn, app, methods, transport.credentials()),
					new be.nabu.authn.rest.LoginResource(signIn, app, TotpProvider.KEY, methods, Runnable::run, () -> null, transport),
					new be.nabu.authn.rest.RefreshResource(signIn, app, transport));
				var server = org.glassfish.jersey.jdkhttp.JdkHttpServerFactory.createHttpServer(java.net.URI.create("http://127.0.0.1:0/"), config, false);
				try (var handlers = Executors.newVirtualThreadPerTaskExecutor(); var client = java.net.http.HttpClient.newHttpClient()) {
					server.setExecutor(handlers);
					server.start();
					try {
						var http = new EnrollmentHttp(client, "http://127.0.0.1:" + server.getAddress().getPort() + "/api/auth/", browserOrigin);
						var journeys = List.of("user-journey", "admin-journey", "retired-journey");
						for (var name : journeys) {
							clock.set(Instant.now().plusSeconds(2).truncatedTo(java.time.temporal.ChronoUnit.MICROS));
							var journey = directory.provision(policy, null, name);
							usePassword(chars -> directory.enroll(journey, PasswordProvider.KEY, chars));
							var loginBody = jakarta.json.Json.createObjectBuilder().add("username", name)
								.add("method", PasswordProvider.KEY.name()).add("password", PASSWORD).build().toString();
							var old = http.browserPost("login", browserOrigin, null, loginBody);
							assertEquals(200, old.statusCode());
							var oldBearer = http.active(old);
							var oldIdentity = signIn.validate(app, oldBearer, null).orElseThrow();
							var oldCookies = old.headers().allValues("Set-Cookie").stream()
								.filter(cookie -> !cookie.startsWith(be.nabu.authn.rest.TokenTransport.ACTIVE_COOKIE + "="))
								.map(cookie -> cookie.split(";", 2)[0]).collect(java.util.stream.Collectors.joining("; "));
							if (name.equals("user-journey")) {
								directory.setLoginMfaRequired(journey, true);
							}
							else {
								directory.setLoginMfaMandated(journey, true);
							}
							if (name.equals("retired-journey")) {
								var trusted = cdi.select(TotpProvider.class).get().beginSetup(journey);
								var seed = new Base32().decode(trusted.base32Secret());
								var factor = directory.enrollSecondFactor(journey, TotpProvider.KEY,
									new TotpProvider.Confirmation(trusted.id(), code(seed, clock.read())));
								var active = http.browserPost("login", browserOrigin, null, loginBody);
								assertEquals("continue", http.json(active.body()).getString("status"));
								directory.revokeCredential(journey, factor);
								// Retirement uses wall time; observe the committed effective timestamp.
								var revokedAt = emf.callInTransaction(em -> em.find(SubjectCredential.class, factor).getRevokedAt());
								if (revokedAt.isAfter(clock.read())) {
									clock.set(revokedAt);
								}
							}
							assertEquals(oldIdentity, signIn.validate(app, oldBearer, null).orElseThrow());
							var priorRefresh = http.browserPost("refresh", browserOrigin, oldCookies, null);
							assertEquals(200, priorRefresh.statusCode());
							assertEquals(oldIdentity, signIn.validate(app, http.active(priorRefresh), null).orElseThrow());
							var missingMode = SignIn.Boundary.builder(app.audience(), 600, 900).realms(Set.of(), true)
								.loginEnrollment(TotpProvider.KEY, "missing-enrollment-mode").build();
							var missingFlow = signIn.begin(missingMode, name, null).orElseThrow();
							assertTrue((boolean) usePassword(chars -> signIn.check(missingMode, missingFlow, null, PasswordProvider.KEY, null, chars)));
							assertFalse(signIn.startLoginProof(missingMode, missingFlow, null, null,
								be.nabu.authn.api.AsyncProofProvider.Purpose.SECOND_STEP, methods).enrollmentRequired());
							var calls = admissions.get();
							var stalled = http.browserPost("login", browserOrigin, null, loginBody);
							assertEquals(202, stalled.statusCode());
							assertTrue(stalled.headers().allValues("Set-Cookie").isEmpty());
							var progress = http.json(stalled.body());
							assertEquals("enrollment_required", progress.getString("status"));
							assertEquals(calls, admissions.get());
							var flow = progress.getString("flow");
							var flowBody = jakarta.json.Json.createObjectBuilder().add("flow", flow).build().toString();
							var stage = "mfa/totp/login/";
							var foreign = SignIn.Boundary.builder("test.foreign-enrollment", 600, 900).realms(Set.of(), true)
								.loginEnrollment(TotpProvider.KEY, null).build();
							assertTrue(signIn.startLoginEnrollment(foreign, flow, null, TotpProvider.KEY).isEmpty());
							assertTrue(signIn.startLoginEnrollment(missingMode, flow, null, TotpProvider.KEY).isEmpty());
							assertTrue(signIn.finishSession(app, flow, null).isEmpty());
							assertTrue(signIn.validate(app, flow, null).isEmpty());
							assertEquals(403, http.browserPost(stage + "setup", java.net.URI.create("https://wrong.invalid"), null, flowBody).statusCode());
							assertEquals(201, http.browserPost(stage + "setup", browserOrigin, null, flowBody).statusCode());
							assertEquals(403, http.browserPost(stage + "setup", browserOrigin, null, flowBody).statusCode());
							assertEquals(204, http.browserPost(stage + "cancel", browserOrigin, null, flowBody).statusCode());
							assertEquals(403, http.browserPost(stage + "setup", browserOrigin, null, flowBody).statusCode());
							var restart = http.browserPost("login", browserOrigin, null, loginBody);
							assertEquals("enrollment_required", http.json(restart.body()).getString("status"));
							var nextFlow = http.json(restart.body()).getString("flow");
							var restartedBody = jakarta.json.Json.createObjectBuilder().add("flow", nextFlow).build().toString();
							var setupReply = http.browserPost(stage + "setup", browserOrigin, null, restartedBody);
							assertEquals(201, setupReply.statusCode());
							assertTrue(setupReply.headers().allValues("Set-Cookie").isEmpty());
							var payload = http.json(setupReply.body());
							var seed = new Base32().decode(payload.getString("secret"));
							var confirmation = jakarta.json.Json.createObjectBuilder().add("flow", nextFlow)
								.add("setupId", payload.getString("setupId")).add("code", code(seed, clock.read())).build().toString();
							try (var clients = Executors.newVirtualThreadPerTaskExecutor()) {
								var first = clients.submit(() -> http.browserPost(stage + "confirm", browserOrigin, null, confirmation));
								var secondReply = clients.submit(() -> http.browserPost(stage + "confirm", browserOrigin, null, confirmation));
								var results = List.of(first.get(15, TimeUnit.SECONDS), secondReply.get(15, TimeUnit.SECONDS));
								assertEquals(List.of(202, 403), results.stream().map(java.net.http.HttpResponse::statusCode).sorted().toList());
								assertTrue(results.stream().allMatch(reply -> reply.headers().allValues("Set-Cookie").isEmpty()));
							}
							assertEquals(403, http.browserPost(stage + "confirm", browserOrigin, null, confirmation).statusCode());
							assertEquals(calls, admissions.get());
							var finishBody = jakarta.json.Json.createObjectBuilder().add("flow", nextFlow)
								.add("code", code(seed, clock.read())).build().toString();
							assertEquals(403, http.browserPost(stage + "finish", browserOrigin, null, finishBody).statusCode());
							clock.set(clock.read().plusSeconds(30));
							var finalProof = jakarta.json.Json.createObjectBuilder().add("flow", nextFlow)
								.add("code", code(seed, clock.read())).build().toString();
							try (var clients = Executors.newVirtualThreadPerTaskExecutor()) {
								var first = clients.submit(() -> http.browserPost(stage + "finish", browserOrigin, null, finalProof));
								var secondReply = clients.submit(() -> http.browserPost(stage + "finish", browserOrigin, null, finalProof));
								var results = List.of(first.get(15, TimeUnit.SECONDS), secondReply.get(15, TimeUnit.SECONDS));
								assertEquals(List.of(200, 403), results.stream().map(java.net.http.HttpResponse::statusCode).sorted().toList());
								var winner = results.stream().filter(reply -> reply.statusCode() == 200).findFirst().orElseThrow();
								assertEquals(2, signIn.validate(app, http.active(winner), null).orElseThrow().proofs().size());
							}
							assertEquals(403, http.browserPost(stage + "finish", browserOrigin, null, finalProof).statusCode());
							assertEquals(calls + 1, admissions.get());
							assertEquals(oldIdentity, signIn.validate(app, oldBearer, null).orElseThrow());
						}

						var login = http.browserPost("login", browserOrigin, null, jakarta.json.Json.createObjectBuilder()
							.add("username", USER).add("method", PasswordProvider.KEY.name()).add("password", PASSWORD).build().toString());
						assertEquals(200, login.statusCode());
						var token = http.active(login);
						var cookies = login.headers().allValues("Set-Cookie");
						assertEquals(3, cookies.size());
						var refreshCookies = cookies.stream().filter(cookie -> !cookie.startsWith(be.nabu.authn.rest.TokenTransport.ACTIVE_COOKIE + "=")).map(cookie -> cookie.split(";", 2)[0])
							.collect(java.util.stream.Collectors.joining("; "));
						var originalIdentity = signIn.validate(app, token, null).orElseThrow();
						var setupPath = "mfa/totp/setup";
						var confirmPath = "mfa/totp/confirm";
						http.terminal(http.post(setupPath, null, null, ""), 401, "authentication_required");
						http.terminal(http.post(setupPath, deniedBearer, null, ""), 403, "policy_denied");
						assertEquals(0L, (long) emf.callInTransaction(em -> em.createQuery("select count(s) from TotpSetup s where s.authentication.enrollmentScope is null", Long.class).getSingleResult()));
						assertEquals(SignIn.Outcome.ALLOWED,
							signIn.authorize(app, token, null, "totp-setup", "nabu.mfa.totp.setup", null).outcome());
						var start = http.step(setupPath, token, "");
						assertEquals(SignIn.Outcome.DENIED,
							signIn.authorize(app, token, null, "totp-setup", "nabu.mfa.totp.setup", start).outcome());
						var otherStart = http.step(setupPath, token, "");
						assertEquals(0L, (long) emf.callInTransaction(em -> em.createQuery("select count(s) from TotpSetup s where s.authentication.enrollmentScope is null", Long.class).getSingleResult()));
						var starts = http.compete(setupPath, token, "", start, otherStart);
						assertEquals(List.of(201, 409), starts.stream().map(java.net.http.HttpResponse::statusCode).sorted().toList());
						assertEquals(1L, (long) emf.callInTransaction(em -> em.createQuery("select count(s) from TotpSetup s where s.authentication.enrollmentScope is null", Long.class).getSingleResult()));
						var setup = starts.stream().filter(reply -> reply.statusCode() == 201).findFirst().orElseThrow();
						http.terminal(starts.stream().filter(reply -> reply.statusCode() == 409).findFirst().orElseThrow(), 409, "setup-unavailable");
						var json = http.json(setup.body());
						var id = UUID.fromString(json.getString("setupId"));
						http.terminal(http.post(setupPath, token, start, ""), 403, "policy_denied");
						var secret = new Base32().decode(json.getString("secret"));
						var body = http.confirmation(id, code(secret, clock.read()));
						assertEquals(403, http.post(confirmPath, deniedBearer, null, body).statusCode());
						assertEquals(403, http.post(confirmPath, second, http.step(confirmPath, second, body), body).statusCode());
						assertEquals(0, (int) emf.callInTransaction(em -> em.find(TotpSetup.class, id).getConfirmationAttempts()));
						clock.set(clock.read().plusSeconds(120));
						body = http.confirmation(id, code(secret, clock.read()));
						var operation = "nabu.mfa.totp.confirm:" + id;
						assertEquals(SignIn.Outcome.ALLOWED, signIn.authorize(app, token, null, "totp-confirm", operation, null).outcome());
						var oldChallenge = http.step(confirmPath, token, body);
						var refreshed = http.browserPost("refresh", browserOrigin, refreshCookies, null);
						assertEquals(200, refreshed.statusCode());
						var derived = http.active(refreshed);
						assertEquals(originalIdentity, signIn.validate(app, derived, null).orElseThrow());
						http.terminal(http.post(confirmPath, derived, oldChallenge, body), 403, "policy_denied");
						assertEquals(0, (int) emf.callInTransaction(em -> em.find(TotpSetup.class, id).getConfirmationAttempts()));
						var challenge = http.step(confirmPath, derived, body);
						assertEquals(SignIn.Outcome.DENIED, signIn.authorize(app, derived, null, "totp-confirm", operation, challenge).outcome());
						var competingChallenge = http.step(confirmPath, derived, body);
						http.terminal(http.post(confirmPath, derived, challenge, http.confirmation(UUID.randomUUID(), code(secret, clock.read()))),
							403, "policy_denied");
						ROLLBACK_ENROLLMENT.set(true);
						assertEquals(500, http.post(confirmPath, derived, challenge, body).statusCode());
						assertEquals(0, (int) emf.callInTransaction(em -> em.find(TotpSetup.class, id).getConfirmationAttempts()));
						assertEquals(0L, (long) emf.callInTransaction(em -> em.createQuery("select count(c) from TotpCredential c where c.credential.subject.id = :user", Long.class).setParameter("user", user).getSingleResult()));
						var confirmations = http.compete(confirmPath, derived, body, challenge, competingChallenge);
						assertEquals(List.of(204, 403), confirmations.stream().map(java.net.http.HttpResponse::statusCode).sorted().toList());
						assertNull(emf.callInTransaction(em -> em.find(TotpSetup.class, id)));
						assertEquals(403, http.post(confirmPath, derived, challenge, body).statusCode());
						assertEquals(1L, (long) emf.callInTransaction(em -> em.createQuery("select count(c) from TotpCredential c where c.credential.subject.id = :user", Long.class).setParameter("user", user).getSingleResult()));
						assertFalse((boolean) emf.callInTransaction(em -> em.find(Subject.class, user).isLoginMfaRequired()));
						assertEquals(originalIdentity, signIn.validate(app, derived, null).orElseThrow());

						var passwordAndTotp = directory.publishLoginPolicy("test.http-totp", List.of(List.of(password,
							new Directory.Requirement(2, Factor.POSSESSION, TotpProvider.STRENGTH, 90, Set.of(TotpProvider.KEY)))));
						directory.assignPolicy(user, passwordAndTotp);
						clock.set(clock.read().plusSeconds(30));
						var pending = http.browserPost("login", browserOrigin, null, jakarta.json.Json.createObjectBuilder()
							.add("username", USER).add("method", PasswordProvider.KEY.name()).add("password", PASSWORD).build().toString());
						assertEquals(202, pending.statusCode());
						assertTrue(pending.headers().allValues("Set-Cookie").isEmpty());
						assertEquals(Set.of("flow", "status"), http.json(pending.body()).keySet());
						var proof = jakarta.json.Json.createObjectBuilder().add("flow", http.json(pending.body()).getString("flow"))
							.add("method", TotpProvider.KEY.name()).add("response", code(secret, clock.read())).build().toString();
						var noCsrf = java.net.http.HttpRequest.newBuilder(java.net.URI.create(http.origin() + "login/proofs"))
							.header("Origin", browserOrigin.toString()).header("Content-Type", "application/json")
							.POST(java.net.http.HttpRequest.BodyPublishers.ofString(proof)).build();
						http.terminal(client.send(noCsrf, java.net.http.HttpResponse.BodyHandlers.ofString()), 403, "csrf_rejected");
						var totpLogin = http.browserPost("login/proofs", browserOrigin, null, proof);
						assertEquals(200, totpLogin.statusCode());
						assertEquals(2, signIn.validate(app, http.active(totpLogin), null).orElseThrow().proofs().size());

						var limitUser = directory.provision(policy, null, "limit-fixture");
						usePassword(chars -> directory.enroll(limitUser, PasswordProvider.KEY, chars));
						var limitFlow = signIn.begin(app, "limit-fixture", null).orElseThrow();
						assertTrue((boolean) usePassword(chars -> signIn.check(app, limitFlow, null, PasswordProvider.KEY, null, chars)));
						var limitToken = signIn.finish(app, limitFlow, null).orElseThrow();
						var limitSetup = http.json(http.post(setupPath, limitToken, http.step(setupPath, limitToken, ""), "").body());
						var limitId = UUID.fromString(limitSetup.getString("setupId"));
						var limitSecret = new Base32().decode(limitSetup.getString("secret"));
						for (int i = 0; i < 5; i++) {
							if (i == 3) {
								clock.set(clock.read().plusSeconds(120));
							}
							var wrong = http.confirmation(limitId, wrongCode(code(limitSecret, clock.read()), code(limitSecret, clock.read().minusSeconds(30))));
							assertEquals(403, http.post(confirmPath, limitToken, http.step(confirmPath, limitToken, wrong), wrong).statusCode());
						}
						assertEquals(5, (int) emf.callInTransaction(em -> em.find(TotpSetup.class, limitId).getConfirmationAttempts()));
						var correct = http.confirmation(limitId, code(limitSecret, clock.read()));
						assertEquals(403, http.post(confirmPath, limitToken, http.step(confirmPath, limitToken, correct), correct).statusCode());
						clock.set(Instant.parse(limitSetup.getString("expiresAt")));
						var newSetupResponse = http.post(setupPath, limitToken, http.step(setupPath, limitToken, ""), "");
						assertEquals(201, newSetupResponse.statusCode());
						var newSetup = http.json(newSetupResponse.body());
						var expiryId = UUID.fromString(newSetup.getString("setupId"));
						var expirySeed = new Base32().decode(newSetup.getString("secret"));
						clock.set(Instant.parse(newSetup.getString("expiresAt")));
						assertEquals(0, (int) emf.callInTransaction(em -> em.find(TotpSetup.class, expiryId).getConfirmationAttempts()));
						var timedOut = http.confirmation(expiryId, code(expirySeed, clock.read()));
						assertEquals(403, http.post(confirmPath, limitToken, http.step(confirmPath, limitToken, timedOut), timedOut).statusCode());
						assertEquals(0, (int) emf.callInTransaction(em -> em.find(TotpSetup.class, expiryId).getConfirmationAttempts()));
						verifyEnrollmentStateHttp(emf, clock, directory, signIn, provider, app, transport, browserOrigin, handlers, client, fresh);
						verifyNamedLoginEnrollment(emf, clock, directory, signIn, transport, browserOrigin, handlers, client);
					}
					finally {
						ROLLBACK_ENROLLMENT.set(false);
						server.stop(0);
					}
				}
			}
		}
	}

	private static void verifyNamedLoginEnrollment(EntityManagerFactory emf, FixtureClock clock, Directory directory, SignIn signIn,
			be.nabu.authn.rest.TokenTransport transport, java.net.URI browserOrigin,
			java.util.concurrent.Executor handlers, java.net.http.HttpClient client) throws Exception {
		var password = new Directory.Requirement(1, Factor.KNOWLEDGE, PasswordProvider.KEY.name(), 600, Set.of(PasswordProvider.KEY));
		var primary = new Directory.Requirement(2, Factor.POSSESSION, ExistingFactor.KEY.name(), 600, Set.of(ExistingFactor.KEY));
		var totp = new Directory.Requirement(2, Factor.POSSESSION, TotpProvider.STRENGTH, 600, Set.of(TotpProvider.KEY));
		var none = new Directory.EvidencePath(false, MfaEnrollmentState.NONE, List.of(password));
		var present = new Directory.EvidencePath(false, MfaEnrollmentState.PRESENT, List.of(password, totp));
		var mode = "login-enrollment";
		var policy = directory.publishPolicy("test.named-login-enrollment", Map.of("login", List.of(none, present), mode, List.of(
			new Directory.EvidencePath(false, MfaEnrollmentState.NONE, List.of(password, primary)),
			new Directory.EvidencePath(false, MfaEnrollmentState.PRESENT, List.of(password, totp)))), null);
		var app = SignIn.Boundary.builder("test.named-enrollment", 600, 900).realms(Set.of(), true).refresh(900)
			.loginEnrollment(TotpProvider.KEY, mode).build();
		var methods = Set.of(PasswordProvider.KEY, ExistingFactor.KEY, TotpProvider.KEY);
		var config = new org.glassfish.jersey.server.ResourceConfig().registerInstances(new TotpLoginEnrollmentResource(signIn, app, transport),
			new be.nabu.authn.rest.LoginResource(signIn, app, null, methods, Runnable::run, () -> null, transport));
		var server = org.glassfish.jersey.jdkhttp.JdkHttpServerFactory.createHttpServer(java.net.URI.create("http://127.0.0.1:0/"), config, false);
		server.setExecutor(handlers);
		server.start();
		try {
			var http = new EnrollmentHttp(client, "http://127.0.0.1:" + server.getAddress().getPort() + "/api/auth/", browserOrigin);
			var stage = "mfa/totp/login/";
			for (var name : List.of("named-success", "named-setup-expiry", "named-binding-expiry", "named-flow-expiry", "named-issuance-expiry", "named-commit-gap", "named-setup-write-expiry")) {
				var startedAt = clock.read();
				var subject = directory.provision(policy, null, name);
				usePassword(chars -> directory.enroll(subject, PasswordProvider.KEY, chars));
				directory.enroll(subject, ExistingFactor.KEY, ExistingFactor.RESPONSE);
				directory.setLoginMfaRequired(subject, true);
				var initial = http.browserPost("login", browserOrigin, null, jakarta.json.Json.createObjectBuilder()
					.add("username", name).add("method", PasswordProvider.KEY.name()).add("password", PASSWORD).build().toString());
				assertEquals(202, initial.statusCode());
				var progress = http.json(initial.body());
				assertEquals("continue", progress.getString("status"));
				var flow = progress.getString("flow");
				var flowId = UUID.fromString(flow.substring(0, 36));
				var deadline = emf.callInTransaction(em -> em.find(SubjectAuthentication.class, flowId).getExpiresAt());
				assertEquals(startedAt.plusSeconds(600), deadline);
				var flowBody = jakarta.json.Json.createObjectBuilder().add("flow", flow).build();
				assertEquals(403, http.browserPost(stage + "setup", browserOrigin, null, flowBody.toString()).statusCode());
				if (name.equals("named-success")) {
					var purpose = be.nabu.authn.api.AsyncProofProvider.Purpose.SECOND_STEP;
					var unoffered = Set.of(PasswordProvider.KEY, TotpProvider.KEY);
					var unavailable = signIn.startLoginProof(app, flow, null, null, purpose, unoffered);
					assertFalse(unavailable.directContinuation());
					assertFalse(unavailable.enrollmentRequired());
					assertFalse(signIn.submitDirectLoginProof(app, flow, null, ExistingFactor.KEY, ExistingFactor.RESPONSE, unoffered).enrollmentRequired());
					var absent = new ProofProvider.Key("test.absent-proof");
					assertFalse(signIn.submitDirectLoginProof(app, flow, null, absent, ExistingFactor.RESPONSE, Set.of(absent)).enrollmentRequired());
				}
				var primaryProof = jakarta.json.Json.createObjectBuilder(flowBody).add("method", ExistingFactor.KEY.name()).add("response", ExistingFactor.RESPONSE).build().toString();
				var ready = http.browserPost("login/proofs", browserOrigin, null, primaryProof);
				assertEquals(202, ready.statusCode());
				assertEquals("enrollment_required", http.json(ready.body()).getString("status"));
				assertEquals(flow, http.json(ready.body()).getString("flow"));
				assertTrue(signIn.startLoginEnrollment(app, flow, null, ExistingFactor.KEY).isEmpty());
				if (name.equals("named-flow-expiry")) {
					clock.set(deadline.minusSeconds(30));
				}
				if (name.equals("named-setup-write-expiry")) {
					AFTER_FLUSH.set(() -> clock.set(deadline));
				}
				var setup = http.browserPost(stage + "setup", browserOrigin, null, flowBody.toString());
				if (name.equals("named-setup-write-expiry")) {
					assertEquals(403, setup.statusCode());
					assertNull(AFTER_FLUSH.get());
					assertEquals(0L, (long) emf.callInTransaction(em -> em.createQuery("select count(s) from TotpSetup s where s.authentication.id = :flow", Long.class)
						.setParameter("flow", flowId).getSingleResult()));
					assertUnissued(emf, flowId, 2);
					continue;
				}
				assertEquals(201, setup.statusCode());
				var setupData = http.json(setup.body());
				var setupId = UUID.fromString(setupData.getString("setupId"));
				var seed = new Base32().decode(setupData.getString("secret"));
				try {
					var confirmedCode = code(seed, clock.read());
					var confirm = jakarta.json.Json.createObjectBuilder(flowBody).add("setupId", setupId.toString()).add("code", confirmedCode).build().toString();
					if (name.equals("named-setup-expiry")) {
						AFTER_FLUSH.set(() -> clock.set(Instant.parse(setupData.getString("expiresAt"))));
					}
					else if (name.equals("named-binding-expiry")) {
						// The provider flush succeeds, but setup expires while core flushes the binding.
						var setupDeadline = Instant.parse(setupData.getString("expiresAt"));
						AFTER_FLUSH.set(() -> AFTER_FLUSH.set(() -> clock.set(setupDeadline.plusSeconds(1))));
					}
					else if (name.equals("named-flow-expiry")) {
						assertEquals(deadline, Instant.parse(setupData.getString("expiresAt")));
						AFTER_FLUSH.set(() -> clock.set(deadline));
					}
					var confirmation = http.browserPost(stage + "confirm", browserOrigin, null, confirm);
					assertNull(AFTER_FLUSH.get());
					assertTrue(confirmation.headers().allValues("Set-Cookie").isEmpty());
					if (Set.of("named-setup-expiry", "named-binding-expiry", "named-flow-expiry").contains(name)) {
						assertEquals(403, confirmation.statusCode());
						emf.runInTransaction(em -> {
							assertEquals(0, em.find(TotpSetup.class, setupId).getConfirmationAttempts());
							assertNull(em.find(SubjectAuthentication.class, flowId).getEnrolledCredential());
							assertEquals(0L, em.createQuery("select count(c) from SubjectCredential c where c.subject.id = :id and c.secondFactor", Long.class)
								.setParameter("id", subject).getSingleResult());
						});
						assertUnissued(emf, flowId, 2);
						continue;
					}
					assertEquals(202, confirmation.statusCode());
					assertUnissued(emf, flowId, 2);
					assertNull(emf.callInTransaction(em -> em.find(TotpSetup.class, setupId)));
					assertEquals(403, http.browserPost(stage + "finish", browserOrigin, null,
						jakarta.json.Json.createObjectBuilder(flowBody).add("code", confirmedCode).build().toString()).statusCode());
					clock.set(startedAt.plusSeconds(30));
					while (code(seed, clock.read()).equals(confirmedCode)) {
						clock.set(clock.read().plusSeconds(30));
					}
					if (name.equals("named-issuance-expiry")) {
						AFTER_FLUSH.set(() -> clock.set(deadline));
					}
					else if (name.equals("named-commit-gap")) {
						AFTER_FLUSH.set(() -> {
							clock.set(deadline.minusNanos(1));
							BEFORE_COMMIT.set(() -> clock.set(deadline.plusSeconds(1)));
						});
					}
					var finish = http.browserPost(stage + "finish", browserOrigin, null,
						jakarta.json.Json.createObjectBuilder(flowBody).add("code", code(seed, clock.read())).build().toString());
					assertNull(AFTER_FLUSH.get());
					assertNull(BEFORE_COMMIT.get());
					if (name.equals("named-commit-gap")) {
						assertEquals(deadline.plusSeconds(1), clock.read());
					}
					if (name.equals("named-issuance-expiry")) {
						assertEquals(403, finish.statusCode());
						assertTrue(finish.headers().allValues("Set-Cookie").isEmpty());
						assertUnissued(emf, flowId, 3);
						long acceptedStep = emf.callInTransaction(em -> em.find(TotpCredential.class,
							em.find(SubjectAuthentication.class, flowId).getEnrolledCredential().getId()).getLastAcceptedStep());
						assertEquals(startedAt.getEpochSecond() / 30, acceptedStep);
					}
					else {
						assertEquals(200, finish.statusCode());
						assertEquals(2, signIn.validate(app, http.active(finish), null).orElseThrow().proofs().size());
						assertEquals(MfaEnrollmentState.PRESENT, emf.callInTransaction(em -> em.find(SubjectAuthentication.class, flowId)
							.getAcceptedPath().getMfaEnrollmentState()));
					}
				}
				finally {
					Arrays.fill(seed, (byte) 0);
				}
			}
		}
		finally {
			AFTER_FLUSH.set(null);
			BEFORE_COMMIT.set(null);
			server.stop(0);
		}
	}

	private static void assertUnissued(EntityManagerFactory emf, UUID flowId, long proofs) {
		emf.runInTransaction(em -> {
			var auth = em.find(SubjectAuthentication.class, flowId);
			assertNull(auth.getSucceededAt());
			assertNull(auth.getFailedAt());
			assertNull(auth.getAcceptedPath());
			assertEquals(proofs, em.createQuery("select count(p) from SubjectAuthenticationProof p where p.authentication = :auth", Long.class)
				.setParameter("auth", auth).getSingleResult());
			assertEquals(0L, em.createQuery("select count(t) from SubjectToken t where t.authentication = :auth", Long.class)
				.setParameter("auth", auth).getSingleResult());
		});
	}

	private static void verifyEnrollmentStateHttp(EntityManagerFactory emf, FixtureClock clock, Directory directory, SignIn signIn,
			TotpProvider provider, SignIn.Boundary app, be.nabu.authn.rest.TokenTransport transport, java.net.URI browserOrigin,
			java.util.concurrent.Executor handlers, java.net.http.HttpClient client, List<Directory.EvidencePath> login) throws Exception {
		var password = new Directory.Requirement(1, Factor.KNOWLEDGE, PasswordProvider.KEY.name(), 60, Set.of(PasswordProvider.KEY), true, false);
		var existing = new Directory.Requirement(2, Factor.POSSESSION, ExistingFactor.KEY.name(), 90, Set.of(ExistingFactor.KEY));
		var newTotp = new Directory.Requirement(2, Factor.POSSESSION, TotpProvider.STRENGTH, 90, Set.of(TotpProvider.KEY));
		var none = new Directory.EvidencePath(false, MfaEnrollmentState.NONE, List.of(password));
		var present = new Directory.EvidencePath(false, MfaEnrollmentState.PRESENT, List.of(password, existing, newTotp));
		var policy = directory.publishPolicy("test.http-enrollment-state", Map.of("login", login,
			"state-setup", List.of(none, present), "state-confirm", List.of(none, present)), 400);
		var racePolicy = directory.publishPolicy("test.http-enrollment-race", Map.of("login", login,
			"state-setup", List.of(none), "state-confirm", List.of(none)), null);
		var first = directory.provision(policy, null, "state-first");
		var additional = directory.provision(policy, null, "state-additional");
		var racing = directory.provision(racePolicy, null, "state-race");
		for (var subject : List.of(first, additional, racing)) {
			usePassword(chars -> directory.enroll(subject, PasswordProvider.KEY, chars));
		}
		directory.enrollSecondFactor(additional, ExistingFactor.KEY, ExistingFactor.RESPONSE);
		var methods = Set.of(PasswordProvider.KEY, ExistingFactor.KEY, TotpProvider.KEY);
		var resource = new TotpEnrollmentResource(signIn, provider, app,
			new TotpEnrollmentResource.Configuration("state-setup", "state-confirm", false), methods, transport.credentials());
		var config = new org.glassfish.jersey.server.ResourceConfig().registerInstances(resource,
			new be.nabu.authn.rest.OperationProofResource(signIn, app, methods, transport.credentials()),
			new be.nabu.authn.rest.LoginResource(signIn, app, TotpProvider.KEY, methods, Runnable::run, () -> null, transport));
		var server = org.glassfish.jersey.jdkhttp.JdkHttpServerFactory.createHttpServer(java.net.URI.create("http://127.0.0.1:0/"), config, false);
		server.setExecutor(handlers);
		server.start();
		try {
			var http = new EnrollmentHttp(client, "http://127.0.0.1:" + server.getAddress().getPort() + "/api/auth/", browserOrigin);
			var setupPath = "mfa/totp/setup";
			var confirmPath = "mfa/totp/confirm";
			var firstToken = http.passwordLogin("state-first");
			var identity = signIn.validate(app, firstToken, null).orElseThrow();
			var setup = http.post(setupPath, firstToken, null, "");
			assertEquals(201, setup.statusCode());
			assertEquals(204, http.post(confirmPath, firstToken, null, http.setupResponse(setup, clock.read())).statusCode());
			assertEquals(identity, signIn.validate(app, firstToken, null).orElseThrow());

			var token = http.passwordLogin("state-additional");
			var start = http.challenge(setupPath, token, "", PasswordProvider.KEY, ExistingFactor.KEY);
			http.terminal(http.submit(token, start, TotpProvider.KEY, "000000"), 403, "policy_denied");
			assertEquals(204, http.submit(token, start, ExistingFactor.KEY, ExistingFactor.RESPONSE).statusCode());
			assertEquals(SignIn.Outcome.DENIED,
				signIn.authorize(app, token, null, "state-setup", "nabu.mfa.totp.setup", start).outcome());
			var anotherSetup = http.post(setupPath, token, start, "");
			assertEquals(201, anotherSetup.statusCode());
			clock.set(clock.read().plusSeconds(60));
			var body = http.setupResponse(anotherSetup, clock.read());
			http.terminal(http.post(confirmPath, token, start, body), 403, "policy_denied");
			var confirm = http.challenge(confirmPath, token, body, PasswordProvider.KEY, ExistingFactor.KEY);
			var newCode = http.json(body).getString("code");
			http.terminal(http.submit(token, confirm, TotpProvider.KEY, newCode), 403, "policy_denied");
			assertEquals(204, http.submit(token, confirm, ExistingFactor.KEY, ExistingFactor.RESPONSE).statusCode());
			assertEquals(confirm, http.post(confirmPath, token, confirm, body).headers().firstValue("Nabu-Auth-Challenge").orElseThrow());
			assertEquals(204, http.submit(token, confirm, PasswordProvider.KEY, PASSWORD).statusCode());
			assertEquals(204, http.post(confirmPath, token, confirm, body).statusCode());

			var raceToken = http.passwordLogin("state-race");
			var raceSetup = http.post(setupPath, raceToken, null, "");
			assertEquals(201, raceSetup.statusCode());
			var raceBody = http.setupResponse(raceSetup, clock.read());
			var raceId = UUID.fromString(http.json(raceBody).getString("setupId"));
			// The directory writer holds the subject lock while the HTTP confirmation reaches authorization.
			try (var clients = Executors.newVirtualThreadPerTaskExecutor()) {
				var writerLocked = new CountDownLatch(1);
				var atAuthorization = new CountDownLatch(1);
				ENROLLMENT_RACE.set(atAuthorization);
				BEFORE_FIXTURE_ENROLLMENT.set(() -> {
					writerLocked.countDown();
					try {
						assertTrue(atAuthorization.await(10, TimeUnit.SECONDS));
					}
					catch (InterruptedException exception) {
						System.getLogger(TotpLoginTest.class.getName()).log(System.Logger.Level.ERROR, "Interrupted enrollment race", exception);
						Thread.currentThread().interrupt();
						throw new AssertionError(exception);
					}
				});
				try {
					var writer = clients.submit(() -> directory.enrollSecondFactor(racing, ExistingFactor.KEY, ExistingFactor.RESPONSE));
					assertTrue(writerLocked.await(10, TimeUnit.SECONDS));
					var response = clients.submit(() -> http.post(confirmPath, raceToken, null, raceBody));
					assertNotNull(writer.get(15, TimeUnit.SECONDS));
					http.terminal(response.get(15, TimeUnit.SECONDS), 403, "policy_denied");
				}
				finally {
					BEFORE_FIXTURE_ENROLLMENT.set(null);
					ENROLLMENT_RACE.set(null);
				}
			}
			assertEquals(0, (int) emf.callInTransaction(em -> em.find(TotpSetup.class, raceId).getConfirmationAttempts()));
			assertEquals(1L, (long) emf.callInTransaction(em -> em.createQuery("select count(c) from SubjectCredential c where c.subject.id = :subject and c.secondFactor = true", Long.class)
				.setParameter("subject", racing).getSingleResult()));
			clock.set(identity.authenticatedAt().plusSeconds(400));
			assertTrue(signIn.validate(app, firstToken, null).isEmpty());
		}
		finally {
			server.stop(0);
		}
	}

	@Test
	@Timeout(60)
	void passwordResetLeavesSeparateTotpRecoveryAvailableWithNewPassword() throws Exception {
		var db = disposablePostgres();
		AuthMigrations.configure(db, "public").migrate();
		TotpMigrations.configure(db, "public").migrate();
		try (var emf = Persistence.createEntityManagerFactory("nabu-auth-totp-test", Map.of(
				"jakarta.persistence.nonJtaDataSource", db, "jakarta.persistence.schema-generation.database.action", "validate"))) {
			factory = emf;
			try (var cdi = rotationFixture().addBeanClasses(PasswordResets.class, PhoneContactType.class).initialize()) {
				var clock = cdi.select(FixtureClock.class).get();
				// Test-local key; no delivery or network provider is installed.
				var seedKey = new byte[32];
				new SecureRandom().nextBytes(seedKey);
				try {
					configuration = new TotpProvider.Configuration(seedKey, new Clock() {
						@Override public ZoneId getZone() { return ZoneOffset.UTC; }
						@Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant(), zone); }
						@Override public Instant instant() { return clock.read(); }
					});
				}
				finally {
					Arrays.fill(seedKey, (byte) 0);
				}
				cdi.select(Catalog.class).get().reconcile();
				var admin = cdi.select(Directory.class).get();
				var reset = cdi.select(PasswordResets.class).get();
				var recovery = cdi.select(RecoveryEnrollments.class).get();
				var subject = admin.provision(null, null, "reset-then-recover");
				usePassword(chars -> admin.enroll(subject, PasswordProvider.KEY, chars));
				var existing = admin.enrollSecondFactor(subject, ExistingFactor.KEY, ExistingFactor.RESPONSE);
				var code = admin.regenerateRecoveryCodes(subject).getFirst();
				var contactId = emf.callInTransaction(em -> {
					var contact = new SubjectContact();
					contact.setSubject(em.getReference(Subject.class, subject));
					contact.setType(em.createQuery("select t from ContactType t where t.name = :name", ContactType.class)
						.setParameter("name", PhoneContactType.NAME).getSingleResult());
					em.persist(contact);
					em.persist(new SubjectContactPhone(contact, "+12025550123"));
					em.flush();
					em.createNativeQuery("update subject_contacts set verified_at = created_at where id = :id")
						.setParameter("id", contact.getId()).executeUpdate();
					return contact.getId();
				});
				clock.set(Instant.now().plusSeconds(2).truncatedTo(java.time.temporal.ChronoUnit.MICROS));
				admin.activateContactLoginAlias(subject, contactId);
				assertTrue(usePassword(chars -> recovery.setup(APP, TotpProvider.KEY, null, "+1 (202) 555-0123", code, chars)).isEmpty());
				var oldOffer = usePassword(chars -> recovery.setup(APP, TotpProvider.KEY, null, "RESET-THEN-RECOVER", code, chars)).orElseThrow();
				var oldSetup = (TotpProvider.Setup) oldOffer.setup();
				reset.designate(subject, contactId);
				var delivery = reset.issue(APP, null, subject).orElseThrow();
				var replacement = "fixture replacement passphrase".toCharArray();
				try {
					assertTrue(reset.redeem(APP, null, delivery.token(), replacement));
					var signIn = cdi.select(SignIn.class).get();
					assertTrue(signIn.validate(APP, delivery.token(), null).isEmpty());
					assertTrue(usePassword(chars -> recovery.setup(APP, TotpProvider.KEY, null, "reset-then-recover", code, chars)).isEmpty());
					var oldSeed = new Base32().decode(oldSetup.base32Secret());
					try {
						assertFalse(recovery.confirm(APP, TotpProvider.KEY, null, oldOffer.handle(), oldSetup.id(), code(oldSeed, clock.read())));
					}
					finally {
						Arrays.fill(oldSeed, (byte) 0);
					}
					var offer = recovery.setup(APP, TotpProvider.KEY, null, "reset-then-recover", code, replacement).orElseThrow();
					var setup = (TotpProvider.Setup) offer.setup();
					var seed = new Base32().decode(setup.base32Secret());
					try {
						assertTrue(recovery.confirm(APP, TotpProvider.KEY, null, offer.handle(), setup.id(), code(seed, clock.read())));
					}
					finally {
						Arrays.fill(seed, (byte) 0);
					}
				}
				finally {
					Arrays.fill(replacement, '\0');
				}
				emf.runInTransaction(em -> {
					assertNull(em.find(SubjectCredential.class, existing).getRevokedAt());
					assertNotNull(em.find(SubjectToken.class, UUID.fromString(code.substring(0, 36))).getConsumedAt());
					assertEquals(0L, (long) em.createQuery("select count(t) from SubjectToken t where t.type <> 'recovery'", Long.class).getSingleResult());
				});
			}
		}
	}

	private static void verifyRecoveryRollback(RecoveryEnrollments recovery, Directory directory, FixtureClock clock) throws Exception {
		var subject = directory.provision(null, null, "recovery-rollback");
		usePassword(chars -> directory.enroll(subject, PasswordProvider.KEY, chars));
		var original = directory.enrollSecondFactor(subject, ExistingFactor.KEY, ExistingFactor.RESPONSE);
		var code = directory.regenerateRecoveryCodes(subject).getFirst();
		var codeId = UUID.fromString(code.substring(0, 36));
		var offer = usePassword(chars -> recovery.setup(APP, TotpProvider.KEY, null, "recovery-rollback", code, chars)).orElseThrow();
		var setup = (TotpProvider.Setup) offer.setup();
		var seed = new Base32().decode(setup.base32Secret());
		var started = clock.read();
		try {
			var digits = code(seed, started);
			assertThrows(IllegalArgumentException.class, () -> directory.enrollSecondFactor(subject, TotpProvider.KEY,
				new TotpProvider.Confirmation(setup.id(), digits)));
			assertFalse(recovery.confirm(APP, ExistingFactor.KEY, null, offer.handle(), setup.id(), digits));
			assertFalse(recovery.confirm(new SignIn.Boundary("test.other-audience", Set.of(), true, SignIn.DeviceMode.OFF, 600, 120),
				TotpProvider.KEY, null, offer.handle(), setup.id(), digits));
			// Shift the clock at the second flush, after the provider's successful proof and staged activation.
			AFTER_FLUSH.set(() -> AFTER_FLUSH.set(() -> clock.set(setup.expiresAt())));
			assertThrows(be.nabu.authn.api.LoginEnrollmentProvider.Expired.class,
				() -> recovery.confirm(APP, TotpProvider.KEY, null, offer.handle(), setup.id(), digits));
			assertNull(AFTER_FLUSH.get());
			factory.runInTransaction(em -> {
				assertNull(em.find(SubjectToken.class, codeId).getConsumedAt());
				assertEquals(0, em.find(TotpSetup.class, setup.id()).getConfirmationAttempts());
			});
			assertEquals(1, recovery.expire());
			assertNull(factory.callInTransaction(em -> em.find(TotpSetup.class, setup.id())));
			clock.set(started);
			var retry = usePassword(chars -> recovery.setup(APP, TotpProvider.KEY, null, "recovery-rollback", code, chars)).orElseThrow();
			var replacement = (TotpProvider.Setup) retry.setup();
			var retrySeed = new Base32().decode(replacement.base32Secret());
			try {
				assertTrue(recovery.confirm(APP, TotpProvider.KEY, null, retry.handle(), replacement.id(), code(retrySeed, clock.read())));
			}
			finally {
				Arrays.fill(retrySeed, (byte) 0);
			}
			factory.runInTransaction(em -> {
				assertNotNull(em.find(SubjectToken.class, codeId).getConsumedAt());
				assertNull(em.find(SubjectCredential.class, original).getRevokedAt());
			});
		}
		finally {
			clock.set(started);
			AFTER_FLUSH.set(null);
			Arrays.fill(seed, (byte) 0);
		}
	}

	private static void verifyRecoveryBindings(RecoveryEnrollments recovery, Directory directory, SignIn signIn, FixtureClock clock) throws Exception {
		// Provisioning uses the wall clock while recovery requires activation at the fixture clock.
		clock.set(Instant.now().minusSeconds(1).truncatedTo(java.time.temporal.ChronoUnit.MICROS));
		var subject = directory.provision(null, null, "recovery-bindings");
		usePassword(chars -> directory.enroll(subject, PasswordProvider.KEY, chars));
		var original = directory.enrollSecondFactor(subject, ExistingFactor.KEY, ExistingFactor.RESPONSE);
		var code = directory.regenerateRecoveryCodes(subject).getFirst();
		var codeId = UUID.fromString(code.substring(0, 36));
		assertTrue(usePassword(chars -> recovery.setup(APP, TotpProvider.KEY, null, "recovery-bindings", code, chars)).isEmpty(),
			"A fixture clock behind subject activation reproduces the empty recovery setup");
		clock.set(Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MICROS));
		var realm = directory.createRealm("test.recovery-realm");
		var policy = directory.publishLoginPolicy("test.recovery-intervening", List.of(List.of(
			new Directory.Requirement(1, Factor.KNOWLEDGE, PasswordProvider.KEY.name(), 90, Set.of(PasswordProvider.KEY)))));
		var boundary = new SignIn.Boundary("test.recovery-bound", Set.of(), true, SignIn.DeviceMode.ON, 120, 120);
		var device = directory.createDevice();
		var flow = signIn.begin(boundary, "recovery-bindings", device).orElseThrow();
		assertTrue((boolean) usePassword(chars -> signIn.check(boundary, flow, device, PasswordProvider.KEY, null, chars)));
		assertTrue(signIn.finish(boundary, flow, device).isPresent());
		var deviceId = directory.recognizeDevice(device).orElseThrow();
		var changes = List.<Runnable>of(
				() -> { directory.assignPolicy(subject, policy); directory.assignPolicy(subject, null); },
				() -> { directory.assignRealm(subject, realm); directory.assignRealm(subject, null); },
				() -> {
					directory.assignRealm(subject, realm, Directory.RealmChange.REQUIRE_FRESH_LOGIN);
					factory.runInTransaction(em -> {
						assertEquals(0L, (long) em.createQuery("select count(r) from RecoveryEnrollment r where r.subjectId = :subject", Long.class)
							.setParameter("subject", subject).getSingleResult());
						var recoveryCode = em.find(SubjectToken.class, codeId);
						assertNull(recoveryCode.getConsumedAt());
						assertNull(recoveryCode.getRevokedAt());
					});
					directory.assignRealm(subject, null);
				},
				() -> { clock.set(clock.read().plusSeconds(1)); directory.revokeDeviceAssociation(subject, deviceId); });
		for (int index = 0; index < changes.size(); index++) {
			var offer = usePassword(chars -> recovery.setup(boundary, TotpProvider.KEY, device, "recovery-bindings", code, chars))
				.orElseThrow(() -> new AssertionError("Recovery setup after clock alignment must succeed"));
			var setup = (TotpProvider.Setup) offer.setup();
			var digits = code(new Base32().decode(setup.base32Secret()), clock.read());
			changes.get(index).run();
			assertFalse(recovery.confirm(boundary, TotpProvider.KEY, device, offer.handle(), setup.id(), digits));
			if (index == changes.size() - 1) {
				assertTrue(directory.recognizeDevice(device).isPresent());
				directory.readmitDeviceAssociation(subject, device);
				assertFalse(recovery.confirm(boundary, TotpProvider.KEY, device, offer.handle(), setup.id(), digits));
			}
			factory.runInTransaction(em -> {
				var recoveryCode = em.find(SubjectToken.class, codeId);
				assertNull(recoveryCode.getConsumedAt());
				assertNull(recoveryCode.getRevokedAt());
				assertEquals(1L, em.createQuery("select count(c) from SubjectCredential c where c.subject.id = :subject and c.secondFactor", Long.class)
					.setParameter("subject", subject).getSingleResult());
				assertNull(em.find(SubjectCredential.class, original).getRevokedAt());
			});
		}
		var offer = usePassword(chars -> recovery.setup(boundary, TotpProvider.KEY, null, "recovery-bindings", code, chars)).orElseThrow();
		var setup = (TotpProvider.Setup) offer.setup();
		directory.assignPolicy(subject, null);
		directory.assignRealm(subject, null);
		directory.assignRealm(subject, null, Directory.RealmChange.REQUIRE_FRESH_LOGIN);
		assertTrue(recovery.confirm(boundary, TotpProvider.KEY, device, offer.handle(), setup.id(),
			code(new Base32().decode(setup.base32Secret()), clock.read())));
	}

	@ApplicationScoped
	static class ExistingFactor implements ProofProvider {
		static final Key KEY = new Key("test.existing-factor");
		static final String RESPONSE = "fixture possession response";

		@Override public Descriptor descriptor() { return new Descriptor(KEY, null); }
		@Override public Optional<SecondFactor> secondFactor() { return Optional.of(new SecondFactor(Factor.POSSESSION, KEY.name())); }
		@Override public Optional<OperationProof> operationProof() { return Optional.of(new OperationProof(Factor.POSSESSION, KEY.name())); }
		@Override public void enroll(Credential credential, Object enrollment) {
			if (!RESPONSE.equals(enrollment)) {
				throw new IllegalArgumentException("Fixture enrollment rejected");
			}
			var before = BEFORE_FIXTURE_ENROLLMENT.get();
			if (before != null) {
				before.run();
			}
		}
		@Override public Optional<Evidence> verify(Check check, Object response) {
			return RESPONSE.equals(response) ? Optional.of(new Evidence(Factor.POSSESSION, KEY.name(), check.credential().id(), check.startedAt())) : Optional.empty();
		}
	}

	private record EnrollmentHttp(java.net.http.HttpClient client, String origin, java.net.URI browserOrigin) {
		String active(java.net.http.HttpResponse<String> reply) {
			assertEquals(Set.of("status"), json(reply.body()).keySet());
			return reply.headers().allValues("Set-Cookie").stream().filter(cookie -> cookie.startsWith(be.nabu.authn.rest.TokenTransport.ACTIVE_COOKIE + "="))
				.findFirst().orElseThrow().split(";", 2)[0].split("=", 2)[1];
		}

		java.net.http.HttpResponse<String> post(String path, String token, String challenge, String body) throws Exception {
			var request = java.net.http.HttpRequest.newBuilder(java.net.URI.create(origin + path)).header("Content-Type", "application/json")
				.POST(java.net.http.HttpRequest.BodyPublishers.ofString(body));
			if (token != null) {
				request.header("Cookie", be.nabu.authn.rest.TokenTransport.ACTIVE_COOKIE + "=" + token);
			}
			request.header("Origin", browserOrigin.toString()).header("Nabu-Auth-CSRF", "1");
			if (challenge != null) {
				request.header("Nabu-Auth-Challenge", challenge);
			}
			var response = client.send(request.build(), java.net.http.HttpResponse.BodyHandlers.ofString());
			assertEquals("no-store", response.headers().firstValue("Cache-Control").orElseThrow());
			return response;
		}

		java.net.http.HttpResponse<String> browserPost(String path, java.net.URI browserOrigin, String cookies, String body) throws Exception {
			var request = java.net.http.HttpRequest.newBuilder(java.net.URI.create(origin + path))
				.header("Origin", browserOrigin.toString()).header("Nabu-Auth-CSRF", "1");
			if (cookies != null) {
				request.header("Cookie", cookies);
			}
			if (body != null) {
				request.header("Content-Type", "application/json");
			}
			var response = client.send(request.POST(body == null ? java.net.http.HttpRequest.BodyPublishers.noBody()
				: java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(), java.net.http.HttpResponse.BodyHandlers.ofString());
			assertEquals("no-store", response.headers().firstValue("Cache-Control").orElseThrow());
			return response;
		}

		List<java.net.http.HttpResponse<String>> compete(String path, String token, String body, String first, String second) throws Exception {
			ENROLLMENT_RACE.set(new CountDownLatch(2));
			try (var clients = Executors.newVirtualThreadPerTaskExecutor()) {
				var one = clients.submit(() -> post(path, token, first, body));
				var two = clients.submit(() -> post(path, token, second, body));
				return List.of(one.get(15, TimeUnit.SECONDS), two.get(15, TimeUnit.SECONDS));
			}
			finally {
				ENROLLMENT_RACE.set(null);
			}
		}

		String passwordLogin(String username) throws Exception {
			var response = browserPost("login", browserOrigin, null, jakarta.json.Json.createObjectBuilder()
				.add("username", username).add("method", PasswordProvider.KEY.name()).add("password", PASSWORD).build().toString());
			assertEquals(200, response.statusCode());
			return active(response);
		}

		String setupResponse(java.net.http.HttpResponse<String> reply, Instant now) throws Exception {
			var setup = json(reply.body());
			var seed = new Base32().decode(setup.getString("secret"));
			try {
				return confirmation(UUID.fromString(setup.getString("setupId")), code(seed, now));
			}
			finally {
				Arrays.fill(seed, (byte) 0);
			}
		}

		java.net.http.HttpResponse<String> submit(String token, String challenge, ProofProvider.Key key, String response) throws Exception {
			return post("operation-proofs", token, challenge, jakarta.json.Json.createObjectBuilder()
				.add("method", key.name()).add("response", response).build().toString());
		}

		String step(String path, String token, String body) throws Exception {
			var challenge = challenge(path, token, body, PasswordProvider.KEY);
			terminal(submit(token, challenge, TotpProvider.KEY, "000000"), 403, "policy_denied");
			assertEquals(204, submit(token, challenge, PasswordProvider.KEY, PASSWORD).statusCode());
			return challenge;
		}

		String challenge(String path, String token, String body, ProofProvider.Key... methods) throws Exception {
			var response = post(path, token, null, body);
			assertEquals(401, response.statusCode());
			assertEquals("Bearer error=\"insufficient_user_authentication\"", response.headers().firstValue("WWW-Authenticate").orElseThrow());
			var rejection = json(response.body());
			assertEquals(Set.of("status", "allowedMethods"), rejection.keySet());
			assertEquals("step_up_required", rejection.getString("status"));
			assertEquals(Arrays.stream(methods).map(ProofProvider.Key::name).collect(java.util.stream.Collectors.toSet()),
				Set.copyOf(rejection.getJsonArray("allowedMethods").getValuesAs(jakarta.json.JsonString.class)
					.stream().map(jakarta.json.JsonString::getString).toList()));
			return response.headers().firstValue("Nabu-Auth-Challenge").orElseThrow();
		}

		void terminal(java.net.http.HttpResponse<String> reply, int status, String code) {
			assertEquals(status, reply.statusCode());
			assertEquals(jakarta.json.Json.createObjectBuilder().add("status", code).build(), json(reply.body()));
			assertTrue(reply.headers().firstValue("Nabu-Auth-Challenge").isEmpty());
			assertEquals(status == 401 ? java.util.Optional.of("Bearer") : java.util.Optional.empty(), reply.headers().firstValue("WWW-Authenticate"));
		}

		String confirmation(UUID id, String code) {
			return jakarta.json.Json.createObjectBuilder().add("setupId", id.toString()).add("code", code).build().toString();
		}

		jakarta.json.JsonObject json(String value) {
			try (var reader = jakarta.json.Json.createReader(new java.io.StringReader(value))) {
				return reader.readObject();
			}
		}
	}

	private static void verifySharedIdentity(EntityManagerFactory emf, UUID subjectId) {
		try (var em = emf.createEntityManager()) {
			var tx = em.getTransaction();
			tx.begin();
			try {
				var base = new SubjectCredential();
				base.setSubject(em.getReference(Subject.class, subjectId));
				base.setProvider(em.createQuery("select p from AuthenticationProvider p where p.name = :name", AuthenticationProvider.class)
					.setParameter("name", TotpProvider.KEY.name()).getSingleResult());
				base.setSecondFactor(true);
				var id = base.getId();
				var row = new TotpCredential(base);
				var createdAt = Instant.parse("2025-01-02T03:04:05.123456Z");
				row.setCreatedAt(createdAt);
				row.setSeedKeyId(TotpProvider.Configuration.LEGACY_KEY_ID);
				row.setSeedNonce(new byte[12]);
				row.setEncryptedSeed(new byte[36]);
				assertEquals(id, row.getId());
				assertSame(base, row.getCredential());

				em.persist(base);
				em.persist(row);
				em.flush();
				assertEquals(id, base.getId());
				assertEquals(id, row.getId());
				em.clear();
				var reloaded = em.find(TotpCredential.class, id);
				assertNotSame(row, reloaded);
				assertEquals(id, reloaded.getId());
				assertEquals(id, reloaded.getCredential().getId());
				assertEquals(createdAt, reloaded.getCreatedAt());
			}
			finally {
				tx.rollback();
			}
		}
	}

	private static String passwordFlow(SignIn signIn) {
		var flow = signIn.begin(APP, USER, null).orElseThrow();
		boolean accepted = usePassword(password -> signIn.check(APP, flow, null, PasswordProvider.KEY, null, password));
		assertTrue(accepted);
		return flow;
	}

	private static <T> T usePassword(java.util.function.Function<char[], T> action) {
		var password = PASSWORD.toCharArray();
		try {
			return action.apply(password);
		}
		finally {
			Arrays.fill(password, '\0');
		}
	}

	private static boolean race(SignIn signIn, String flow, UUID credential, String code, CountDownLatch ready) throws Exception {
		ready.countDown();
		assertTrue(ready.await(10, TimeUnit.SECONDS));
		var accepted = signIn.check(APP, flow, null, TotpProvider.KEY, credential, code);
		assertEquals(accepted, signIn.finish(APP, flow, null).isPresent());
		return accepted;
	}

	private static String code(byte[] seed, Instant when) throws Exception {
		var generator = new TimeBasedOneTimePasswordGenerator();
		return generator.generateOneTimePasswordString(new SecretKeySpec(seed, generator.getAlgorithm()), when);
	}

	private static String wrongCode(String a, String b) {
		return Stream.of("000000", "111111", "222222").filter(code -> !code.equals(a) && !code.equals(b)).findFirst().orElseThrow();
	}

	private static void verifyStored(PGSimpleDataSource db, UUID id, byte[] seed, Instant initial) throws Exception {
		try (var connection = db.getConnection(); var query = connection.prepareStatement("""
				select t.encrypted_seed, t.seed_nonce, t.last_accepted_step, t.created_at, c.second_factor, c.activated_at, c.contact_id,
					(select count(*) from subject_totp_setups) as pending
				from subject_credential_totp t join subject_credentials c on c.id = t.id where t.id = ?
				""")) {
			query.setObject(1, id);
			try (var row = query.executeQuery()) {
				assertTrue(row.next());
				var encrypted = row.getBytes("encrypted_seed");
				assertEquals(seed.length + 16, encrypted.length);
				assertFalse(Arrays.equals(seed, Arrays.copyOf(encrypted, seed.length)));
				assertEquals(12, row.getBytes("seed_nonce").length);
				assertEquals(initial.getEpochSecond() / 30, row.getLong("last_accepted_step"));
				assertEquals(initial, row.getObject("created_at", OffsetDateTime.class).toInstant());
				assertTrue(row.getBoolean("second_factor"));
				assertNotNull(row.getObject("activated_at"));
				assertNull(row.getObject("contact_id"));
				assertEquals(0, row.getInt("pending"));
			}
		}
	}
	private static PGSimpleDataSource disposablePostgres() throws Exception {
		var setting = System.getProperty("nabu.auth.test.pg.root");
		assumeTrue(setting != null, "Use scripts/verify.sh to launch the run-owned database");
		var root = Path.of(setting).toRealPath();
		var instance = Files.readAllLines(root.resolve("data/postmaster.pid"));
		assertEquals(root.resolve("data"), Path.of(instance.get(1)).toRealPath());
		var pg = new PGSimpleDataSource();
		pg.setServerNames(new String[] {"127.0.0.1"});
		pg.setPortNumbers(new int[] {Integer.parseInt(instance.get(3))});
		pg.setDatabaseName("postgres");
		pg.setUser("nabu_auth_fixture");
		pg.setPassword(Files.readString(root.resolve("password")).strip());
		try (var connection = pg.getConnection();
				var query = connection.createStatement();
				var guard = query.executeQuery( "select current_setting('data_directory'), current_user, (select count(*) from information_schema.tables where table_schema = 'public')")) {
			assertTrue(guard.next());
			assertEquals(root.resolve("data"), Path.of(guard.getString(1)).toRealPath());
			assertEquals("nabu_auth_fixture", guard.getString(2));
			assertEquals(0, guard.getInt(3));
		}
		var database = "totp_" + UUID.randomUUID().toString().replace("-", "");
		try (var connection = pg.getConnection(); var query = connection.createStatement()) {
			query.executeUpdate("create database " + database);
		}
		pg.setDatabaseName(database);
		return pg;
	}
	@Dependent
	static class Beans {
		@Produces
		@RequestScoped
		EntityManager em() {
			return (EntityManager) java.lang.reflect.Proxy.newProxyInstance(EntityManager.class.getClassLoader(),
				new Class<?>[] {EntityManager.class}, (proxy, method, args) -> {
					var result = java.lang.invoke.MethodHandles.publicLookup().unreflect(method).bindTo(EM.get())
						.invokeWithArguments(args == null ? new Object[0] : args);
					if ("flush".equals(method.getName())) {
						var after = AFTER_FLUSH.getAndSet(null);
						if (after != null) {
							after.run();
						}
					}
					return result;
				});
		}

		@Produces
		TotpProvider.Configuration totpConfiguration() {
			return configuration;
		}
	}

	@Interceptor
	@Priority(Interceptor.Priority.APPLICATION)
	@Transactional(Transactional.TxType.REQUIRES_NEW)
	static class LocalTransaction {
		@Inject
		private Instance<RequestContextController> requestControllers;

		@AroundInvoke
		Object transact(InvocationContext invocation) throws Exception {
			try (var controller = requestControllers.getHandle(); var em = factory.createEntityManager()) {
				var requests = controller.get();
				var tx = em.getTransaction();
				tx.begin();
				var previous = EM.get();
				EM.set(em);
				boolean activated = requests.activate();
				try {
					var race = ENROLLMENT_RACE.get();
					if (race != null && ("withFreshAuthorization".equals(invocation.getMethod().getName())
							|| "withPolicyAuthorization".equals(invocation.getMethod().getName()))) {
						race.countDown();
						assertTrue(race.await(10, TimeUnit.SECONDS), "Concurrent enrollment must reach the authorization boundary");
					}
					var result = invocation.proceed();
					if ("withFreshAuthorization".equals(invocation.getMethod().getName()) && ROLLBACK_ENROLLMENT.getAndSet(false)) {
						em.flush();
						throw new IllegalStateException("Fixture enrollment rollback");
					}
					var before = BEFORE_COMMIT.getAndSet(null);
					if (before != null) {
						before.run();
					}
					tx.commit();
					return result;
				}
				finally {
					if (tx.isActive()) {
						tx.rollback();
					}
					if (activated) {
						requests.deactivate();
					}
					EM.set(previous);
				}
			}
		}
	}
}
