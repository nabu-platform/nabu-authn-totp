package be.nabu.authn.totp.rest;

import be.nabu.authn.totp.TotpProvider;
import be.nabu.authn.LimiterUnavailable;
import be.nabu.authn.PasswordOverloaded;
import be.nabu.authn.RecoveryEnrollments;
import be.nabu.authn.SignIn;
import be.nabu.authn.api.LoginEnrollmentProvider;
import be.nabu.authn.api.ProofProvider.Key;
import be.nabu.authn.rest.ActiveCredentials;
import be.nabu.authn.rest.DeviceRequests;
import be.nabu.authn.rest.PolicyRuleFilter;
import be.nabu.authn.rest.TokenTransport;
import io.smallrye.common.annotation.Blocking;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.util.Arrays;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

/** Explicit host registration only. Mode names and direct methods come from trusted configuration. */
@Blocking
@Path("/api/auth/mfa/totp")
@Produces(MediaType.APPLICATION_JSON)
public class TotpEnrollmentResource {
	public static final String RECOVERY_HEADER = "Nabu-Auth-Recovery";
	private static final System.Logger LOG = System.getLogger(TotpEnrollmentResource.class.getName());
	private final SignIn signIn;
	private final TotpProvider provider;
	private final SignIn.Boundary boundary;
	private final ActiveCredentials credentials;
	private final String setupMode;
	private final String confirmMode;
	private final Set<Key> methods;
	private final boolean requireFreshProof;
	private final RecoveryEnrollments recovery;
	private final ActiveCredentials recoveryCsrf;

	public record Configuration(String setupMode, String confirmMode, boolean requireFreshProof, URI recoveryOrigin) {
		public Configuration(String setupMode, String confirmMode, boolean requireFreshProof) {
			this(setupMode, confirmMode, requireFreshProof, null);
		}

		public Configuration(String setupMode, String confirmMode) {
			this(setupMode, confirmMode, true);
		}
	}

	@Inject
	public TotpEnrollmentResource(SignIn signIn, TotpProvider provider, PolicyRuleFilter.Configuration policy, Configuration enrollment, RecoveryEnrollments recovery) {
		this(signIn, provider, policy.boundary(), enrollment, policy.directMethods(), policy.credentials(), recovery);
	}

	public TotpEnrollmentResource(SignIn signIn, TotpProvider provider, SignIn.Boundary boundary,
			String setupMode, String confirmMode, Set<Key> methods, ActiveCredentials credentials) {
		this(signIn, provider, boundary, new Configuration(setupMode, confirmMode), methods, credentials);
	}

	public TotpEnrollmentResource(SignIn signIn, TotpProvider provider, SignIn.Boundary boundary,
			Configuration enrollment, Set<Key> methods, ActiveCredentials credentials) {
		this(signIn, provider, boundary, enrollment, methods, credentials, null);
	}

	public TotpEnrollmentResource(SignIn signIn, TotpProvider provider, SignIn.Boundary boundary,
			Configuration enrollment, Set<Key> methods, ActiveCredentials credentials, RecoveryEnrollments recovery) {
		this.recovery = enrollment.recoveryOrigin() == null ? null : Objects.requireNonNull(recovery);
		this.recoveryCsrf = this.recovery == null ? null : new TokenTransport(enrollment.recoveryOrigin()).credentials();
		this.signIn = Objects.requireNonNull(signIn);
		this.provider = Objects.requireNonNull(provider);
		this.boundary = Objects.requireNonNull(boundary);
		this.credentials = Objects.requireNonNull(credentials).forProtectedRequests();
		this.setupMode = Objects.requireNonNull(enrollment.setupMode());
		this.confirmMode = Objects.requireNonNull(enrollment.confirmMode());
		this.requireFreshProof = enrollment.requireFreshProof();
		this.methods = Set.copyOf(methods);
	}

	@POST
	@Path("setup")
	public Response setup(InputStream body, @Context HttpHeaders headers) throws IOException {
		var request = headers.getRequestHeaders();
		var recoveryHeader = PolicyRuleFilter.single(request, RECOVERY_HEADER);
		var rejection = rejectUnsafe(request, recoveryHeader);
		if (rejection != null) {
			return rejection;
		}
		if (recoveryHeader != null) {
			if (recovery == null || !"1".equals(recoveryHeader) || mixedAuthorization(headers)) {
				return denied();
			}
			if (headers.getMediaType() == null || !MediaType.APPLICATION_JSON_TYPE.isCompatible(headers.getMediaType())) {
				return PolicyRuleFilter.reply(415, "invalid-request").build();
			}
			return recoverySetup(body, headers);
		}
		return authorized(headers, setupMode, "nabu.mfa.totp.setup", identity -> provider.beginSessionSetup(identity)
			.map(TotpEnrollmentResource::setupResponse).orElseGet(() -> PolicyRuleFilter.reply(409, "setup-unavailable").build()));
	}

	@POST
	@Path("confirm")
	@Consumes(MediaType.APPLICATION_JSON)
	public Response confirm(InputStream body, @Context HttpHeaders headers) throws IOException {
		var request = headers.getRequestHeaders();
		var recoveryHeader = PolicyRuleFilter.single(request, RECOVERY_HEADER);
		var rejection = rejectUnsafe(request, recoveryHeader);
		if (rejection != null) {
			return rejection;
		}
		if (recoveryHeader != null && (recovery == null || recoveryHeader.length() != 80 || mixedAuthorization(headers))) {
			return denied();
		}
		var bytes = body.readNBytes(257);
		try {
			if (bytes.length > 256) {
				return PolicyRuleFilter.reply(413, "invalid-request").build();
			}
			TotpProvider.Confirmation confirmation;
			try (var reader = Json.createReader(new ByteArrayInputStream(bytes))) {
				var json = reader.readObject();
				var id = json.getString("setupId", "");
				var code = json.getString("code", "");
				if (json.size() != 2 || !id.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}") || !code.matches("[0-9]{6}")) {
					return PolicyRuleFilter.reply(400, "invalid-request").build();
				}
				confirmation = new TotpProvider.Confirmation(UUID.fromString(id), code);
			}
			catch (JsonException | ClassCastException exception) {
				LOG.log(System.Logger.Level.DEBUG, "Invalid TOTP confirmation JSON");
				return PolicyRuleFilter.reply(400, "invalid-request").build();
			}
			if (recoveryHeader != null) {
				return recoveryResponse(() -> recovery.confirm(boundary, TotpProvider.KEY, DeviceRequests.presentedCredential(headers),
					recoveryHeader, confirmation.setupId(), confirmation.code()) ? confirmed() : denied());
			}
			return authorized(headers, confirmMode, "nabu.mfa.totp.confirm:" + confirmation.setupId(), identity ->
				provider.confirmSessionSetup(identity, confirmation)
					? confirmed() : denied());
		}
		finally {
			Arrays.fill(bytes, (byte) 0);
		}
	}

	private Response recoverySetup(InputStream body, HttpHeaders headers) throws IOException {
		var bytes = body.readNBytes(8193);
		try {
			if (bytes.length > 8192) {
				return PolicyRuleFilter.reply(413, "invalid-request").build();
			}
			try (var reader = Json.createReader(new ByteArrayInputStream(bytes))) {
				var json = reader.readObject();
				var username = json.getString("username", "");
				var code = json.getString("recoveryCode", "");
				var password = json.getString("password", "");
				if (json.size() != 3 || username.isEmpty() || username.length() > 128 || code.length() != 80
						|| password.isEmpty() || password.length() > 1024) {
					return PolicyRuleFilter.reply(400, "invalid-request").build();
				}
				var chars = password.toCharArray();
				try {
					return recoveryResponse(() -> recovery.setup(boundary, TotpProvider.KEY, DeviceRequests.presentedCredential(headers), username, code, chars)
						.map(start -> setupResponse((TotpProvider.Setup) start.setup(), start.handle())).orElseGet(TotpEnrollmentResource::denied));
				}
				finally {
					Arrays.fill(chars, '\0');
				}
			}
			catch (JsonException | ClassCastException exception) {
				LOG.log(System.Logger.Level.DEBUG, "Invalid recovery enrollment JSON");
				return PolicyRuleFilter.reply(400, "invalid-request").build();
			}
		}
		finally {
			Arrays.fill(bytes, (byte) 0);
		}
	}

	private Response rejectUnsafe(MultivaluedMap<String, String> request, String recoveryHeader) {
		if (recoveryHeader == null || recoveryCsrf == null) {
			return credentials.rejectUnsafe(request);
		}
		if (credentials.ambiguous(request)) {
			return PolicyRuleFilter.reply(400, ActiveCredentials.AMBIGUOUS).build();
		}
		return recoveryCsrf.rejectUnsafe(request);
	}

	private boolean mixedAuthorization(HttpHeaders headers) {
		var request = headers.getRequestHeaders();
		return credentials.read(request) != null || recoveryCsrf.read(request) != null
			|| request.containsKey(HttpHeaders.AUTHORIZATION) || request.containsKey(PolicyRuleFilter.CHALLENGE_HEADER);
	}

	private static Response recoveryResponse(java.util.function.Supplier<Response> action) {
		try {
			return action.get();
		}
		catch (LoginEnrollmentProvider.Expired exception) {
			LOG.log(System.Logger.Level.DEBUG, "Recovery setup expired before enrollment");
			return denied();
		}
		catch (PasswordOverloaded | LimiterUnavailable exception) {
			LOG.log(System.Logger.Level.DEBUG, "Recovery enrollment capacity unavailable");
			return PolicyRuleFilter.reply(503, "unavailable").build();
		}
		catch (RuntimeException exception) {
			LOG.log(System.Logger.Level.ERROR, "Recovery enrollment transaction failed ({0})", exception.getClass().getSimpleName());
			return PolicyRuleFilter.reply(500, "unavailable").build();
		}
	}

	private static Response denied() {
		return PolicyRuleFilter.reply(403, "denied").build();
	}

	private static Response confirmed() {
		return Response.noContent().header(HttpHeaders.CACHE_CONTROL, "no-store").build();
	}

	static Response setupResponse(TotpProvider.Setup setup) {
		return setupResponse(setup, null);
	}

	private static Response setupResponse(TotpProvider.Setup setup, String recoveryHandle) {
		var response = Response.status(201).header(HttpHeaders.CACHE_CONTROL, "no-store").type(MediaType.APPLICATION_JSON_TYPE);
		if (recoveryHandle != null) {
			response.header(RECOVERY_HEADER, recoveryHandle);
		}
		return response
			.entity(Json.createObjectBuilder().add("setupId", setup.id().toString()).add("secret", setup.base32Secret())
				.add("expiresAt", setup.expiresAt().toString()).build().toString()).build();
	}

	private Response authorized(HttpHeaders headers, String mode, String operation, Function<SignIn.Identity, Response> action) {
		try {
			var bearer = credentials.read(headers.getRequestHeaders());
			var device = DeviceRequests.presentedCredential(headers);
			var challenge = PolicyRuleFilter.single(headers.getRequestHeaders(), PolicyRuleFilter.CHALLENGE_HEADER);
			var result = requireFreshProof
				? signIn.withFreshAuthorization(boundary, bearer, device, mode, operation, challenge, methods, action)
				: signIn.withPolicyAuthorization(boundary, bearer, device, mode, operation, challenge, methods, action);
			return result.authorization().outcome() == SignIn.Outcome.ALLOWED ? result.result() : PolicyRuleFilter.rejected(result.authorization());
		}
		catch (LoginEnrollmentProvider.Expired expired) {
			LOG.log(System.Logger.Level.DEBUG, "TOTP setup expired before activation");
			return PolicyRuleFilter.reply(403, "denied").build();
		}
		catch (RuntimeException exception) {
			LOG.log(System.Logger.Level.ERROR, "TOTP enrollment transaction failed ({0})", exception.getClass().getSimpleName());
			return PolicyRuleFilter.reply(500, "unavailable").build();
		}
	}
}
