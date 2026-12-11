package be.nabu.authn.totp.rest;

import be.nabu.authn.totp.TotpProvider;
import be.nabu.authn.SignIn;
import be.nabu.authn.api.LoginEnrollmentProvider;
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
import jakarta.ws.rs.core.Response;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

/** Restricted enrollment is part of the standard login transport, not a protected operation. */
@Blocking
@Path("/api/auth/mfa/totp/login")
@Produces(MediaType.APPLICATION_JSON)
public class TotpLoginEnrollmentResource {
	private static final System.Logger LOG = System.getLogger(TotpLoginEnrollmentResource.class.getName());
	private final SignIn signIn;
	private final SignIn.Boundary boundary;
	private final TokenTransport transport;

	@Inject
	public TotpLoginEnrollmentResource(SignIn signIn, SignIn.Boundary boundary, TokenTransport transport) {
		this.signIn = Objects.requireNonNull(signIn);
		this.boundary = Objects.requireNonNull(boundary);
		this.transport = Objects.requireNonNull(transport);
	}

	@POST
	@Path("setup")
	@Consumes(MediaType.APPLICATION_JSON)
	public Response loginSetup(InputStream body, @Context HttpHeaders headers) throws IOException {
		return loginEnrollment(body, headers, "setup");
	}

	@POST
	@Path("confirm")
	@Consumes(MediaType.APPLICATION_JSON)
	public Response loginConfirm(InputStream body, @Context HttpHeaders headers) throws IOException {
		return loginEnrollment(body, headers, "confirm");
	}

	@POST
	@Path("cancel")
	@Consumes(MediaType.APPLICATION_JSON)
	public Response loginCancel(InputStream body, @Context HttpHeaders headers) throws IOException {
		return loginEnrollment(body, headers, "cancel");
	}

	@POST
	@Path("finish")
	@Consumes(MediaType.APPLICATION_JSON)
	public Response loginFinish(InputStream body, @Context HttpHeaders headers) throws IOException {
		return loginEnrollment(body, headers, "finish");
	}

	private Response loginEnrollment(InputStream body, HttpHeaders headers, String action) throws IOException {
		if (boundary.enrollment() == null || !TotpProvider.KEY.equals(boundary.enrollment().provider())) {
			return PolicyRuleFilter.reply(404, "unavailable").build();
		}
		var rejection = transport.credentials().rejectUnsafe(headers.getRequestHeaders());
		if (rejection != null) {
			return rejection;
		}
		var bytes = body.readNBytes(257);
		try {
			if (bytes.length > 256) {
				return PolicyRuleFilter.reply(413, "invalid-request").build();
			}
			try (var reader = Json.createReader(new ByteArrayInputStream(bytes))) {
				var json = reader.readObject();
				var flow = json.getString("flow", "");
				boolean confirm = action.equals("confirm");
				var id = confirm ? json.getString("setupId", "") : "";
				boolean finish = action.equals("finish");
				var code = confirm || finish ? json.getString("code", "") : "";
				if (flow.isEmpty() || flow.length() > 80 || json.size() != (confirm ? 3 : finish ? 2 : 1)
						|| (confirm && !id.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"))
						|| ((confirm || finish) && !code.matches("[0-9]{6}"))) {
					return PolicyRuleFilter.reply(400, "invalid-request").build();
				}
				var device = DeviceRequests.presentedCredential(headers);
				var denied = PolicyRuleFilter.reply(403, "denied").build();
				return switch (action) {
					case "setup" -> signIn.startLoginEnrollment(boundary, flow, device, TotpProvider.KEY)
						.map(result -> TotpEnrollmentResource.setupResponse((TotpProvider.Setup) result)).orElse(denied);
					case "confirm" -> signIn.confirmLoginEnrollment(boundary, flow, device, TotpProvider.KEY, UUID.fromString(id), code)
						? PolicyRuleFilter.reply(202, "continue").build() : denied;
					case "finish" -> {
						var result = signIn.finishLoginEnrollment(boundary, flow, device, TotpProvider.KEY, code);
						yield result.tokens() != null ? transport.authenticated(result.tokens(), boundary).build()
							: result.rateLimited() ? PolicyRuleFilter.reply(429, "rate-limited").build() : denied;
					}
					case "cancel" -> signIn.cancelLoginEnrollment(boundary, flow, device, TotpProvider.KEY)
						? Response.noContent().header(HttpHeaders.CACHE_CONTROL, "no-store").build() : denied;
					default -> throw new IllegalStateException("Unknown login enrollment action");
				};
			}
			catch (LoginEnrollmentProvider.Expired expired) {
				LOG.log(System.Logger.Level.DEBUG, "Login enrollment expired before activation");
				return PolicyRuleFilter.reply(403, "denied").build();
			}
			catch (JsonException | ClassCastException exception) {
				LOG.log(System.Logger.Level.DEBUG, "Invalid login enrollment JSON ({0})", exception.getClass().getSimpleName());
				return PolicyRuleFilter.reply(400, "invalid-request").build();
			}
		}
		finally {
			Arrays.fill(bytes, (byte) 0);
		}
	}
}
