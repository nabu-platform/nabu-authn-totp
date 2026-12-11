package be.nabu.authn.totp;

import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class TotpWindowTest {
	private static final byte[] RFC_SEED = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

	@Test
	void rfc6238AppendixBSha1() throws Exception {
		var library = new TimeBasedOneTimePasswordGenerator(Duration.ofSeconds(30), 8);
		var key = new SecretKeySpec(RFC_SEED, library.getAlgorithm());
		assertEquals("94287082", library.generateOneTimePasswordString(key, Instant.ofEpochSecond(59)));
		assertEquals("65353130", library.generateOneTimePasswordString(key, Instant.ofEpochSecond(20_000_000_000L)));
		assertEquals(1, TotpProvider.match(RFC_SEED, "287082", Instant.ofEpochSecond(59), -1));
	}

	@Test
	void boundedWindowAndMonotoneReplay() {
		assertEquals(-1, TotpProvider.match(RFC_SEED, "287082", Instant.ofEpochSecond(29), -1));
		assertEquals(1, TotpProvider.match(RFC_SEED, "287082", Instant.ofEpochSecond(60), -1));
		assertEquals(-1, TotpProvider.match(RFC_SEED, "287082", Instant.ofEpochSecond(90), -1));
		assertEquals(-1, TotpProvider.match(RFC_SEED, "287082", Instant.ofEpochSecond(60), 1));
		assertEquals(-1, TotpProvider.match(RFC_SEED, "287082", Instant.ofEpochSecond(59), 2));
		assertEquals(-1, TotpProvider.match(RFC_SEED, "000000", Instant.ofEpochSecond(59), -1));
	}
}
