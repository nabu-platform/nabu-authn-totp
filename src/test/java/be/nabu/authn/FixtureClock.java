package be.nabu.authn;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Specializes;
import java.time.Instant;

import be.nabu.authn.SignInClock;

@Specializes
@ApplicationScoped
public class FixtureClock extends SignInClock {
	public static Class<?> baseBean() {
		return SignInClock.class;
	}

	private volatile Instant time;

	public void set(Instant time) {
		this.time = time;
	}

	public Instant read() {
		return now();
	}

	@Override
	Instant now() {
		return time == null ? super.now() : time;
	}
}
