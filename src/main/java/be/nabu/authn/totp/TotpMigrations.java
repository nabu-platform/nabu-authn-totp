package be.nabu.authn.totp;

import javax.sql.DataSource;
import org.flywaydb.core.Flyway;

public final class TotpMigrations {
	private TotpMigrations() {}

	/** Run after core migrations, in the same schema with an independent history. */
	public static Flyway configure(DataSource dataSource, String schema) {
		return Flyway.configure()
			.dataSource(dataSource)
			.locations("classpath:db/nabu-auth-totp/postgresql")
			.defaultSchema(schema)
			.schemas(schema)
			.table("nabu_auth_totp_history")
			.createSchemas(false)
			.baselineOnMigrate(true)
			.baselineVersion("0")
			.cleanDisabled(true)
			.load();
	}
}
