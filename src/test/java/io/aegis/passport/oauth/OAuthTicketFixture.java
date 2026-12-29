package io.aegis.passport.oauth;

import java.util.UUID;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;

public final class OAuthTicketFixture {
    private final JdbcTemplate db;
    public final OAuthFlowTickets tickets;
    public final AccountConfirmTokenService confirmations;
    public final ConsentTokenService consents;
    public final TempAuthTokenService switches;
    public OAuthTicketFixture() {
        this("jdbc:h2:mem:"+UUID.randomUUID()+";MODE=MySQL;DB_CLOSE_DELAY=-1",true);
    }
    OAuthTicketFixture(String url, boolean init) {
        var ds = new DriverManagerDataSource(url,"sa","");
        db = new JdbcTemplate(ds);
        if (init) new ResourceDatabasePopulator(
                new ClassPathResource("db/migration/V22__durable_oauth_authorizations.sql"),
                new ClassPathResource("db/migration/V23__oauth_flow_tickets.sql")).execute(ds);
        String key = java.util.Base64.getEncoder().encodeToString(
                "local-unique-grant-fixture-key-1".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        var protection = new GrantProtection(db,key);
        tickets = new OAuthFlowTickets(db,protection);
        confirmations = new AccountConfirmTokenService(tickets);
        consents = new ConsentTokenService(tickets);
        switches = new TempAuthTokenService(tickets,protection);
    }
    JdbcTemplate db() { return db; }
}
