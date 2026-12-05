package dev.joaofranco.secureroute.iam.application.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.Ed25519KeyRing;
import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.NativeEd25519JwtCodec;
import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.Pbkdf2SecretHasher;
import dev.joaofranco.secureroute.iam.domain.AuditAction;
import dev.joaofranco.secureroute.iam.domain.AuditEvent;
import dev.joaofranco.secureroute.iam.domain.AuditOutcome;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.InvalidCredentialsException;
import dev.joaofranco.secureroute.iam.domain.Role;
import dev.joaofranco.secureroute.iam.domain.TokenClaims;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class IssueTokenServiceTest {

    private static final ClientId ACME = new ClientId("partner-acme");
    private static final String ISSUER = "secure-route-iam";
    private static final String AUDIENCE = "eligibility-api";
    private static final Instant NOW = Instant.parse("2026-12-05T12:00:00Z");
    private static final Duration TTL = Duration.ofMinutes(15);

    private final InMemoryIamStores stores = new InMemoryIamStores();
    private final Pbkdf2SecretHasher hasher = new Pbkdf2SecretHasher(1_000, new SecureRandom());
    private final NativeEd25519JwtCodec codec =
            new NativeEd25519JwtCodec(Ed25519KeyRing.generate("kid-v1"), ISSUER, AUDIENCE);
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final ManageClientService manageClientService = new ManageClientService(stores, hasher, stores, clock);
    private final IssueTokenService service =
            new IssueTokenService(stores, hasher, codec, stores, clock, ISSUER, AUDIENCE, TTL);

    @Test
    void shouldIssueSignedEd25519TokenWithAllClientRolesWhenRequestedRolesOmitted() {
        RegisteredClientResult registered = manageClientService.registerClient(
                new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ, Role.PARTNER_WRITE), "admin"));

        IssuedTokenResult result = service.issueToken(new IssueTokenCmd("partner-acme", registered.rawSecret(), null));

        assertThat(result.tokenType()).isEqualTo("Bearer");
        assertThat(result.expiresInSeconds()).isEqualTo(900L);
        assertThat(result.expiresAt()).isEqualTo(NOW.plus(TTL));
        assertThat(result.roles()).containsExactlyInAnyOrder(Role.PARTNER_READ, Role.PARTNER_WRITE);

        TokenClaims decoded = codec.decode(result.accessToken());
        assertThat(decoded.subject()).isEqualTo(ACME);
        assertThat(decoded.issuer()).isEqualTo(ISSUER);
        assertThat(decoded.audience()).isEqualTo(AUDIENCE);
        assertThat(decoded.tokenVersion()).isEqualTo(1L);
        assertThat(decoded.issuedAt()).isEqualTo(NOW);
        assertThat(decoded.notBefore()).isEqualTo(NOW);
        assertThat(decoded.expiresAt()).isEqualTo(NOW.plus(TTL));

        AuditEvent audit = stores.auditEvents().getLast();
        assertThat(audit.action()).isEqualTo(AuditAction.TOKEN_ISSUED);
        assertThat(audit.outcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(audit.detail()).doesNotContain(result.accessToken());
        assertThat(audit.detail()).doesNotContain(registered.rawSecret());
    }

    @Test
    void shouldAllowRequestedRolesNarrowingAndEmptySetDefault() {
        RegisteredClientResult registered = manageClientService.registerClient(
                new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ, Role.PARTNER_WRITE), "admin"));

        IssuedTokenResult narrowed = service.issueToken(
                new IssueTokenCmd("partner-acme", registered.rawSecret(), Set.of(Role.PARTNER_READ)));
        assertThat(narrowed.roles()).containsExactly(Role.PARTNER_READ);
        assertThat(codec.decode(narrowed.accessToken()).roles()).containsExactly(Role.PARTNER_READ);

        IssuedTokenResult emptyRequested =
                service.issueToken(new IssueTokenCmd("partner-acme", registered.rawSecret(), Set.of()));
        assertThat(emptyRequested.roles()).containsExactlyInAnyOrder(Role.PARTNER_READ, Role.PARTNER_WRITE);
    }

    @Test
    void shouldRejectWhenRequestedRolesExceedClientGrants() {
        RegisteredClientResult registered = manageClientService.registerClient(
                new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "admin"));

        assertThatThrownBy(() -> service.issueToken(
                        new IssueTokenCmd("partner-acme", registered.rawSecret(), Set.of(Role.ADMIN))))
                .isInstanceOf(InvalidCredentialsException.class);

        AuditEvent audit = stores.auditEvents().getLast();
        assertThat(audit.action()).isEqualTo(AuditAction.TOKEN_REJECTED);
        assertThat(audit.outcome()).isEqualTo(AuditOutcome.FAILURE);
        assertThat(audit.clientId()).isEqualTo(ACME);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "BAD!", "xx"})
    void shouldRejectMalformedClientIdWithGenericErrorAndAudit(String invalidClientId) {
        assertThatThrownBy(() -> service.issueToken(new IssueTokenCmd(invalidClientId, "some-secret", null)))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid client credentials");

        AuditEvent audit = stores.auditEvents().getLast();
        assertThat(audit.action()).isEqualTo(AuditAction.TOKEN_REJECTED);
        assertThat(audit.clientId()).isNull();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void shouldRejectBlankSecretWithGenericErrorAndAudit(String invalidSecret) {
        manageClientService.registerClient(new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "admin"));

        assertThatThrownBy(() -> service.issueToken(new IssueTokenCmd("partner-acme", invalidSecret, null)))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid client credentials");

        assertThat(stores.auditEvents().getLast().action()).isEqualTo(AuditAction.TOKEN_REJECTED);
    }

    @Test
    void shouldRejectUnknownClientWrongSecretAndRevokedClientWithUniformGenericError() {
        // Unknown client
        assertThatThrownBy(() -> service.issueToken(new IssueTokenCmd("partner-unknown", "any-secret", null)))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid client credentials");

        // Wrong secret
        RegisteredClientResult registered = manageClientService.registerClient(
                new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "admin"));
        assertThatThrownBy(() -> service.issueToken(new IssueTokenCmd("partner-acme", "wrong-secret", null)))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid client credentials");

        // Revoked client with formerly valid secret
        manageClientService.revokeClient(new RevokeClientCmd(ACME, "sec@corp"));
        assertThatThrownBy(() -> service.issueToken(new IssueTokenCmd("partner-acme", registered.rawSecret(), null)))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid client credentials");

        assertThat(stores.auditEvents().getLast().action()).isEqualTo(AuditAction.TOKEN_REJECTED);
        assertThat(stores.auditEvents().getLast().outcome()).isEqualTo(AuditOutcome.FAILURE);
    }

    @Test
    void shouldRejectInvalidConstructorArgumentsAndNullCommand() {
        assertThatThrownBy(() -> service.issueToken(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(null, hasher, codec, stores, clock, ISSUER, AUDIENCE, TTL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(stores, null, codec, stores, clock, ISSUER, AUDIENCE, TTL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(stores, hasher, null, stores, clock, ISSUER, AUDIENCE, TTL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(stores, hasher, codec, null, clock, ISSUER, AUDIENCE, TTL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(stores, hasher, codec, stores, null, ISSUER, AUDIENCE, TTL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(stores, hasher, codec, stores, clock, null, AUDIENCE, TTL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(stores, hasher, codec, stores, clock, "  ", AUDIENCE, TTL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(stores, hasher, codec, stores, clock, ISSUER, null, TTL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(stores, hasher, codec, stores, clock, ISSUER, "  ", TTL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(stores, hasher, codec, stores, clock, ISSUER, AUDIENCE, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() ->
                        new IssueTokenService(stores, hasher, codec, stores, clock, ISSUER, AUDIENCE, Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new IssueTokenService(
                        stores, hasher, codec, stores, clock, ISSUER, AUDIENCE, Duration.ofSeconds(-1)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
