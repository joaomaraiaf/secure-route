package dev.joaofranco.secureroute.iam.application.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.Ed25519KeyRing;
import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.NativeEd25519JwtCodec;
import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.Pbkdf2SecretHasher;
import dev.joaofranco.secureroute.iam.domain.AuditAction;
import dev.joaofranco.secureroute.iam.domain.AuditEvent;
import dev.joaofranco.secureroute.iam.domain.AuditOutcome;
import dev.joaofranco.secureroute.iam.domain.AuthorizationDecision;
import dev.joaofranco.secureroute.iam.domain.AuthorizationPolicy;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.DenialReason;
import dev.joaofranco.secureroute.iam.domain.Role;
import dev.joaofranco.secureroute.iam.domain.TokenClaims;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import org.junit.jupiter.api.Test;

class AuthorizeAccessServiceTest {

    private static final ClientId ACME = new ClientId("partner-acme");
    private static final String ISSUER = "secure-route-iam";
    private static final String AUDIENCE = "eligibility-api";
    private static final Instant NOW = Instant.parse("2026-12-05T12:00:00Z");
    private static final Duration SKEW = Duration.ofSeconds(30);

    private final InMemoryIamStores stores = new InMemoryIamStores();
    private final Pbkdf2SecretHasher hasher = new Pbkdf2SecretHasher(1_000, new SecureRandom());
    private final NativeEd25519JwtCodec codec =
            new NativeEd25519JwtCodec(Ed25519KeyRing.generate("kid-v1"), ISSUER, AUDIENCE);
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final ManageClientService manageClientService = new ManageClientService(stores, hasher, stores, clock);
    private final IssueTokenService issueTokenService =
            new IssueTokenService(stores, hasher, codec, stores, clock, ISSUER, AUDIENCE, Duration.ofMinutes(15));
    private final AuthorizeAccessService service =
            new AuthorizeAccessService(codec, stores, new AuthorizationPolicy(), stores, clock, SKEW);

    @Test
    void shouldAllowValidTokenWithRequiredRoleAndAuditSuccess() {
        RegisteredClientResult registered = manageClientService.registerClient(
                new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ, Role.PARTNER_WRITE), "admin"));
        IssuedTokenResult issued =
                issueTokenService.issueToken(new IssueTokenCmd("partner-acme", registered.rawSecret(), null));

        AuthorizationDecision decision = service.authorize(issued.accessToken(), Set.of(Role.PARTNER_WRITE));

        assertThat(decision)
                .isEqualTo(new AuthorizationDecision.Allowed(ACME, Set.of(Role.PARTNER_READ, Role.PARTNER_WRITE)));
        AuditEvent audit = stores.auditEvents().getLast();
        assertThat(audit.action()).isEqualTo(AuditAction.ACCESS_ALLOWED);
        assertThat(audit.outcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(audit.clientId()).isEqualTo(ACME);
        assertThat(audit.detail()).doesNotContain(issued.accessToken());
    }

    @Test
    void shouldDenyMalformedTokenAndAuditFailureWithoutClientId() {
        AuthorizationDecision decision = service.authorize("not-a-jwt", Set.of(Role.PARTNER_READ));

        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.INVALID_TOKEN);
        AuditEvent audit = stores.auditEvents().getLast();
        assertThat(audit.action()).isEqualTo(AuditAction.ACCESS_DENIED);
        assertThat(audit.outcome()).isEqualTo(AuditOutcome.FAILURE);
        assertThat(audit.clientId()).isNull();
    }

    @Test
    void shouldDenyWhenTokenSubjectDoesNotExistInRepository() {
        TokenClaims orphanClaims = new TokenClaims(
                "jti-orphan",
                new ClientId("partner-ghost"),
                ISSUER,
                AUDIENCE,
                Set.of(Role.PARTNER_READ),
                1L,
                NOW,
                NOW,
                NOW.plusSeconds(900));
        String orphanToken = codec.encode(orphanClaims);

        AuthorizationDecision decision = service.authorize(orphanToken, Set.of(Role.PARTNER_READ));

        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.INVALID_TOKEN);
        AuditEvent audit = stores.auditEvents().getLast();
        assertThat(audit.action()).isEqualTo(AuditAction.ACCESS_DENIED);
        assertThat(audit.clientId()).isEqualTo(new ClientId("partner-ghost"));
    }

    @Test
    void shouldDenyWithForbiddenReasonWhenClientLacksRequiredRoleAndAudit() {
        RegisteredClientResult registered = manageClientService.registerClient(
                new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "admin"));
        IssuedTokenResult issued =
                issueTokenService.issueToken(new IssueTokenCmd("partner-acme", registered.rawSecret(), null));

        AuthorizationDecision decision = service.authorize(issued.accessToken(), Set.of(Role.ADMIN));

        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.INSUFFICIENT_ROLE);
        assertThat(denied.reason().isAuthenticationFailure()).isFalse();
        AuditEvent audit = stores.auditEvents().getLast();
        assertThat(audit.action()).isEqualTo(AuditAction.ACCESS_DENIED);
        assertThat(audit.metadata()).containsEntry("reason", DenialReason.INSUFFICIENT_ROLE.name());
    }

    @Test
    void shouldDenyImmediatelyAfterClientRevocationOrSecretRotation() {
        RegisteredClientResult registered = manageClientService.registerClient(
                new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "admin"));
        IssuedTokenResult issued =
                issueTokenService.issueToken(new IssueTokenCmd("partner-acme", registered.rawSecret(), null));

        manageClientService.rotateSecret(new RotateSecretCmd(ACME, "ops"));
        AuthorizationDecision afterRotate = service.authorize(issued.accessToken(), Set.of(Role.PARTNER_READ));
        assertThat(((AuthorizationDecision.Denied) afterRotate).reason())
                .isEqualTo(DenialReason.TOKEN_VERSION_MISMATCH);

        manageClientService.revokeClient(new RevokeClientCmd(ACME, "sec"));
        AuthorizationDecision afterRevoke = service.authorize(issued.accessToken(), Set.of(Role.PARTNER_READ));
        assertThat(((AuthorizationDecision.Denied) afterRevoke).reason()).isEqualTo(DenialReason.CLIENT_REVOKED);
    }

    @Test
    void shouldRejectNullArgumentsAndNegativeClockSkew() {
        AuthorizationPolicy policy = new AuthorizationPolicy();
        assertThatThrownBy(() -> service.authorize("tok", null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizeAccessService(null, stores, policy, stores, clock, SKEW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizeAccessService(codec, null, policy, stores, clock, SKEW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizeAccessService(codec, stores, null, stores, clock, SKEW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizeAccessService(codec, stores, policy, null, clock, SKEW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizeAccessService(codec, stores, policy, stores, null, SKEW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizeAccessService(codec, stores, policy, stores, clock, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(
                        () -> new AuthorizeAccessService(codec, stores, policy, stores, clock, Duration.ofSeconds(-1)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
