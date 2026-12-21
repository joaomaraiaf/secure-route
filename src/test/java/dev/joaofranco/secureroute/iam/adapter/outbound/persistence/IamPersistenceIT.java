package dev.joaofranco.secureroute.iam.adapter.outbound.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.joaofranco.secureroute.PostgresTestcontainersConfig;
import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.Ed25519KeyRing;
import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.NativeEd25519JwtCodec;
import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.Pbkdf2SecretHasher;
import dev.joaofranco.secureroute.iam.application.port.ApiClientQueryPort;
import dev.joaofranco.secureroute.iam.application.port.ApiClientRepository;
import dev.joaofranco.secureroute.iam.application.port.ApiClientSummary;
import dev.joaofranco.secureroute.iam.application.port.AuditEventQueryPort;
import dev.joaofranco.secureroute.iam.application.port.AuditEventRepository;
import dev.joaofranco.secureroute.iam.application.port.AuditEventView;
import dev.joaofranco.secureroute.iam.application.service.AuthorizeAccessService;
import dev.joaofranco.secureroute.iam.application.service.IssueTokenCmd;
import dev.joaofranco.secureroute.iam.application.service.IssueTokenService;
import dev.joaofranco.secureroute.iam.application.service.IssuedTokenResult;
import dev.joaofranco.secureroute.iam.application.service.ManageClientService;
import dev.joaofranco.secureroute.iam.application.service.RegisterClientCmd;
import dev.joaofranco.secureroute.iam.application.service.RegisteredClientResult;
import dev.joaofranco.secureroute.iam.application.service.RevokeClientCmd;
import dev.joaofranco.secureroute.iam.application.service.RotateSecretCmd;
import dev.joaofranco.secureroute.iam.domain.ApiClient;
import dev.joaofranco.secureroute.iam.domain.AuditAction;
import dev.joaofranco.secureroute.iam.domain.AuditOutcome;
import dev.joaofranco.secureroute.iam.domain.AuthorizationDecision;
import dev.joaofranco.secureroute.iam.domain.AuthorizationPolicy;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.ClientStatus;
import dev.joaofranco.secureroute.iam.domain.DenialReason;
import dev.joaofranco.secureroute.iam.domain.Role;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest
@ActiveProfiles("test")
@Import(PostgresTestcontainersConfig.class)
@Tag("integration")
@Tag("no-mutate")
class IamPersistenceIT {

    private static final Instant T0 = Instant.parse("2026-12-05T12:00:00Z");

    @Autowired
    private ApiClientRepository clientRepository;

    @Autowired
    private ApiClientQueryPort clientQueryPort;

    @Autowired
    private AuditEventRepository auditEventRepository;

    @Autowired
    private AuditEventQueryPort auditEventQueryPort;

    @Autowired
    private JdbcClient jdbcClient;

    @BeforeEach
    void cleanDatabase() {
        jdbcClient.sql("DELETE FROM iam_audit_events").update();
        jdbcClient.sql("DELETE FROM iam_clients").update();
    }

    @Test
    void shouldPersistUpdateAndQueryClientsAndAuditEventsEndToEndOnPostgres() {
        Pbkdf2SecretHasher hasher = new Pbkdf2SecretHasher(1_000, new SecureRandom());
        NativeEd25519JwtCodec codec =
                new NativeEd25519JwtCodec(Ed25519KeyRing.generate("kid-it"), "secure-route-iam", "eligibility-api");
        Clock clock = Clock.fixed(T0, ZoneOffset.UTC);

        ManageClientService manageService =
                new ManageClientService(clientRepository, hasher, auditEventRepository, clock);
        IssueTokenService tokenService = new IssueTokenService(
                clientRepository,
                hasher,
                codec,
                auditEventRepository,
                clock,
                "secure-route-iam",
                "eligibility-api",
                Duration.ofMinutes(15));
        AuthorizeAccessService authService = new AuthorizeAccessService(
                codec,
                clientRepository,
                new AuthorizationPolicy(),
                auditEventRepository,
                clock,
                Duration.ofSeconds(30));

        ClientId acmeId = new ClientId("partner-acme");
        ClientId betaId = new ClientId("partner-beta");

        assertThat(clientRepository.existsById(acmeId)).isFalse();
        assertThat(clientQueryPort.findSummaryById(acmeId)).isEmpty();

        // Register two clients
        RegisteredClientResult acme = manageService.registerClient(
                new RegisterClientCmd(acmeId, "Acme Health", Set.of(Role.PARTNER_READ, Role.PARTNER_WRITE), "admin"));
        manageService.registerClient(new RegisterClientCmd(betaId, "Beta Labs", Set.of(Role.PARTNER_READ), "admin"));

        assertThat(clientRepository.existsById(acmeId)).isTrue();
        ApiClient loadedAcme = clientRepository.findById(acmeId).orElseThrow();
        assertThat(loadedAcme.roles()).containsExactlyInAnyOrder(Role.PARTNER_READ, Role.PARTNER_WRITE);

        // CQRS read summaries + pagination
        ApiClientSummary summary = clientQueryPort.findSummaryById(acmeId).orElseThrow();
        assertThat(summary.displayName()).isEqualTo("Acme Health");
        assertThat(summary.roles()).containsExactlyInAnyOrder(Role.PARTNER_READ, Role.PARTNER_WRITE);
        assertThat(summary.status()).isEqualTo(ClientStatus.ACTIVE);
        assertThat(summary.tokenVersion()).isEqualTo(1L);

        List<ApiClientSummary> page1 = clientQueryPort.listSummaries(1, 0);
        List<ApiClientSummary> page2 = clientQueryPort.listSummaries(1, 1);
        assertThat(page1).hasSize(1);
        assertThat(page2).hasSize(1);
        assertThat(page1.getFirst().id()).isEqualTo(acmeId);
        assertThat(page2.getFirst().id()).isEqualTo(betaId);

        // Issue token and authorize against real PostgreSQL state
        IssuedTokenResult token = tokenService.issueToken(new IssueTokenCmd("partner-acme", acme.rawSecret(), null));
        AuthorizationDecision allowed = authService.authorize(token.accessToken(), Set.of(Role.PARTNER_WRITE));
        assertThat(allowed).isInstanceOf(AuthorizationDecision.Allowed.class);

        // Malformed token exercises null client_id audit persistence
        AuthorizationDecision malformed = authService.authorize("bad.token", Set.of(Role.PARTNER_READ));
        assertThat(((AuthorizationDecision.Denied) malformed).reason()).isEqualTo(DenialReason.INVALID_TOKEN);

        // Rotate secret -> JPA update increments @Version + token_version -> old token rejected
        manageService.rotateSecret(new RotateSecretCmd(acmeId, "ops"));
        AuthorizationDecision stale = authService.authorize(token.accessToken(), Set.of(Role.PARTNER_READ));
        assertThat(((AuthorizationDecision.Denied) stale).reason()).isEqualTo(DenialReason.TOKEN_VERSION_MISMATCH);

        // Revoke client -> persisted status REVOKED
        manageService.revokeClient(new RevokeClientCmd(acmeId, "sec"));
        assertThat(clientQueryPort.findSummaryById(acmeId).orElseThrow().status())
                .isEqualTo(ClientStatus.REVOKED);

        // Audit trail JSONB query + pagination
        List<AuditEventView> events = auditEventQueryPort.listRecent(20, 0);
        assertThat(events).hasSize(8);
        assertThat(events).anyMatch(e -> e.clientId() == null && e.action() == AuditAction.ACCESS_DENIED);
        assertThat(events)
                .anyMatch(e -> "partner-acme".equals(e.clientId())
                        && e.action() == AuditAction.SECRET_ROTATED
                        && "2".equals(e.metadata().get("tokenVersion"))
                        && e.outcome() == AuditOutcome.SUCCESS);

        assertThat(auditEventQueryPort.listRecent(3, 0)).hasSize(3);
        assertThatThrownBy(() -> clientQueryPort.listSummaries(0, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> auditEventQueryPort.listRecent(101, 0)).isInstanceOf(IllegalArgumentException.class);
    }
}
