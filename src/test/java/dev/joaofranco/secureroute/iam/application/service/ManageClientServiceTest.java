package dev.joaofranco.secureroute.iam.application.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.joaofranco.secureroute.iam.adapter.outbound.crypto.Pbkdf2SecretHasher;
import dev.joaofranco.secureroute.iam.domain.ApiClient;
import dev.joaofranco.secureroute.iam.domain.AuditAction;
import dev.joaofranco.secureroute.iam.domain.AuditEvent;
import dev.joaofranco.secureroute.iam.domain.AuditOutcome;
import dev.joaofranco.secureroute.iam.domain.ClientAlreadyExistsException;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.ClientNotFoundException;
import dev.joaofranco.secureroute.iam.domain.ClientRevokedException;
import dev.joaofranco.secureroute.iam.domain.ClientStatus;
import dev.joaofranco.secureroute.iam.domain.Role;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ManageClientServiceTest {

    private static final ClientId ACME = new ClientId("partner-acme");
    private static final Instant T0 = Instant.parse("2026-12-05T12:00:00Z");
    private static final Instant T1 = Instant.parse("2026-12-05T13:00:00Z");

    private final InMemoryIamStores stores = new InMemoryIamStores();
    private final Pbkdf2SecretHasher hasher = new Pbkdf2SecretHasher(1_000, new SecureRandom());
    private final MutableClock clock = new MutableClock(T0);
    private final ManageClientService service = new ManageClientService(stores, hasher, stores, clock);

    @Test
    void shouldRegisterClientPersistHashedSecretAndNeverLeakRawSecretInAudit() {
        RegisteredClientResult result = service.registerClient(new RegisterClientCmd(
                ACME, "Acme Health", Set.of(Role.PARTNER_READ, Role.PARTNER_WRITE), "admin@corp"));

        assertThat(result.rawSecret()).isNotBlank();
        assertThat(result.client().id()).isEqualTo(ACME);
        assertThat(result.client().secretHash()).isNotEqualTo(result.rawSecret());
        assertThat(hasher.matches(result.rawSecret(), result.client().secretHash()))
                .isTrue();
        assertThat(stores.findById(ACME)).contains(result.client());

        assertThat(stores.auditEvents()).hasSize(1);
        AuditEvent audit = stores.auditEvents().getFirst();
        assertThat(audit.action()).isEqualTo(AuditAction.CLIENT_REGISTERED);
        assertThat(audit.outcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(audit.clientId()).isEqualTo(ACME);
        assertThat(audit.actor()).isEqualTo("admin@corp");
        assertThat(audit.detail()).doesNotContain(result.rawSecret());
        assertThat(audit.metadata().values()).noneMatch(v -> v.contains(result.rawSecret()));
    }

    @Test
    void shouldRejectDuplicateClientRegistration() {
        service.registerClient(new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "admin@corp"));

        assertThatThrownBy(() -> service.registerClient(
                        new RegisterClientCmd(ACME, "Acme Duplicate", Set.of(Role.PARTNER_READ), "admin@corp")))
                .isInstanceOf(ClientAlreadyExistsException.class)
                .hasMessageContaining("partner-acme");
        assertThat(stores.auditEvents()).hasSize(1);
    }

    @Test
    void shouldRotateSecretIncrementTokenVersionAndAuditWithoutLeakingSecret() {
        RegisteredClientResult registered =
                service.registerClient(new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "admin@corp"));
        clock.set(T1);

        RotatedSecretResult rotated = service.rotateSecret(new RotateSecretCmd(ACME, "ops@corp"));

        assertThat(rotated.clientId()).isEqualTo(ACME);
        assertThat(rotated.tokenVersion()).isEqualTo(2L);
        assertThat(rotated.rotatedAt()).isEqualTo(T1);
        assertThat(rotated.rawSecret()).isNotEqualTo(registered.rawSecret());

        ApiClient persisted = stores.findById(ACME).orElseThrow();
        assertThat(persisted.tokenVersion()).isEqualTo(2L);
        assertThat(hasher.matches(rotated.rawSecret(), persisted.secretHash())).isTrue();
        assertThat(hasher.matches(registered.rawSecret(), persisted.secretHash()))
                .isFalse();

        AuditEvent audit = stores.auditEvents().getLast();
        assertThat(audit.action()).isEqualTo(AuditAction.SECRET_ROTATED);
        assertThat(audit.actor()).isEqualTo("ops@corp");
        assertThat(audit.detail()).doesNotContain(rotated.rawSecret());
        assertThat(audit.metadata().values()).noneMatch(v -> v.contains(rotated.rawSecret()));
    }

    @Test
    void shouldRejectRotateSecretWhenClientNotFoundOrRevoked() {
        assertThatThrownBy(() -> service.rotateSecret(new RotateSecretCmd(ACME, "ops@corp")))
                .isInstanceOf(ClientNotFoundException.class);

        service.registerClient(new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "admin@corp"));
        service.revokeClient(new RevokeClientCmd(ACME, "sec@corp"));

        assertThatThrownBy(() -> service.rotateSecret(new RotateSecretCmd(ACME, "ops@corp")))
                .isInstanceOf(ClientRevokedException.class);
    }

    @Test
    void shouldRevokeClientIdempotentlyWithoutDuplicateAuditEvents() {
        service.registerClient(new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "admin@corp"));
        clock.set(T1);

        ApiClient firstRevoke = service.revokeClient(new RevokeClientCmd(ACME, "sec@corp"));
        ApiClient secondRevoke = service.revokeClient(new RevokeClientCmd(ACME, "sec@corp"));

        assertThat(firstRevoke.status()).isEqualTo(ClientStatus.REVOKED);
        assertThat(firstRevoke.tokenVersion()).isEqualTo(2L);
        assertThat(secondRevoke).isEqualTo(firstRevoke);
        assertThat(stores.auditEvents())
                .extracting(AuditEvent::action)
                .containsExactly(AuditAction.CLIENT_REGISTERED, AuditAction.CLIENT_REVOKED);
    }

    @Test
    void shouldRejectRevokeWhenClientNotFound() {
        assertThatThrownBy(() -> service.revokeClient(new RevokeClientCmd(ACME, "sec@corp")))
                .isInstanceOf(ClientNotFoundException.class);
    }

    @Test
    void shouldRejectNullDependenciesAndNullCommands() {
        assertThatThrownBy(() -> new ManageClientService(null, hasher, stores, clock))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ManageClientService(stores, null, stores, clock))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ManageClientService(stores, hasher, null, clock))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ManageClientService(stores, hasher, stores, null))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> service.registerClient(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.rotateSecret(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.revokeClient(null)).isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> new RegisterClientCmd(null, "Acme", Set.of(Role.PARTNER_READ), "admin"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RegisterClientCmd(ACME, "Acme", Set.of(Role.PARTNER_READ), "  "))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RotateSecretCmd(null, "admin")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RotateSecretCmd(ACME, null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RotateSecretCmd(ACME, "  ")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RevokeClientCmd(null, "admin")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RevokeClientCmd(ACME, null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RevokeClientCmd(ACME, "  ")).isInstanceOf(IllegalArgumentException.class);
    }

    private static final class MutableClock extends Clock {
        private Instant current;

        private MutableClock(Instant initial) {
            this.current = initial;
        }

        private void set(Instant next) {
            this.current = next;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current;
        }
    }
}
