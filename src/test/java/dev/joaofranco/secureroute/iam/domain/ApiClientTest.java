package dev.joaofranco.secureroute.iam.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class ApiClientTest {

    private static final ClientId CLIENT_ID = new ClientId("partner-acme");
    private static final Instant T0 = Instant.parse("2026-12-02T12:00:00Z");
    private static final Instant T1 = Instant.parse("2026-12-02T13:00:00Z");
    private static final Instant T2 = Instant.parse("2026-12-02T14:00:00Z");
    private static final String HASH_1 = "pbkdf2$sha512$210000$salt1$hash1";
    private static final String HASH_2 = "pbkdf2$sha512$210000$salt2$hash2";

    @Test
    void shouldRegisterActiveClientWithInitialTokenVersionAndImmutableRoles() {
        Set<Role> mutableRoles = new HashSet<>(Set.of(Role.PARTNER_READ));

        ApiClient client = ApiClient.register(CLIENT_ID, "  Acme Health  ", HASH_1, mutableRoles, T0);
        mutableRoles.add(Role.ADMIN);

        assertThat(client.id()).isEqualTo(CLIENT_ID);
        assertThat(client.displayName()).isEqualTo("Acme Health");
        assertThat(client.secretHash()).isEqualTo(HASH_1);
        assertThat(client.roles()).containsExactly(Role.PARTNER_READ);
        assertThat(client.status()).isEqualTo(ClientStatus.ACTIVE);
        assertThat(client.isActive()).isTrue();
        assertThat(client.tokenVersion()).isEqualTo(1L);
        assertThat(client.createdAt()).isEqualTo(T0);
        assertThat(client.updatedAt()).isEqualTo(T0);
    }

    @Test
    void shouldAcceptDisplayNameAtExactBoundaryLengths() {
        String minLength = "AB";
        String maxLength = "A".repeat(120);

        assertThat(ApiClient.register(CLIENT_ID, minLength, HASH_1, Set.of(Role.PARTNER_READ), T0)
                        .displayName())
                .isEqualTo(minLength);
        assertThat(ApiClient.register(CLIENT_ID, maxLength, HASH_1, Set.of(Role.PARTNER_READ), T0)
                        .displayName())
                .isEqualTo(maxLength);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {"   ", "A", " A ", "Acme\nCorp", "Acme\tCorp", "Acme\u0000Corp", "\u007FAcme", "\u0085Acme"})
    void shouldRejectInvalidDisplayName(String invalidName) {
        assertThatThrownBy(() -> ApiClient.register(CLIENT_ID, invalidName, HASH_1, Set.of(Role.PARTNER_READ), T0))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldRejectDisplayNameExceedingMaxLength() {
        String tooLong = "A".repeat(121);
        assertThatThrownBy(() -> ApiClient.register(CLIENT_ID, tooLong, HASH_1, Set.of(Role.PARTNER_READ), T0))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldRejectInvalidConstructorInvariants() {
        assertThatThrownBy(() ->
                        new ApiClient(null, "Acme", HASH_1, Set.of(Role.PARTNER_READ), ClientStatus.ACTIVE, 1L, T0, T0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApiClient(
                        CLIENT_ID, "Acme", null, Set.of(Role.PARTNER_READ), ClientStatus.ACTIVE, 1L, T0, T0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApiClient(
                        CLIENT_ID, "Acme", "   ", Set.of(Role.PARTNER_READ), ClientStatus.ACTIVE, 1L, T0, T0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApiClient(CLIENT_ID, "Acme", HASH_1, null, ClientStatus.ACTIVE, 1L, T0, T0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApiClient(CLIENT_ID, "Acme", HASH_1, Set.of(), ClientStatus.ACTIVE, 1L, T0, T0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApiClient(CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_READ), null, 1L, T0, T0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApiClient(
                        CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_READ), ClientStatus.ACTIVE, 0L, T0, T0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApiClient(
                        CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_READ), ClientStatus.ACTIVE, 1L, null, T0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApiClient(
                        CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_READ), ClientStatus.ACTIVE, 1L, T0, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApiClient(
                        CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_READ), ClientStatus.ACTIVE, 1L, T1, T0))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldRotateSecretAndIncrementTokenVersion() {
        ApiClient client = ApiClient.register(CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_WRITE), T0);

        ApiClient rotated = client.rotateSecret(HASH_2, T1);

        assertThat(rotated.secretHash()).isEqualTo(HASH_2);
        assertThat(rotated.tokenVersion()).isEqualTo(2L);
        assertThat(rotated.updatedAt()).isEqualTo(T1);
        assertThat(rotated.createdAt()).isEqualTo(T0);
        assertThat(rotated.isActive()).isTrue();
    }

    @Test
    void shouldAllowSecretRotationAtSameTimestamp() {
        ApiClient client = ApiClient.register(CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_WRITE), T0);

        ApiClient rotated = client.rotateSecret(HASH_2, T0);

        assertThat(rotated.tokenVersion()).isEqualTo(2L);
        assertThat(rotated.updatedAt()).isEqualTo(T0);
    }

    @Test
    void shouldRejectSecretRotationWhenRevokedOrWithInvalidArguments() {
        ApiClient active = ApiClient.register(CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_WRITE), T1);
        ApiClient revoked = active.revoke(T1);

        assertThatThrownBy(() -> revoked.rotateSecret(HASH_2, T2)).isInstanceOf(ClientRevokedException.class);
        assertThatThrownBy(() -> active.rotateSecret(null, T2)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> active.rotateSecret("  ", T2)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> active.rotateSecret(HASH_2, null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> active.rotateSecret(HASH_2, T0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldRevokeClientAndBeIdempotentOnSecondRevocation() {
        ApiClient active = ApiClient.register(CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_READ), T0);

        ApiClient revoked = active.revoke(T1);
        ApiClient revokedAgain = revoked.revoke(T2);

        assertThat(revoked.status()).isEqualTo(ClientStatus.REVOKED);
        assertThat(revoked.isActive()).isFalse();
        assertThat(revoked.tokenVersion()).isEqualTo(2L);
        assertThat(revoked.updatedAt()).isEqualTo(T1);
        assertThat(revokedAgain).isSameAs(revoked);
    }

    @Test
    void shouldRejectRevokeWithNullOrBackdatedTimestamp() {
        ApiClient active = ApiClient.register(CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_READ), T1);

        assertThatThrownBy(() -> active.revoke(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> active.revoke(T0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldMatchRequiredRolesCorrectly() {
        ApiClient client = ApiClient.register(CLIENT_ID, "Acme", HASH_1, Set.of(Role.PARTNER_READ), T0);

        assertThat(client.hasAnyRole(Set.of(Role.PARTNER_READ, Role.ADMIN))).isTrue();
        assertThat(client.hasAnyRole(Set.of(Role.ADMIN))).isFalse();
        assertThat(client.hasAnyRole(Set.of())).isFalse();
        assertThat(client.hasAnyRole(null)).isFalse();
    }
}
