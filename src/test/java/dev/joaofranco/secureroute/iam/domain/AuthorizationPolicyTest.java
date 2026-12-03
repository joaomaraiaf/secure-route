package dev.joaofranco.secureroute.iam.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;

class AuthorizationPolicyTest {

    private static final ClientId ACME = new ClientId("partner-acme");
    private static final ClientId BETA = new ClientId("partner-beta");
    private static final Instant T0 = Instant.parse("2026-12-02T12:00:00Z");
    private static final Instant NBF = Instant.parse("2026-12-02T12:05:00Z");
    private static final Instant EXP = Instant.parse("2026-12-02T12:20:00Z");
    private static final Duration SKEW = Duration.ofSeconds(30);
    private static final String HASH = "pbkdf2$sha512$210000$salt$hash";

    private final AuthorizationPolicy policy = new AuthorizationPolicy();

    private ApiClient activeClient(Set<Role> roles) {
        return ApiClient.register(ACME, "Acme", HASH, roles, T0);
    }

    private TokenClaims claims(ClientId subject, Set<Role> roles, long version) {
        return new TokenClaims("jti-1", subject, "secure-route-iam", "eligibility-api", roles, version, T0, NBF, EXP);
    }

    @Test
    void shouldAllowWhenTokenAndClientAreValidAndEffectiveRoleMatches() {
        ApiClient client = activeClient(Set.of(Role.PARTNER_READ, Role.PARTNER_WRITE));
        TokenClaims token = claims(ACME, Set.of(Role.PARTNER_READ), 1L);

        AuthorizationDecision decision =
                policy.evaluate(token, client, Set.of(Role.PARTNER_READ, Role.ADMIN), NBF.plusSeconds(60), SKEW);

        assertThat(decision).isEqualTo(new AuthorizationDecision.Allowed(ACME, Set.of(Role.PARTNER_READ)));
    }

    @Test
    void shouldAllowAtExactNotBeforeAndExactClockSkewBoundaries() {
        ApiClient client = activeClient(Set.of(Role.PARTNER_READ));
        TokenClaims token = claims(ACME, Set.of(Role.PARTNER_READ), 1L);

        // Exactly 30s before nbf -> allowed with 30s skew
        assertThat(policy.evaluate(token, client, Set.of(Role.PARTNER_READ), NBF.minusSeconds(30), SKEW))
                .isInstanceOf(AuthorizationDecision.Allowed.class);
        // 1ns before exp + skew -> allowed
        assertThat(policy.evaluate(
                        token,
                        client,
                        Set.of(Role.PARTNER_READ),
                        EXP.plusSeconds(30).minusNanos(1),
                        SKEW))
                .isInstanceOf(AuthorizationDecision.Allowed.class);
    }

    @Test
    void shouldDenyWhenTokenIsNotYetValidBeyondClockSkew() {
        ApiClient client = activeClient(Set.of(Role.PARTNER_READ));
        TokenClaims token = claims(ACME, Set.of(Role.PARTNER_READ), 1L);

        AuthorizationDecision decision = policy.evaluate(
                token, client, Set.of(Role.PARTNER_READ), NBF.minusSeconds(30).minusNanos(1), SKEW);

        assertThat(decision).isInstanceOf(AuthorizationDecision.Denied.class);
        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.TOKEN_NOT_YET_VALID);
        assertThat(denied.reason().isAuthenticationFailure()).isTrue();
    }

    @Test
    void shouldDenyAtExactExpirationBoundaryIncludingSkew() {
        ApiClient client = activeClient(Set.of(Role.PARTNER_READ));
        TokenClaims token = claims(ACME, Set.of(Role.PARTNER_READ), 1L);

        AuthorizationDecision decision =
                policy.evaluate(token, client, Set.of(Role.PARTNER_READ), EXP.plusSeconds(30), SKEW);

        assertThat(decision).isInstanceOf(AuthorizationDecision.Denied.class);
        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.EXPIRED_TOKEN);
        assertThat(denied.reason().isAuthenticationFailure()).isTrue();
    }

    @Test
    void shouldFailClosedWhenRequiredRolesIsEmpty() {
        ApiClient client = activeClient(Set.of(Role.ADMIN));
        TokenClaims token = claims(ACME, Set.of(Role.ADMIN), 1L);

        AuthorizationDecision decision = policy.evaluate(token, client, Set.of(), NBF, SKEW);

        assertThat(decision).isInstanceOf(AuthorizationDecision.Denied.class);
        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.INSUFFICIENT_ROLE);
        assertThat(denied.reason().isAuthenticationFailure()).isFalse();
    }

    @Test
    void shouldDenyWhenSubjectDoesNotMatchClient() {
        ApiClient client = activeClient(Set.of(Role.PARTNER_READ));
        TokenClaims token = claims(BETA, Set.of(Role.PARTNER_READ), 1L);

        AuthorizationDecision decision = policy.evaluate(token, client, Set.of(Role.PARTNER_READ), NBF, SKEW);

        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.INVALID_TOKEN);
        assertThat(denied.reason().isAuthenticationFailure()).isTrue();
    }

    @Test
    void shouldDenyWhenClientIsRevoked() {
        ApiClient revoked = activeClient(Set.of(Role.PARTNER_READ)).revoke(NBF);
        TokenClaims token = claims(ACME, Set.of(Role.PARTNER_READ), revoked.tokenVersion());

        AuthorizationDecision decision = policy.evaluate(token, revoked, Set.of(Role.PARTNER_READ), NBF, SKEW);

        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.CLIENT_REVOKED);
        assertThat(denied.reason().isAuthenticationFailure()).isTrue();
    }

    @Test
    void shouldDenyWhenTokenVersionIsStaleAfterSecretRotation() {
        ApiClient rotated = activeClient(Set.of(Role.PARTNER_READ)).rotateSecret("new-hash", NBF);
        TokenClaims staleToken = claims(ACME, Set.of(Role.PARTNER_READ), 1L);

        AuthorizationDecision decision = policy.evaluate(staleToken, rotated, Set.of(Role.PARTNER_READ), NBF, SKEW);

        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.TOKEN_VERSION_MISMATCH);
        assertThat(denied.reason().isAuthenticationFailure()).isTrue();
    }

    @Test
    void shouldDenyWhenTokenHasStaleRoleNoLongerGrantedToClient() {
        ApiClient downgradedClient = activeClient(Set.of(Role.PARTNER_READ));
        TokenClaims stalePrivilegedToken = claims(ACME, Set.of(Role.ADMIN), 1L);

        AuthorizationDecision decision =
                policy.evaluate(stalePrivilegedToken, downgradedClient, Set.of(Role.ADMIN), NBF, SKEW);

        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.INSUFFICIENT_ROLE);
        assertThat(denied.reason().isAuthenticationFailure()).isFalse();
    }

    @Test
    void shouldDenyWhenTokenScopeIsNarrowerThanClientRoles() {
        ApiClient fullClient = activeClient(Set.of(Role.PARTNER_READ, Role.PARTNER_WRITE));
        TokenClaims readOnlyToken = claims(ACME, Set.of(Role.PARTNER_READ), 1L);

        AuthorizationDecision decision =
                policy.evaluate(readOnlyToken, fullClient, Set.of(Role.PARTNER_WRITE), NBF, SKEW);

        AuthorizationDecision.Denied denied = (AuthorizationDecision.Denied) decision;
        assertThat(denied.reason()).isEqualTo(DenialReason.INSUFFICIENT_ROLE);
    }

    @Test
    void shouldRejectNullArgumentsAndNegativeSkew() {
        ApiClient client = activeClient(Set.of(Role.PARTNER_READ));
        TokenClaims token = claims(ACME, Set.of(Role.PARTNER_READ), 1L);

        assertThatThrownBy(() -> policy.evaluate(null, client, Set.of(Role.PARTNER_READ), NBF, SKEW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> policy.evaluate(token, null, Set.of(Role.PARTNER_READ), NBF, SKEW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> policy.evaluate(token, client, null, NBF, SKEW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> policy.evaluate(token, client, Set.of(Role.PARTNER_READ), null, SKEW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> policy.evaluate(token, client, Set.of(Role.PARTNER_READ), NBF, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> policy.evaluate(token, client, Set.of(Role.PARTNER_READ), NBF, Duration.ofSeconds(-1)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldRejectInvalidDecisionPayloads() {
        assertThatThrownBy(() -> new AuthorizationDecision.Allowed(null, Set.of(Role.PARTNER_READ)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizationDecision.Allowed(ACME, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizationDecision.Allowed(ACME, Set.of()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizationDecision.Denied(null, "detail"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizationDecision.Denied(DenialReason.INVALID_TOKEN, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthorizationDecision.Denied(DenialReason.INVALID_TOKEN, "  "))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
