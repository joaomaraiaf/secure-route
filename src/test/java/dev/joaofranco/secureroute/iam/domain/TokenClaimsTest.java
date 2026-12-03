package dev.joaofranco.secureroute.iam.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

class TokenClaimsTest {

    private static final ClientId CLIENT_ID = new ClientId("partner-acme");
    private static final Instant IAT = Instant.parse("2026-12-02T12:00:00Z");
    private static final Instant NBF = Instant.parse("2026-12-02T12:00:00Z");
    private static final Instant EXP = Instant.parse("2026-12-02T12:15:00Z");

    @Test
    void shouldCreateImmutableValidTokenClaims() {
        Set<Role> mutableRoles = new HashSet<>(Set.of(Role.PARTNER_READ));

        TokenClaims claims = new TokenClaims(
                "jti-123", CLIENT_ID, "secure-route-iam", "eligibility-api", mutableRoles, 1L, IAT, NBF, EXP);
        mutableRoles.add(Role.ADMIN);

        assertThat(claims.tokenId()).isEqualTo("jti-123");
        assertThat(claims.subject()).isEqualTo(CLIENT_ID);
        assertThat(claims.issuer()).isEqualTo("secure-route-iam");
        assertThat(claims.audience()).isEqualTo("eligibility-api");
        assertThat(claims.roles()).containsExactly(Role.PARTNER_READ);
        assertThat(claims.tokenVersion()).isEqualTo(1L);
        assertThat(claims.issuedAt()).isEqualTo(IAT);
        assertThat(claims.notBefore()).isEqualTo(NBF);
        assertThat(claims.expiresAt()).isEqualTo(EXP);
    }

    @Test
    void shouldRejectInvalidTokenClaimsInvariants() {
        Set<Role> roles = Set.of(Role.PARTNER_READ);

        assertThatThrownBy(() -> new TokenClaims(null, CLIENT_ID, "iss", "aud", roles, 1L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("  ", CLIENT_ID, "iss", "aud", roles, 1L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", null, "iss", "aud", roles, 1L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, null, "aud", roles, 1L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "  ", "aud", roles, 1L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", null, roles, 1L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", "  ", roles, 1L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", "aud", null, 1L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", "aud", Set.of(), 1L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", "aud", roles, 0L, IAT, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", "aud", roles, 1L, null, NBF, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", "aud", roles, 1L, IAT, null, EXP))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", "aud", roles, 1L, IAT, NBF, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", "aud", roles, 1L, IAT, NBF, NBF))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TokenClaims("jti", CLIENT_ID, "iss", "aud", roles, 1L, IAT, EXP, NBF))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
