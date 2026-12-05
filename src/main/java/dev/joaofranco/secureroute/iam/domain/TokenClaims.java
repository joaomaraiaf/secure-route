package dev.joaofranco.secureroute.iam.domain;

import dev.joaofranco.secureroute.shared.Preconditions;
import java.time.Instant;
import java.util.Set;

public record TokenClaims(
        String tokenId,
        ClientId subject,
        String issuer,
        String audience,
        Set<Role> roles,
        long tokenVersion,
        Instant issuedAt,
        Instant notBefore,
        Instant expiresAt) {

    public TokenClaims {
        Preconditions.requireNonBlank(tokenId, "tokenId");
        Preconditions.requireNonNull(subject, "subject");
        Preconditions.requireNonBlank(issuer, "issuer");
        Preconditions.requireNonBlank(audience, "audience");
        roles = DomainPreconditions.requireNonEmptyRoles(roles, "roles");
        Preconditions.requirePositive(tokenVersion, "tokenVersion");
        Preconditions.requireNonNull(issuedAt, "issuedAt");
        Preconditions.requireNonNull(notBefore, "notBefore");
        Preconditions.requireNonNull(expiresAt, "expiresAt");
        if (!expiresAt.isAfter(notBefore)) {
            throw new IllegalArgumentException("expiresAt must be strictly after notBefore");
        }
    }
}
