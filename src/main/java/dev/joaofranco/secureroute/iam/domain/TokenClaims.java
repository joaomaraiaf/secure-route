package dev.joaofranco.secureroute.iam.domain;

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
        DomainPreconditions.requireNonBlank(tokenId, "tokenId");
        DomainPreconditions.requireNonNull(subject, "subject");
        DomainPreconditions.requireNonBlank(issuer, "issuer");
        DomainPreconditions.requireNonBlank(audience, "audience");
        roles = DomainPreconditions.requireNonEmptyRoles(roles, "roles");
        DomainPreconditions.requirePositive(tokenVersion, "tokenVersion");
        DomainPreconditions.requireNonNull(issuedAt, "issuedAt");
        DomainPreconditions.requireNonNull(notBefore, "notBefore");
        DomainPreconditions.requireNonNull(expiresAt, "expiresAt");
        if (!expiresAt.isAfter(notBefore)) {
            throw new IllegalArgumentException("expiresAt must be strictly after notBefore");
        }
    }
}
