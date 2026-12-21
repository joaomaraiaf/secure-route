package dev.joaofranco.secureroute.iam.domain;

import dev.joaofranco.secureroute.shared.Preconditions;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

public final class AuthorizationPolicy {

    public AuthorizationDecision evaluate(
            TokenClaims claims, ApiClient client, Set<Role> requiredRoles, Instant now, Duration maxClockSkew) {
        validateInputs(claims, client, requiredRoles, now, maxClockSkew);

        AuthorizationDecision authFailure = checkIdentityAndLifecycle(claims, client, now, maxClockSkew);
        if (authFailure != null) {
            return authFailure;
        }
        return checkRoles(claims, client, requiredRoles);
    }

    private static void validateInputs(
            TokenClaims claims, ApiClient client, Set<Role> requiredRoles, Instant now, Duration maxClockSkew) {
        Preconditions.requireNonNull(claims, "claims");
        Preconditions.requireNonNull(client, "client");
        Preconditions.requireNonNull(requiredRoles, "requiredRoles");
        Preconditions.requireNonNull(now, "now");
        Preconditions.requireNonNull(maxClockSkew, "maxClockSkew");
        if (maxClockSkew.isNegative()) {
            throw new IllegalArgumentException("maxClockSkew must not be negative");
        }
    }

    private static AuthorizationDecision checkIdentityAndLifecycle(
            TokenClaims claims, ApiClient client, Instant now, Duration maxClockSkew) {
        if (!claims.subject().equals(client.id())) {
            return new AuthorizationDecision.Denied(DenialReason.INVALID_TOKEN, "Token subject mismatch");
        }
        AuthorizationDecision timingFailure = checkTiming(claims, now, maxClockSkew);
        if (timingFailure != null) {
            return timingFailure;
        }
        return checkClientState(claims, client);
    }

    private static AuthorizationDecision checkTiming(TokenClaims claims, Instant now, Duration maxClockSkew) {
        if (now.plus(maxClockSkew).isBefore(claims.notBefore())) {
            return new AuthorizationDecision.Denied(DenialReason.TOKEN_NOT_YET_VALID, "Token is not yet valid");
        }
        if (!now.minus(maxClockSkew).isBefore(claims.expiresAt())) {
            return new AuthorizationDecision.Denied(DenialReason.EXPIRED_TOKEN, "Token has expired");
        }
        return null;
    }

    private static AuthorizationDecision checkClientState(TokenClaims claims, ApiClient client) {
        if (!client.isActive()) {
            return new AuthorizationDecision.Denied(DenialReason.CLIENT_REVOKED, "Client is revoked");
        }
        if (claims.tokenVersion() != client.tokenVersion()) {
            return new AuthorizationDecision.Denied(DenialReason.TOKEN_VERSION_MISMATCH, "Token version is stale");
        }
        return null;
    }

    private static AuthorizationDecision checkRoles(TokenClaims claims, ApiClient client, Set<Role> requiredRoles) {
        Set<Role> effectiveRoles = intersect(claims.roles(), client.roles());
        for (Role required : requiredRoles) {
            if (effectiveRoles.contains(required)) {
                return new AuthorizationDecision.Allowed(client.id(), effectiveRoles);
            }
        }
        return new AuthorizationDecision.Denied(DenialReason.INSUFFICIENT_ROLE, "Insufficient role for route");
    }

    private static Set<Role> intersect(Set<Role> tokenRoles, Set<Role> clientRoles) {
        Set<Role> result = new HashSet<>();
        for (Role role : tokenRoles) {
            if (clientRoles.contains(role)) {
                result.add(role);
            }
        }
        return Set.copyOf(result);
    }
}
