package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.application.port.ApiClientRepository;
import dev.joaofranco.secureroute.iam.application.port.AuditEventRepository;
import dev.joaofranco.secureroute.iam.application.port.TokenCodec;
import dev.joaofranco.secureroute.iam.domain.ApiClient;
import dev.joaofranco.secureroute.iam.domain.AuditAction;
import dev.joaofranco.secureroute.iam.domain.AuditEvent;
import dev.joaofranco.secureroute.iam.domain.AuditOutcome;
import dev.joaofranco.secureroute.iam.domain.AuthorizationDecision;
import dev.joaofranco.secureroute.iam.domain.AuthorizationPolicy;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.DenialReason;
import dev.joaofranco.secureroute.iam.domain.InvalidTokenException;
import dev.joaofranco.secureroute.iam.domain.Role;
import dev.joaofranco.secureroute.iam.domain.TokenClaims;
import dev.joaofranco.secureroute.shared.Preconditions;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public final class AuthorizeAccessService {

    private final TokenCodec tokenCodec;
    private final ApiClientRepository clientRepository;
    private final AuthorizationPolicy authorizationPolicy;
    private final AuditEventRepository auditEventRepository;
    private final Clock clock;
    private final Duration maxClockSkew;

    public AuthorizeAccessService(
            TokenCodec tokenCodec,
            ApiClientRepository clientRepository,
            AuthorizationPolicy authorizationPolicy,
            AuditEventRepository auditEventRepository,
            Clock clock,
            Duration maxClockSkew) {
        this.tokenCodec = Preconditions.requireNonNull(tokenCodec, "tokenCodec");
        this.clientRepository = Preconditions.requireNonNull(clientRepository, "clientRepository");
        this.authorizationPolicy = Preconditions.requireNonNull(authorizationPolicy, "authorizationPolicy");
        this.auditEventRepository = Preconditions.requireNonNull(auditEventRepository, "auditEventRepository");
        this.clock = Preconditions.requireNonNull(clock, "clock");
        this.maxClockSkew = validateNonNegativeSkew(maxClockSkew);
    }

    public AuthorizationDecision authorize(String rawToken, Set<Role> requiredRoles) {
        Preconditions.requireNonNull(requiredRoles, "requiredRoles");
        Instant now = clock.instant();
        TokenClaims claims = decodeOrNull(rawToken);
        if (claims == null) {
            return deny(null, DenialReason.INVALID_TOKEN, "Token validation failed", now);
        }
        ApiClient client = clientRepository.findById(claims.subject()).orElse(null);
        if (client == null) {
            return deny(claims.subject(), DenialReason.INVALID_TOKEN, "Unknown token subject", now);
        }
        AuthorizationDecision decision = authorizationPolicy.evaluate(claims, client, requiredRoles, now, maxClockSkew);
        recordDecision(client.id(), decision, now);
        return decision;
    }

    private TokenClaims decodeOrNull(String rawToken) {
        try {
            return tokenCodec.decode(rawToken);
        } catch (InvalidTokenException ex) {
            return null;
        }
    }

    private AuthorizationDecision.Denied deny(ClientId clientId, DenialReason reason, String detail, Instant now) {
        AuthorizationDecision.Denied denied = new AuthorizationDecision.Denied(reason, detail);
        recordDecision(clientId, denied, now);
        return denied;
    }

    private void recordDecision(ClientId clientId, AuthorizationDecision decision, Instant now) {
        String actor = clientId == null ? "anonymous" : clientId.value();
        switch (decision) {
            case AuthorizationDecision.Allowed allowed ->
                auditEventRepository.record(new AuditEvent(
                        UUID.randomUUID(),
                        AuditAction.ACCESS_ALLOWED,
                        allowed.clientId(),
                        actor,
                        AuditOutcome.SUCCESS,
                        "Route access granted",
                        Map.of(),
                        now));
            case AuthorizationDecision.Denied denied ->
                auditEventRepository.record(new AuditEvent(
                        UUID.randomUUID(),
                        AuditAction.ACCESS_DENIED,
                        clientId,
                        actor,
                        AuditOutcome.FAILURE,
                        denied.detail(),
                        Map.of("reason", denied.reason().name()),
                        now));
        }
    }

    private static Duration validateNonNegativeSkew(Duration skew) {
        Preconditions.requireNonNull(skew, "maxClockSkew");
        if (skew.isNegative()) {
            throw new IllegalArgumentException("maxClockSkew must not be negative");
        }
        return skew;
    }
}
