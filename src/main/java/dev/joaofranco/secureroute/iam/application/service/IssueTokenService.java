package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.application.port.ApiClientRepository;
import dev.joaofranco.secureroute.iam.application.port.AuditEventRepository;
import dev.joaofranco.secureroute.iam.application.port.SecretHasher;
import dev.joaofranco.secureroute.iam.application.port.TokenCodec;
import dev.joaofranco.secureroute.iam.domain.ApiClient;
import dev.joaofranco.secureroute.iam.domain.AuditAction;
import dev.joaofranco.secureroute.iam.domain.AuditEvent;
import dev.joaofranco.secureroute.iam.domain.AuditOutcome;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.InvalidCredentialsException;
import dev.joaofranco.secureroute.iam.domain.Role;
import dev.joaofranco.secureroute.iam.domain.TokenClaims;
import dev.joaofranco.secureroute.shared.Preconditions;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public final class IssueTokenService {

    private static final String GENERIC_AUTH_ERROR = "Invalid client credentials";
    private static final String BEARER_TYPE = "Bearer";

    private final ApiClientRepository clientRepository;
    private final SecretHasher secretHasher;
    private final TokenCodec tokenCodec;
    private final AuditEventRepository auditEventRepository;
    private final Clock clock;
    private final String issuer;
    private final String audience;
    private final Duration tokenTtl;

    public IssueTokenService(
            ApiClientRepository clientRepository,
            SecretHasher secretHasher,
            TokenCodec tokenCodec,
            AuditEventRepository auditEventRepository,
            Clock clock,
            String issuer,
            String audience,
            Duration tokenTtl) {
        this.clientRepository = Preconditions.requireNonNull(clientRepository, "clientRepository");
        this.secretHasher = Preconditions.requireNonNull(secretHasher, "secretHasher");
        this.tokenCodec = Preconditions.requireNonNull(tokenCodec, "tokenCodec");
        this.auditEventRepository = Preconditions.requireNonNull(auditEventRepository, "auditEventRepository");
        this.clock = Preconditions.requireNonNull(clock, "clock");
        this.issuer = Preconditions.requireNonBlank(issuer, "issuer");
        this.audience = Preconditions.requireNonBlank(audience, "audience");
        this.tokenTtl = validatePositiveTtl(tokenTtl);
    }

    public IssuedTokenResult issueToken(IssueTokenCmd cmd) {
        Preconditions.requireNonNull(cmd, "cmd");
        Instant now = clock.instant();
        ClientId clientId = parseClientIdOrReject(cmd.rawClientId(), now);
        if (cmd.rawSecret() == null || cmd.rawSecret().isBlank()) {
            throw reject(clientId, "Blank client secret", now);
        }
        ApiClient client = authenticateClient(clientId, cmd.rawSecret(), now);
        Set<Role> grantedRoles = resolveGrantedRoles(client, cmd.requestedRoles(), now);

        Instant expiresAt = now.plus(tokenTtl);
        TokenClaims claims = new TokenClaims(
                UUID.randomUUID().toString(),
                client.id(),
                issuer,
                audience,
                grantedRoles,
                client.tokenVersion(),
                now,
                now,
                expiresAt);
        String accessToken = tokenCodec.encode(claims);
        auditEventRepository.record(new AuditEvent(
                UUID.randomUUID(),
                AuditAction.TOKEN_ISSUED,
                client.id(),
                client.id().value(),
                AuditOutcome.SUCCESS,
                "M2M access token issued",
                Map.of("tokenVersion", String.valueOf(client.tokenVersion())),
                now));
        return new IssuedTokenResult(accessToken, BEARER_TYPE, tokenTtl.toSeconds(), expiresAt, grantedRoles);
    }

    private ClientId parseClientIdOrReject(String rawClientId, Instant now) {
        try {
            return new ClientId(rawClientId);
        } catch (IllegalArgumentException ex) {
            throw reject(null, "Malformed client identifier", now);
        }
    }

    private ApiClient authenticateClient(ClientId clientId, String rawSecret, Instant now) {
        ApiClient client = clientRepository.findById(clientId).orElse(null);
        if (client == null) {
            throw reject(clientId, "Unknown client identifier", now);
        }
        if (!client.isActive()) {
            throw reject(clientId, "Client is revoked", now);
        }
        if (!secretHasher.matches(rawSecret, client.secretHash())) {
            throw reject(clientId, "Secret verification failed", now);
        }
        return client;
    }

    private Set<Role> resolveGrantedRoles(ApiClient client, Set<Role> requestedRoles, Instant now) {
        if (requestedRoles == null || requestedRoles.isEmpty()) {
            return client.roles();
        }
        if (!client.roles().containsAll(requestedRoles)) {
            throw reject(client.id(), "Requested roles exceed client grants", now);
        }
        return Set.copyOf(requestedRoles);
    }

    private InvalidCredentialsException reject(ClientId clientId, String auditDetail, Instant now) {
        String actor = clientId == null ? "anonymous" : clientId.value();
        auditEventRepository.record(new AuditEvent(
                UUID.randomUUID(),
                AuditAction.TOKEN_REJECTED,
                clientId,
                actor,
                AuditOutcome.FAILURE,
                auditDetail,
                Map.of(),
                now));
        return new InvalidCredentialsException(GENERIC_AUTH_ERROR);
    }

    private static Duration validatePositiveTtl(Duration ttl) {
        Preconditions.requireNonNull(ttl, "tokenTtl");
        if (ttl.isZero() || ttl.isNegative()) {
            throw new IllegalArgumentException("tokenTtl must be positive");
        }
        return ttl;
    }
}
