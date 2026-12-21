package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.application.port.ApiClientRepository;
import dev.joaofranco.secureroute.iam.application.port.AuditEventRepository;
import dev.joaofranco.secureroute.iam.application.port.SecretHasher;
import dev.joaofranco.secureroute.iam.domain.ApiClient;
import dev.joaofranco.secureroute.iam.domain.AuditAction;
import dev.joaofranco.secureroute.iam.domain.AuditEvent;
import dev.joaofranco.secureroute.iam.domain.AuditOutcome;
import dev.joaofranco.secureroute.iam.domain.ClientAlreadyExistsException;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.ClientNotFoundException;
import dev.joaofranco.secureroute.shared.Preconditions;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public final class ManageClientService {

    private final ApiClientRepository clientRepository;
    private final SecretHasher secretHasher;
    private final AuditEventRepository auditEventRepository;
    private final Clock clock;

    public ManageClientService(
            ApiClientRepository clientRepository,
            SecretHasher secretHasher,
            AuditEventRepository auditEventRepository,
            Clock clock) {
        this.clientRepository = Preconditions.requireNonNull(clientRepository, "clientRepository");
        this.secretHasher = Preconditions.requireNonNull(secretHasher, "secretHasher");
        this.auditEventRepository = Preconditions.requireNonNull(auditEventRepository, "auditEventRepository");
        this.clock = Preconditions.requireNonNull(clock, "clock");
    }

    public RegisteredClientResult registerClient(RegisterClientCmd cmd) {
        Preconditions.requireNonNull(cmd, "cmd");
        if (clientRepository.existsById(cmd.clientId())) {
            throw new ClientAlreadyExistsException(cmd.clientId());
        }
        Instant now = clock.instant();
        String rawSecret = secretHasher.generateRawSecret();
        String secretHash = secretHasher.hash(rawSecret);
        ApiClient registered = ApiClient.register(cmd.clientId(), cmd.displayName(), secretHash, cmd.roles(), now);
        ApiClient saved = clientRepository.save(registered);
        recordSuccess(
                AuditAction.CLIENT_REGISTERED,
                saved.id(),
                cmd.actor(),
                "API client registered",
                Map.of("roleCount", String.valueOf(saved.roles().size())),
                now);
        return new RegisteredClientResult(saved, rawSecret);
    }

    public RotatedSecretResult rotateSecret(RotateSecretCmd cmd) {
        Preconditions.requireNonNull(cmd, "cmd");
        ApiClient existing = loadOrThrow(cmd.clientId());
        Instant now = clock.instant();
        String rawSecret = secretHasher.generateRawSecret();
        ApiClient rotated = existing.rotateSecret(secretHasher.hash(rawSecret), now);
        ApiClient saved = clientRepository.save(rotated);
        recordSuccess(
                AuditAction.SECRET_ROTATED,
                saved.id(),
                cmd.actor(),
                "Client secret rotated",
                Map.of("tokenVersion", String.valueOf(saved.tokenVersion())),
                now);
        return new RotatedSecretResult(saved.id(), saved.tokenVersion(), rawSecret, saved.updatedAt());
    }

    public ApiClient revokeClient(RevokeClientCmd cmd) {
        Preconditions.requireNonNull(cmd, "cmd");
        ApiClient existing = loadOrThrow(cmd.clientId());
        Instant now = clock.instant();
        ApiClient revoked = existing.revoke(now);
        if (revoked == existing) {
            return existing;
        }
        ApiClient saved = clientRepository.save(revoked);
        recordSuccess(
                AuditAction.CLIENT_REVOKED,
                saved.id(),
                cmd.actor(),
                "API client revoked",
                Map.of("tokenVersion", String.valueOf(saved.tokenVersion())),
                now);
        return saved;
    }

    private ApiClient loadOrThrow(ClientId clientId) {
        return clientRepository.findById(clientId).orElseThrow(() -> new ClientNotFoundException(clientId));
    }

    private void recordSuccess(
            AuditAction action,
            ClientId clientId,
            String actor,
            String detail,
            Map<String, String> metadata,
            Instant occurredAt) {
        auditEventRepository.record(new AuditEvent(
                UUID.randomUUID(), action, clientId, actor, AuditOutcome.SUCCESS, detail, metadata, occurredAt));
    }
}
