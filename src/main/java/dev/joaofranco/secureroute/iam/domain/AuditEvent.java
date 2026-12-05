package dev.joaofranco.secureroute.iam.domain;

import dev.joaofranco.secureroute.shared.Preconditions;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public record AuditEvent(
        UUID id,
        AuditAction action,
        ClientId clientId,
        String actor,
        AuditOutcome outcome,
        String detail,
        Map<String, String> metadata,
        Instant occurredAt) {

    public AuditEvent {
        Preconditions.requireNonNull(id, "id");
        Preconditions.requireNonNull(action, "action");
        Preconditions.requireNonBlank(actor, "actor");
        Preconditions.requireNonNull(outcome, "outcome");
        Preconditions.requireNonBlank(detail, "detail");
        Preconditions.requireNonNull(metadata, "metadata");
        Preconditions.requireNonNull(occurredAt, "occurredAt");
        for (String key : metadata.keySet()) {
            Preconditions.requireNonBlank(key, "metadata key");
        }
        metadata = Map.copyOf(metadata);
    }
}
