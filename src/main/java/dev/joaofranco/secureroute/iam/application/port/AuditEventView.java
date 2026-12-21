package dev.joaofranco.secureroute.iam.application.port;

import dev.joaofranco.secureroute.iam.domain.AuditAction;
import dev.joaofranco.secureroute.iam.domain.AuditOutcome;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public record AuditEventView(
        UUID id,
        AuditAction action,
        String clientId,
        String actor,
        AuditOutcome outcome,
        String detail,
        Map<String, String> metadata,
        Instant occurredAt) {}
