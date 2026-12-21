package dev.joaofranco.secureroute.iam.application.port;

import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.ClientStatus;
import dev.joaofranco.secureroute.iam.domain.Role;
import java.time.Instant;
import java.util.Set;

public record ApiClientSummary(
        ClientId id,
        String displayName,
        Set<Role> roles,
        ClientStatus status,
        long tokenVersion,
        Instant createdAt,
        Instant updatedAt) {}
