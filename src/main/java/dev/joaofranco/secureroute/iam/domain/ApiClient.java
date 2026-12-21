package dev.joaofranco.secureroute.iam.domain;

import dev.joaofranco.secureroute.shared.Preconditions;
import java.time.Instant;
import java.util.Set;

public record ApiClient(
        ClientId id,
        String displayName,
        String secretHash,
        Set<Role> roles,
        ClientStatus status,
        long tokenVersion,
        Instant createdAt,
        Instant updatedAt) {

    private static final int MIN_DISPLAY_NAME_LENGTH = 2;
    private static final int MAX_DISPLAY_NAME_LENGTH = 120;

    public ApiClient {
        Preconditions.requireNonNull(id, "id");
        displayName = validateDisplayName(displayName);
        Preconditions.requireNonBlank(secretHash, "secretHash");
        roles = DomainPreconditions.requireNonEmptyRoles(roles, "roles");
        Preconditions.requireNonNull(status, "status");
        Preconditions.requirePositive(tokenVersion, "tokenVersion");
        Preconditions.requireNonNull(createdAt, "createdAt");
        Preconditions.requireNonNull(updatedAt, "updatedAt");
        if (updatedAt.isBefore(createdAt)) {
            throw new IllegalArgumentException("updatedAt must not be before createdAt");
        }
    }

    public static ApiClient register(ClientId id, String displayName, String secretHash, Set<Role> roles, Instant now) {
        return new ApiClient(id, displayName, secretHash, roles, ClientStatus.ACTIVE, 1L, now, now);
    }

    public ApiClient rotateSecret(String newSecretHash, Instant now) {
        if (!isActive()) {
            throw new ClientRevokedException(id);
        }
        Preconditions.requireNonBlank(newSecretHash, "newSecretHash");
        requireNonBackdatedTimestamp(now);
        return new ApiClient(id, displayName, newSecretHash, roles, status, tokenVersion + 1L, createdAt, now);
    }

    public ApiClient revoke(Instant now) {
        requireNonBackdatedTimestamp(now);
        if (!isActive()) {
            return this;
        }
        return new ApiClient(
                id, displayName, secretHash, roles, ClientStatus.REVOKED, tokenVersion + 1L, createdAt, now);
    }

    public boolean isActive() {
        return status == ClientStatus.ACTIVE;
    }

    public boolean hasAnyRole(Set<Role> requiredRoles) {
        if (requiredRoles == null || requiredRoles.isEmpty()) {
            return false;
        }
        for (Role required : requiredRoles) {
            if (roles.contains(required)) {
                return true;
            }
        }
        return false;
    }

    private void requireNonBackdatedTimestamp(Instant now) {
        Preconditions.requireNonNull(now, "now");
        if (now.isBefore(updatedAt)) {
            throw new IllegalArgumentException("now must not be before updatedAt");
        }
    }

    private static String validateDisplayName(String raw) {
        String trimmed = Preconditions.requireNonBlank(raw, "displayName").trim();
        int length = trimmed.length();
        if (length < MIN_DISPLAY_NAME_LENGTH || length > MAX_DISPLAY_NAME_LENGTH) {
            throw new IllegalArgumentException("displayName must be between 2 and 120 characters");
        }
        if (containsControlChar(trimmed)) {
            throw new IllegalArgumentException("displayName must not contain control characters");
        }
        return trimmed;
    }

    private static boolean containsControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }
}
