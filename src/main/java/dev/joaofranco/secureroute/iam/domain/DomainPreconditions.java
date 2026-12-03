package dev.joaofranco.secureroute.iam.domain;

import java.util.Set;

final class DomainPreconditions {

    private DomainPreconditions() {}

    static <T> T requireNonNull(T value, String field) {
        if (value == null) {
            throw new IllegalArgumentException(field + " must not be null");
        }
        return value;
    }

    static String requireNonBlank(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return value;
    }

    static long requirePositive(long value, String field) {
        if (value <= 0) {
            throw new IllegalArgumentException(field + " must be positive");
        }
        return value;
    }

    static Set<Role> requireNonEmptyRoles(Set<Role> roles, String field) {
        if (roles == null || roles.isEmpty()) {
            throw new IllegalArgumentException(field + " must contain at least one role");
        }
        return Set.copyOf(roles);
    }
}
