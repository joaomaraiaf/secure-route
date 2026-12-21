package dev.joaofranco.secureroute.iam.domain;

import java.util.Set;

final class DomainPreconditions {

    private DomainPreconditions() {}

    static Set<Role> requireNonEmptyRoles(Set<Role> roles, String field) {
        if (roles == null || roles.isEmpty()) {
            throw new IllegalArgumentException(field + " must contain at least one role");
        }
        return Set.copyOf(roles);
    }
}
