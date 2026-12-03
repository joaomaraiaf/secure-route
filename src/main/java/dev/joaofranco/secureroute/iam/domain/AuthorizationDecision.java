package dev.joaofranco.secureroute.iam.domain;

import java.util.Set;

public sealed interface AuthorizationDecision permits AuthorizationDecision.Allowed, AuthorizationDecision.Denied {

    record Allowed(ClientId clientId, Set<Role> roles) implements AuthorizationDecision {
        public Allowed {
            DomainPreconditions.requireNonNull(clientId, "clientId");
            roles = DomainPreconditions.requireNonEmptyRoles(roles, "roles");
        }
    }

    record Denied(DenialReason reason, String detail) implements AuthorizationDecision {
        public Denied {
            DomainPreconditions.requireNonNull(reason, "reason");
            DomainPreconditions.requireNonBlank(detail, "detail");
        }
    }
}
