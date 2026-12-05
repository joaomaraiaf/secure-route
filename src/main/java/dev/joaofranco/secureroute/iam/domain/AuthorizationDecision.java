package dev.joaofranco.secureroute.iam.domain;

import dev.joaofranco.secureroute.shared.Preconditions;
import java.util.Set;

public sealed interface AuthorizationDecision permits AuthorizationDecision.Allowed, AuthorizationDecision.Denied {

    record Allowed(ClientId clientId, Set<Role> roles) implements AuthorizationDecision {
        public Allowed {
            Preconditions.requireNonNull(clientId, "clientId");
            roles = DomainPreconditions.requireNonEmptyRoles(roles, "roles");
        }
    }

    record Denied(DenialReason reason, String detail) implements AuthorizationDecision {
        public Denied {
            Preconditions.requireNonNull(reason, "reason");
            Preconditions.requireNonBlank(detail, "detail");
        }
    }
}
