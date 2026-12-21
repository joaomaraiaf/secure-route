package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.Role;
import dev.joaofranco.secureroute.shared.Preconditions;
import java.util.Set;

public record RegisterClientCmd(ClientId clientId, String displayName, Set<Role> roles, String actor) {

    public RegisterClientCmd {
        Preconditions.requireNonNull(clientId, "clientId");
        Preconditions.requireNonBlank(actor, "actor");
    }
}
