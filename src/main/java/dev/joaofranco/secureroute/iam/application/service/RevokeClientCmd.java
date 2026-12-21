package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.shared.Preconditions;

public record RevokeClientCmd(ClientId clientId, String actor) {

    public RevokeClientCmd {
        Preconditions.requireNonNull(clientId, "clientId");
        Preconditions.requireNonBlank(actor, "actor");
    }
}
