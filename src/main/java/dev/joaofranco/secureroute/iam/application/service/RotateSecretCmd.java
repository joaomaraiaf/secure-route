package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.shared.Preconditions;

public record RotateSecretCmd(ClientId clientId, String actor) {

    public RotateSecretCmd {
        Preconditions.requireNonNull(clientId, "clientId");
        Preconditions.requireNonBlank(actor, "actor");
    }
}
