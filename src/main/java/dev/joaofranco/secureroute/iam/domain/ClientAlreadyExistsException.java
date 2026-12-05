package dev.joaofranco.secureroute.iam.domain;

public final class ClientAlreadyExistsException extends RuntimeException {

    public ClientAlreadyExistsException(ClientId clientId) {
        super("Client already exists: " + clientId.value());
    }
}
