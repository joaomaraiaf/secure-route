package dev.joaofranco.secureroute.iam.domain;

public final class ClientNotFoundException extends RuntimeException {

    public ClientNotFoundException(ClientId clientId) {
        super("Client not found: " + clientId.value());
    }
}
