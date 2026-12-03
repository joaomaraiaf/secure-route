package dev.joaofranco.secureroute.iam.domain;

public final class ClientRevokedException extends RuntimeException {

    public ClientRevokedException(ClientId clientId) {
        super("Client is revoked: " + clientId.value());
    }
}
