package dev.joaofranco.secureroute.iam.domain;

public final class InvalidCredentialsException extends RuntimeException {

    public InvalidCredentialsException(String message) {
        super(message);
    }
}
