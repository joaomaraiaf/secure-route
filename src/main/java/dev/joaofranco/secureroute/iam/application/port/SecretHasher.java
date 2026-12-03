package dev.joaofranco.secureroute.iam.application.port;

public interface SecretHasher {

    String generateRawSecret();

    String hash(String rawSecret);

    boolean matches(String rawSecret, String encodedHash);
}
