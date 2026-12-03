package dev.joaofranco.secureroute.iam.adapter.outbound.crypto;

import dev.joaofranco.secureroute.iam.application.port.SecretHasher;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class Pbkdf2SecretHasher implements SecretHasher {

    private static final String PREFIX = "pbkdf2";
    private static final String HASH_ALGO_LABEL = "sha512";
    private static final String DEFAULT_JCA_ALGORITHM = "PBKDF2WithHmacSHA512";
    private static final int DEFAULT_ITERATIONS = 210_000;
    private static final int MIN_ITERATIONS = 1_000;
    private static final int RAW_SECRET_BYTES = 32;
    private static final int SALT_BYTES = 16;
    private static final int DERIVED_KEY_BITS = 256;
    private static final int EXPECTED_PARTS = 5;

    private final int iterations;
    private final SecureRandom random;
    private final String algorithm;

    public Pbkdf2SecretHasher() {
        this(DEFAULT_ITERATIONS, new SecureRandom(), DEFAULT_JCA_ALGORITHM);
    }

    public Pbkdf2SecretHasher(int iterations, SecureRandom random) {
        this(iterations, random, DEFAULT_JCA_ALGORITHM);
    }

    Pbkdf2SecretHasher(int iterations, SecureRandom random, String algorithm) {
        if (iterations < MIN_ITERATIONS) {
            throw new IllegalArgumentException("iterations must be at least " + MIN_ITERATIONS);
        }
        if (random == null) {
            throw new IllegalArgumentException("random must not be null");
        }
        this.iterations = iterations;
        this.random = random;
        this.algorithm = algorithm;
    }

    @Override
    public String generateRawSecret() {
        byte[] bytes = new byte[RAW_SECRET_BYTES];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @Override
    public String hash(String rawSecret) {
        if (rawSecret == null || rawSecret.isBlank()) {
            throw new IllegalArgumentException("rawSecret must not be blank");
        }
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        byte[] derived = derive(rawSecret.toCharArray(), salt, iterations);
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return PREFIX
                + "$"
                + HASH_ALGO_LABEL
                + "$"
                + iterations
                + "$"
                + encoder.encodeToString(salt)
                + "$"
                + encoder.encodeToString(derived);
    }

    @Override
    public boolean matches(String rawSecret, String encodedHash) {
        if (rawSecret == null || rawSecret.isBlank() || encodedHash == null || encodedHash.isBlank()) {
            return false;
        }
        ParsedHash parsed = parseEncodedHash(encodedHash);
        if (parsed == null) {
            return false;
        }
        byte[] actual = derive(rawSecret.toCharArray(), parsed.salt(), parsed.iterations());
        return MessageDigest.isEqual(parsed.expected(), actual);
    }

    private ParsedHash parseEncodedHash(String encodedHash) {
        String[] parts = encodedHash.split("\\$", -1);
        if (parts.length != EXPECTED_PARTS || !PREFIX.equals(parts[0]) || !HASH_ALGO_LABEL.equals(parts[1])) {
            return null;
        }
        Integer parsedIterations = parseValidIterations(parts[2]);
        if (parsedIterations == null) {
            return null;
        }
        byte[] salt = decodeNonEmptyBase64Url(parts[3]);
        byte[] expected = decodeNonEmptyBase64Url(parts[4]);
        if (salt == null || expected == null) {
            return null;
        }
        return new ParsedHash(parsedIterations, salt, expected);
    }

    private static Integer parseValidIterations(String raw) {
        try {
            int value = Integer.parseInt(raw);
            return value < MIN_ITERATIONS ? null : value;
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static byte[] decodeNonEmptyBase64Url(String raw) {
        if (raw.isEmpty()) {
            return null;
        }
        try {
            return Base64.getUrlDecoder().decode(raw);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private byte[] derive(char[] secret, byte[] salt, int iterationCount) {
        PBEKeySpec spec = new PBEKeySpec(secret, salt, iterationCount, DERIVED_KEY_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(algorithm);
            return factory.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to derive PBKDF2 key using " + algorithm, ex);
        } finally {
            spec.clearPassword();
        }
    }

    private record ParsedHash(int iterations, byte[] salt, byte[] expected) {}
}
