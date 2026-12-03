package dev.joaofranco.secureroute.iam.adapter.outbound.crypto;

import dev.joaofranco.secureroute.iam.application.port.PublicJwk;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.EdECPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public record Ed25519KeyRing(String activeKeyId, PrivateKey signingKey, Map<String, EdECPublicKey> verificationKeys) {

    private static final String DEFAULT_KEY_ALGORITHM = "Ed25519";
    private static final int ED25519_SPKI_LENGTH = 44;
    private static final int ED25519_SPKI_PREFIX_LENGTH = 12;

    public Ed25519KeyRing {
        if (activeKeyId == null || activeKeyId.isBlank()) {
            throw new IllegalArgumentException("activeKeyId must not be blank");
        }
        if (signingKey == null) {
            throw new IllegalArgumentException("signingKey must not be null");
        }
        if (verificationKeys == null || !verificationKeys.containsKey(activeKeyId)) {
            throw new IllegalArgumentException("verificationKeys must contain activeKeyId");
        }
        verificationKeys = Map.copyOf(verificationKeys);
    }

    public static Ed25519KeyRing generate(String keyId) {
        return generate(keyId, DEFAULT_KEY_ALGORITHM);
    }

    static Ed25519KeyRing generate(String keyId, String algorithm) {
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        KeyPair pair = generateKeyPair(algorithm);
        return new Ed25519KeyRing(keyId, pair.getPrivate(), Map.of(keyId, (EdECPublicKey) pair.getPublic()));
    }

    public Ed25519KeyRing withAdditionalVerificationKey(String keyId, EdECPublicKey publicKey) {
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        if (publicKey == null) {
            throw new IllegalArgumentException("publicKey must not be null");
        }
        Map<String, EdECPublicKey> updated = new LinkedHashMap<>(verificationKeys);
        updated.put(keyId, publicKey);
        return new Ed25519KeyRing(activeKeyId, signingKey, updated);
    }

    public Optional<EdECPublicKey> verificationKey(String keyId) {
        if (keyId == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(verificationKeys.get(keyId));
    }

    public List<PublicJwk> toPublicJwks() {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return verificationKeys.entrySet().stream()
                .map(entry -> new PublicJwk(
                        "OKP",
                        "Ed25519",
                        entry.getKey(),
                        "sig",
                        "EdDSA",
                        encoder.encodeToString(extractRawPublicKeyBytes(entry.getValue()))))
                .toList();
    }

    // RFC 8410 Section 4: Ed25519 X.509 SPKI is always a 12-byte ASN.1 header + 32 raw key bytes.
    static byte[] extractRawPublicKeyBytes(PublicKey publicKey) {
        byte[] encoded = publicKey.getEncoded();
        if (encoded.length != ED25519_SPKI_LENGTH) {
            throw new IllegalArgumentException("Expected 44-byte Ed25519 X.509 SPKI public key");
        }
        return Arrays.copyOfRange(encoded, ED25519_SPKI_PREFIX_LENGTH, ED25519_SPKI_LENGTH);
    }

    private static KeyPair generateKeyPair(String algorithm) {
        try {
            return KeyPairGenerator.getInstance(algorithm).generateKeyPair();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("KeyPairGenerator algorithm unavailable: " + algorithm, ex);
        }
    }
}
