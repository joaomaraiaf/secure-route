package dev.joaofranco.secureroute.iam.adapter.outbound.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.joaofranco.secureroute.iam.application.port.PublicJwk;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.EdECPublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class Ed25519KeyRingTest {

    @Test
    void shouldGenerateValidKeyRingAndExportRfc8037PublicJwk() {
        Ed25519KeyRing keyRing = Ed25519KeyRing.generate("key-2026-12");

        assertThat(keyRing.activeKeyId()).isEqualTo("key-2026-12");
        assertThat(keyRing.signingKey()).isNotNull();
        assertThat(keyRing.verificationKey("key-2026-12")).isPresent();
        assertThat(keyRing.verificationKey("unknown-key")).isEmpty();

        List<PublicJwk> jwks = keyRing.toPublicJwks();
        assertThat(jwks).hasSize(1);
        PublicJwk jwk = jwks.getFirst();
        assertThat(jwk.kty()).isEqualTo("OKP");
        assertThat(jwk.crv()).isEqualTo("Ed25519");
        assertThat(jwk.kid()).isEqualTo("key-2026-12");
        assertThat(jwk.use()).isEqualTo("sig");
        assertThat(jwk.alg()).isEqualTo("EdDSA");
        assertThat(Base64.getUrlDecoder().decode(jwk.x())).hasSize(32);
    }

    @Test
    void shouldSupportMultipleVerificationKeysForZeroDowntimeRotation() {
        Ed25519KeyRing oldRing = Ed25519KeyRing.generate("key-v1");
        Ed25519KeyRing newRing = Ed25519KeyRing.generate("key-v2");
        EdECPublicKey oldPublicKey = oldRing.verificationKey("key-v1").orElseThrow();

        Ed25519KeyRing rotated = newRing.withAdditionalVerificationKey("key-v1", oldPublicKey);

        assertThat(rotated.activeKeyId()).isEqualTo("key-v2");
        assertThat(rotated.verificationKey("key-v1")).contains(oldPublicKey);
        assertThat(rotated.verificationKey("key-v2")).isPresent();
        assertThat(rotated.toPublicJwks()).extracting(PublicJwk::kid).containsExactlyInAnyOrder("key-v1", "key-v2");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void shouldRejectBlankKeyIdOnGenerateAndAdd(String invalidKeyId) {
        Ed25519KeyRing valid = Ed25519KeyRing.generate("key-v1");
        EdECPublicKey pub = valid.verificationKey("key-v1").orElseThrow();

        assertThatThrownBy(() -> Ed25519KeyRing.generate(invalidKeyId)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> valid.withAdditionalVerificationKey(invalidKeyId, pub))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldRejectInvalidKeyRingConstruction() {
        Ed25519KeyRing valid = Ed25519KeyRing.generate("key-v1");
        EdECPublicKey pub = valid.verificationKey("key-v1").orElseThrow();

        assertThatThrownBy(() -> valid.withAdditionalVerificationKey("key-v2", null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Ed25519KeyRing(null, valid.signingKey(), Map.of("key-v1", pub)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Ed25519KeyRing("  ", valid.signingKey(), Map.of("key-v1", pub)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Ed25519KeyRing("key-v1", null, Map.of("key-v1", pub)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Ed25519KeyRing("key-v1", valid.signingKey(), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Ed25519KeyRing("key-v2", valid.signingKey(), Map.of("key-v1", pub)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldRejectNullKeyIdLookup() {
        Ed25519KeyRing valid = Ed25519KeyRing.generate("key-v1");

        assertThat(valid.verificationKey(null)).isEmpty();
    }

    @Test
    void shouldFailClosedWhenKeyPairAlgorithmIsUnavailable() {
        assertThatThrownBy(() -> Ed25519KeyRing.generate("key-v1", "NO_SUCH_CURVE"))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void shouldRejectNonEd25519EncodedKeyLength() throws Exception {
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048);
        KeyPair rsaPair = rsaGen.generateKeyPair();

        assertThatThrownBy(() -> Ed25519KeyRing.extractRawPublicKeyBytes(rsaPair.getPublic()))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
