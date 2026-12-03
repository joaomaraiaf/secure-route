package dev.joaofranco.secureroute.iam.adapter.outbound.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.SecureRandom;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class Pbkdf2SecretHasherTest {

    private static final int FAST_ITERATIONS = 1_000;

    private final Pbkdf2SecretHasher hasher = new Pbkdf2SecretHasher(FAST_ITERATIONS, new SecureRandom());

    @Test
    void shouldGenerateDistinctHighEntropyUrlSafeSecrets() {
        String first = hasher.generateRawSecret();
        String second = hasher.generateRawSecret();

        assertThat(first).isNotEqualTo(second);
        assertThat(first).matches("^[A-Za-z0-9_-]{43}$");
        assertThat(Base64.getUrlDecoder().decode(first)).hasSize(32);
    }

    @Test
    void shouldHashAndMatchSecretWithUniqueRandomSaltPerInvocation() {
        String secret = hasher.generateRawSecret();

        String hash1 = hasher.hash(secret);
        String hash2 = hasher.hash(secret);

        assertThat(hash1).startsWith("pbkdf2$sha512$1000$");
        assertThat(hash1).isNotEqualTo(hash2);
        assertThat(hasher.matches(secret, hash1)).isTrue();
        assertThat(hasher.matches(secret, hash2)).isTrue();
        assertThat(hasher.matches(secret + "x", hash1)).isFalse();
        assertThat(hasher.matches("completely-different-secret", hash1)).isFalse();
    }

    @Test
    void shouldSupportDefaultOwaspIterationConstructor() {
        Pbkdf2SecretHasher defaultHasher = new Pbkdf2SecretHasher();
        String hash = defaultHasher.hash("my-secret-value");

        assertThat(hash).startsWith("pbkdf2$sha512$210000$");
        assertThat(defaultHasher.matches("my-secret-value", hash)).isTrue();
        assertThat(defaultHasher.matches("wrong-secret", hash)).isFalse();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void shouldRejectNullOrBlankSecretOnHash(String invalid) {
        assertThatThrownBy(() -> hasher.hash(invalid)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldRejectInvalidConstructorArguments() {
        assertThatThrownBy(() -> new Pbkdf2SecretHasher(999, new SecureRandom()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Pbkdf2SecretHasher(FAST_ITERATIONS, null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {
                "   ",
                "not-a-valid-hash",
                "pbkdf2$sha512$1000$onlyfourparts",
                "pbkdf2$sha512$1000$a$b$extra",
                "bcrypt$sha512$1000$AAAA$BBBB",
                "pbkdf2$sha256$1000$AAAA$BBBB",
                "pbkdf2$sha512$notanumber$AAAA$BBBB",
                "pbkdf2$sha512$0$AAAA$BBBB",
                "pbkdf2$sha512$-10$AAAA$BBBB",
                "pbkdf2$sha512$1000$***invalid***$AAAA",
                "pbkdf2$sha512$1000$AAAA$***invalid***",
                "pbkdf2$sha512$1000$$AAAA",
                "pbkdf2$sha512$1000$AAAA$"
            })
    void shouldReturnFalseForMalformedEncodedHashes(String malformedHash) {
        assertThat(hasher.matches("valid-secret", malformedHash)).isFalse();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void shouldReturnFalseForNullOrBlankRawSecretOnMatches(String invalidSecret) {
        String validHash = hasher.hash("valid-secret");

        assertThat(hasher.matches(invalidSecret, validHash)).isFalse();
    }

    @Test
    void shouldRejectTamperedMetadataOnOtherwiseValidHash() {
        String secret = "top-secret-partner-key";
        String validHash = hasher.hash(secret);

        assertThat(hasher.matches(secret, validHash + "$")).isFalse();
        assertThat(hasher.matches(secret, validHash.replace("pbkdf2$", "bcrypt$")))
                .isFalse();
        assertThat(hasher.matches(secret, validHash.replace("$sha512$", "$sha256$")))
                .isFalse();
        assertThat(hasher.matches(secret, validHash.replace("$1000$", "$999$"))).isFalse();
    }

    @Test
    void shouldFailClosedWithIllegalStateExceptionWhenJcaAlgorithmIsUnavailable() {
        Pbkdf2SecretHasher broken = new Pbkdf2SecretHasher(FAST_ITERATIONS, new SecureRandom(), "NO_SUCH_PBKDF2_ALGO");

        assertThatThrownBy(() -> broken.hash("secret")).isInstanceOf(IllegalStateException.class);
    }
}
