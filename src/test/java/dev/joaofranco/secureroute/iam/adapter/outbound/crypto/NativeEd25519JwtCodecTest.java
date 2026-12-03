package dev.joaofranco.secureroute.iam.adapter.outbound.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.InvalidTokenException;
import dev.joaofranco.secureroute.iam.domain.Role;
import dev.joaofranco.secureroute.iam.domain.TokenClaims;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.EdECPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class NativeEd25519JwtCodecTest {

    private static final String ISSUER = "secure-route-iam";
    private static final String AUDIENCE = "eligibility-api";
    private static final Instant IAT = Instant.parse("2026-12-02T12:00:00Z");
    private static final Instant NBF = Instant.parse("2026-12-02T12:00:00Z");
    private static final Instant EXP = Instant.parse("2026-12-02T12:15:00Z");

    private final Ed25519KeyRing keyRing = Ed25519KeyRing.generate("kid-2026-12");
    private final NativeEd25519JwtCodec codec = new NativeEd25519JwtCodec(keyRing, ISSUER, AUDIENCE);

    private TokenClaims sampleClaims() {
        return new TokenClaims(
                "jti-abc-123",
                new ClientId("partner-acme"),
                ISSUER,
                AUDIENCE,
                Set.of(Role.PARTNER_READ, Role.PARTNER_WRITE),
                3L,
                IAT,
                NBF,
                EXP);
    }

    private static String b64Url(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    private String signRaw(String headerJson, String payloadJson, PrivateKey signingKey) throws Exception {
        String signingInput = b64Url(headerJson) + "." + b64Url(payloadJson);
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(signingKey);
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String signatureB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign());
        return signingInput + "." + signatureB64;
    }

    @Test
    void shouldEncodeAndDecodeValidEd25519JwtRoundTrip() {
        TokenClaims original = sampleClaims();

        String jwt = codec.encode(original);
        TokenClaims decoded = codec.decode(jwt);

        assertThat(jwt.split("\\.", -1)).hasSize(3);
        assertThat(decoded).isEqualTo(original);
        assertThat(codec.publicKeys()).hasSize(1);
        assertThat(codec.publicKeys().getFirst().kid()).isEqualTo("kid-2026-12");
    }

    @Test
    void shouldVerifyTokenSignedWithPreviousKeyAfterRotation() {
        Ed25519KeyRing oldRing = Ed25519KeyRing.generate("kid-v1");
        NativeEd25519JwtCodec oldCodec = new NativeEd25519JwtCodec(oldRing, ISSUER, AUDIENCE);
        String oldToken = oldCodec.encode(sampleClaims());

        EdECPublicKey oldPub = oldRing.verificationKey("kid-v1").orElseThrow();
        Ed25519KeyRing rotatedRing = Ed25519KeyRing.generate("kid-v2").withAdditionalVerificationKey("kid-v1", oldPub);
        NativeEd25519JwtCodec newCodec = new NativeEd25519JwtCodec(rotatedRing, ISSUER, AUDIENCE);

        assertThat(newCodec.decode(oldToken)).isEqualTo(sampleClaims());
        assertThat(newCodec.publicKeys()).hasSize(2);
    }

    @Test
    void shouldRejectNullClaimsOnEncodeAndInvalidConstructorArgs() {
        assertThatThrownBy(() -> codec.encode(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new NativeEd25519JwtCodec(null, ISSUER, AUDIENCE))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new NativeEd25519JwtCodec(keyRing, null, AUDIENCE))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new NativeEd25519JwtCodec(keyRing, "  ", AUDIENCE))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new NativeEd25519JwtCodec(keyRing, ISSUER, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new NativeEd25519JwtCodec(keyRing, ISSUER, "  "))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {
                "   ",
                "only-one-segment",
                "two.segments",
                "a.b.c.d",
                ".payload.sig",
                "header..sig",
                "header.payload.",
                "not+url/safe.payload.sig",
                "padded=.payload.sig",
                "a.b.c"
            })
    void shouldRejectMalformedCompactJwtStrings(String malformed) {
        assertThatThrownBy(() -> codec.decode(malformed)).isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void shouldRejectTamperedPayloadOrTamperedHeaderOrWrongKey() {
        String jwt = codec.encode(sampleClaims());
        String[] parts = jwt.split("\\.", -1);

        // Tampered payload
        String tamperedPayload = b64Url("""
                {"jti":"jti-abc-123","sub":"partner-evil","iss":"secure-route-iam","aud":"eligibility-api","roles":["ADMIN"],"ver":3,"iat":1796212800,"nbf":1796212800,"exp":1796213700}""");
        assertThatThrownBy(() -> codec.decode(parts[0] + "." + tamperedPayload + "." + parts[2]))
                .isInstanceOf(InvalidTokenException.class);

        // Tampered signature byte
        byte[] sigBytes = Base64.getUrlDecoder().decode(parts[2]);
        sigBytes[32] ^= 0x01;
        String tamperedSig = Base64.getUrlEncoder().withoutPadding().encodeToString(sigBytes);
        assertThatThrownBy(() -> codec.decode(parts[0] + "." + parts[1] + "." + tamperedSig))
                .isInstanceOf(InvalidTokenException.class);

        // Truncated/corrupted signature length (triggers JDK SignatureException -> must fail with
        // InvalidTokenException, not 500)
        assertThatThrownBy(() -> codec.decode(parts[0] + "." + parts[1] + ".AAAA"))
                .isInstanceOf(InvalidTokenException.class);

        // Signed by an untrusted key
        NativeEd25519JwtCodec attackerCodec =
                new NativeEd25519JwtCodec(Ed25519KeyRing.generate("kid-2026-12"), ISSUER, AUDIENCE);
        String forgedToken = attackerCodec.encode(sampleClaims());
        assertThatThrownBy(() -> codec.decode(forgedToken)).isInstanceOf(InvalidTokenException.class);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "[]",
                "{invalid-json",
                "{\"alg\":\"none\",\"typ\":\"JWT\",\"kid\":\"kid-2026-12\"}",
                "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"kid-2026-12\"}",
                "{\"alg\":123,\"typ\":\"JWT\",\"kid\":\"kid-2026-12\"}",
                "{\"typ\":\"JWT\",\"kid\":\"kid-2026-12\"}",
                "{\"alg\":\"EdDSA\",\"typ\":\"OTHER\",\"kid\":\"kid-2026-12\"}",
                "{\"alg\":\"EdDSA\",\"kid\":\"kid-2026-12\"}",
                "{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}",
                "{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"unknown-kid\"}",
                "{\"alg\":\"none\",\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"kid-2026-12\"}"
            })
    void shouldRejectInvalidOrAttackHeaders(String maliciousHeaderJson) throws Exception {
        String validPayload = """
                {"jti":"jti-1","sub":"partner-acme","iss":"secure-route-iam","aud":"eligibility-api","roles":["PARTNER_READ"],"ver":1,"iat":1796212800,"nbf":1796212800,"exp":1796213700}""";
        String token = signRaw(maliciousHeaderJson, validPayload, keyRing.signingKey());

        assertThatThrownBy(() -> codec.decode(token)).isInstanceOf(InvalidTokenException.class);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "[]",
                "{not-json",
                "{\"sub\":\"partner-acme\",\"sub\":\"partner-evil\",\"jti\":\"j1\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":123,\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"BAD!\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"wrong-issuer\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"wrong-audience\",\"roles\":[\"PARTNER_READ\"],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":\"PARTNER_READ\",\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":{\"a\":\"PARTNER_READ\"},\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[123],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"UNKNOWN\"],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"ver\":\"1\",\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"ver\":1.5,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"ver\":0,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796213700}",
                "{\"jti\":\"j1\",\"sub\":\"partner-acme\",\"iss\":\"secure-route-iam\",\"aud\":\"eligibility-api\",\"roles\":[\"PARTNER_READ\"],\"ver\":1,\"iat\":1796212800,\"nbf\":1796212800,\"exp\":1796212800}"
            })
    void shouldRejectInvalidOrMaliciousPayloadsEvenWithValidSignature(String badPayloadJson) throws Exception {
        String validHeader = "{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"kid-2026-12\"}";
        String token = signRaw(validHeader, badPayloadJson, keyRing.signingKey());

        assertThatThrownBy(() -> codec.decode(token)).isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void shouldRejectTrailingDotAndInvalidBase64InSignatureSegment() {
        String jwt = codec.encode(sampleClaims());
        String[] parts = jwt.split("\\.", -1);

        assertThatThrownBy(() -> codec.decode(jwt + ".")).isInstanceOf(InvalidTokenException.class);
        assertThatThrownBy(() -> codec.decode(parts[0] + "." + parts[1] + ".not+valid/b64="))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void shouldFailClosedWhenSignatureAlgorithmIsUnavailable() {
        NativeEd25519JwtCodec broken = new NativeEd25519JwtCodec(keyRing, ISSUER, AUDIENCE, "NO_SUCH_SIG_ALGO");
        String validJwt = codec.encode(sampleClaims());

        assertThatThrownBy(() -> broken.encode(sampleClaims())).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> broken.decode(validJwt)).isInstanceOf(IllegalStateException.class);
    }
}
