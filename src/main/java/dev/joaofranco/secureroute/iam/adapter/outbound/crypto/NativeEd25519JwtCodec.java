package dev.joaofranco.secureroute.iam.adapter.outbound.crypto;

import dev.joaofranco.secureroute.iam.application.port.PublicJwk;
import dev.joaofranco.secureroute.iam.application.port.TokenCodec;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.InvalidTokenException;
import dev.joaofranco.secureroute.iam.domain.Role;
import dev.joaofranco.secureroute.iam.domain.TokenClaims;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.EdECPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

public final class NativeEd25519JwtCodec implements TokenCodec {

    private static final String EXPECTED_ALG = "EdDSA";
    private static final String EXPECTED_TYP = "JWT";
    private static final String DEFAULT_SIG_ALGORITHM = "Ed25519";
    private static final int JWT_SEGMENTS = 3;
    private static final Pattern BASE64URL_PATTERN = Pattern.compile("^[A-Za-z0-9_-]+$");

    private final Ed25519KeyRing keyRing;
    private final String expectedIssuer;
    private final String expectedAudience;
    private final String signatureAlgorithm;
    private final JsonMapper jsonMapper;

    public NativeEd25519JwtCodec(Ed25519KeyRing keyRing, String expectedIssuer, String expectedAudience) {
        this(keyRing, expectedIssuer, expectedAudience, DEFAULT_SIG_ALGORITHM);
    }

    NativeEd25519JwtCodec(
            Ed25519KeyRing keyRing, String expectedIssuer, String expectedAudience, String signatureAlgorithm) {
        if (keyRing == null) {
            throw new IllegalArgumentException("keyRing must not be null");
        }
        if (expectedIssuer == null || expectedIssuer.isBlank()) {
            throw new IllegalArgumentException("expectedIssuer must not be blank");
        }
        if (expectedAudience == null || expectedAudience.isBlank()) {
            throw new IllegalArgumentException("expectedAudience must not be blank");
        }
        this.keyRing = keyRing;
        this.expectedIssuer = expectedIssuer;
        this.expectedAudience = expectedAudience;
        this.signatureAlgorithm = signatureAlgorithm;
        // Reject duplicate JSON keys (e.g. {"alg":"none","alg":"EdDSA"}) to prevent parser-differential attacks.
        this.jsonMapper = JsonMapper.builder()
                .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .build();
    }

    @Override
    public String encode(TokenClaims claims) {
        if (claims == null) {
            throw new IllegalArgumentException("claims must not be null");
        }
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String headerB64 = encoder.encodeToString(serializeHeader());
        String payloadB64 = encoder.encodeToString(serializePayload(claims));
        String signingInput = headerB64 + "." + payloadB64;
        byte[] signature = sign(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + encoder.encodeToString(signature);
    }

    @Override
    public TokenClaims decode(String token) {
        String[] parts = splitSegments(token);
        JsonNode header = parseJsonObject(decodeBase64Url(parts[0]), "header");
        EdECPublicKey verificationKey = resolveVerificationKey(header);

        byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        byte[] signatureBytes = decodeBase64Url(parts[2]);
        if (!verify(signingInput, signatureBytes, verificationKey)) {
            throw new InvalidTokenException("Invalid JWT signature");
        }

        JsonNode payload = parseJsonObject(decodeBase64Url(parts[1]), "payload");
        return extractClaims(payload);
    }

    @Override
    public List<PublicJwk> publicKeys() {
        return keyRing.toPublicJwks();
    }

    private byte[] serializeHeader() {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", EXPECTED_ALG);
        header.put("typ", EXPECTED_TYP);
        header.put("kid", keyRing.activeKeyId());
        return jsonMapper.writeValueAsBytes(header);
    }

    private byte[] serializePayload(TokenClaims claims) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("jti", claims.tokenId());
        payload.put("sub", claims.subject().value());
        payload.put("iss", claims.issuer());
        payload.put("aud", claims.audience());
        payload.put("roles", claims.roles().stream().map(Role::name).sorted().toList());
        payload.put("ver", claims.tokenVersion());
        payload.put("iat", claims.issuedAt().getEpochSecond());
        payload.put("nbf", claims.notBefore().getEpochSecond());
        payload.put("exp", claims.expiresAt().getEpochSecond());
        return jsonMapper.writeValueAsBytes(payload);
    }

    private static String[] splitSegments(String token) {
        if (token == null || token.isBlank()) {
            throw new InvalidTokenException("Token must not be blank");
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != JWT_SEGMENTS) {
            throw new InvalidTokenException("JWT must contain exactly 3 segments");
        }
        return parts;
    }

    private static byte[] decodeBase64Url(String segment) {
        if (!BASE64URL_PATTERN.matcher(segment).matches()) {
            throw new InvalidTokenException("Invalid Base64URL segment");
        }
        try {
            return Base64.getUrlDecoder().decode(segment);
        } catch (IllegalArgumentException ex) {
            throw new InvalidTokenException("Malformed Base64URL segment", ex);
        }
    }

    private JsonNode parseJsonObject(byte[] bytes, String partName) {
        try {
            JsonNode node = jsonMapper.readTree(bytes);
            if (!node.isObject()) {
                throw new InvalidTokenException("JWT " + partName + " must be a JSON object");
            }
            return node;
        } catch (JacksonException ex) {
            throw new InvalidTokenException("Malformed JWT " + partName, ex);
        }
    }

    private EdECPublicKey resolveVerificationKey(JsonNode header) {
        String alg = requireStringField(header, "alg");
        String typ = requireStringField(header, "typ");
        String kid = requireStringField(header, "kid");
        if (!EXPECTED_ALG.equals(alg) || !EXPECTED_TYP.equals(typ)) {
            throw new InvalidTokenException("Unsupported JWT alg or typ");
        }
        return keyRing.verificationKey(kid).orElseThrow(() -> new InvalidTokenException("Unknown JWT key id: " + kid));
    }

    private TokenClaims extractClaims(JsonNode payload) {
        String jti = requireStringField(payload, "jti");
        String sub = requireStringField(payload, "sub");
        String iss = requireStringField(payload, "iss");
        String aud = requireStringField(payload, "aud");
        if (!expectedIssuer.equals(iss) || !expectedAudience.equals(aud)) {
            throw new InvalidTokenException("Invalid JWT issuer or audience");
        }
        Set<Role> roles = extractRoles(payload);
        long ver = requireLongField(payload, "ver");
        Instant iat = Instant.ofEpochSecond(requireLongField(payload, "iat"));
        Instant nbf = Instant.ofEpochSecond(requireLongField(payload, "nbf"));
        Instant exp = Instant.ofEpochSecond(requireLongField(payload, "exp"));
        try {
            return new TokenClaims(jti, new ClientId(sub), iss, aud, roles, ver, iat, nbf, exp);
        } catch (IllegalArgumentException ex) {
            throw new InvalidTokenException("Invalid JWT claim values", ex);
        }
    }

    private static Set<Role> extractRoles(JsonNode payload) {
        JsonNode rolesNode = payload.get("roles");
        if (rolesNode == null || !rolesNode.isArray() || rolesNode.isEmpty()) {
            throw new InvalidTokenException("JWT roles claim must be a non-empty array");
        }
        Set<Role> roles = new HashSet<>();
        for (JsonNode item : rolesNode) {
            if (!item.isString()) {
                throw new InvalidTokenException("JWT role entry must be a string");
            }
            try {
                roles.add(Role.fromName(item.asString()));
            } catch (IllegalArgumentException ex) {
                throw new InvalidTokenException("Unknown role in JWT", ex);
            }
        }
        return Set.copyOf(roles);
    }

    private static String requireStringField(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || !value.isString()) {
            throw new InvalidTokenException("Missing or non-string JWT field: " + field);
        }
        return value.asString();
    }

    private static long requireLongField(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || !value.isIntegralNumber()) {
            throw new InvalidTokenException("Missing or non-integral JWT field: " + field);
        }
        return value.asLong();
    }

    private byte[] sign(byte[] signingInput) {
        try {
            Signature signature = Signature.getInstance(signatureAlgorithm);
            signature.initSign(keyRing.signingKey());
            signature.update(signingInput);
            return signature.sign();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to sign JWT using " + signatureAlgorithm, ex);
        }
    }

    private boolean verify(byte[] signingInput, byte[] signatureBytes, EdECPublicKey publicKey) {
        try {
            Signature signature = Signature.getInstance(signatureAlgorithm);
            signature.initVerify(publicKey);
            signature.update(signingInput);
            return signature.verify(signatureBytes);
        } catch (SignatureException ex) {
            return false;
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to verify JWT using " + signatureAlgorithm, ex);
        }
    }
}
