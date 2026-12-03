package dev.joaofranco.secureroute.iam.application.port;

public record PublicJwk(String kty, String crv, String kid, String use, String alg, String x) {}
