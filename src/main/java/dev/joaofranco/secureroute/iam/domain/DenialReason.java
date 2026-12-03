package dev.joaofranco.secureroute.iam.domain;

public enum DenialReason {
    INVALID_TOKEN(true),
    EXPIRED_TOKEN(true),
    TOKEN_NOT_YET_VALID(true),
    CLIENT_REVOKED(true),
    TOKEN_VERSION_MISMATCH(true),
    INSUFFICIENT_ROLE(false);

    private final boolean authenticationFailure;

    DenialReason(boolean authenticationFailure) {
        this.authenticationFailure = authenticationFailure;
    }

    public boolean isAuthenticationFailure() {
        return authenticationFailure;
    }
}
