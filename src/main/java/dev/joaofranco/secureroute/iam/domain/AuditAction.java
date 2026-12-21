package dev.joaofranco.secureroute.iam.domain;

public enum AuditAction {
    CLIENT_REGISTERED,
    SECRET_ROTATED,
    CLIENT_REVOKED,
    TOKEN_ISSUED,
    TOKEN_REJECTED,
    ACCESS_ALLOWED,
    ACCESS_DENIED
}
