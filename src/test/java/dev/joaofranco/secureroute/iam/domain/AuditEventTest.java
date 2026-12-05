package dev.joaofranco.secureroute.iam.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AuditEventTest {

    private static final UUID EVENT_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final ClientId CLIENT_ID = new ClientId("partner-acme");
    private static final Instant NOW = Instant.parse("2026-12-05T12:00:00Z");

    @Test
    void shouldCreateImmutableAuditEventWithDefensiveMetadataCopy() {
        Map<String, String> mutable = new HashMap<>();
        mutable.put("reason", "OK");

        AuditEvent event = new AuditEvent(
                EVENT_ID,
                AuditAction.TOKEN_ISSUED,
                CLIENT_ID,
                "partner-acme",
                AuditOutcome.SUCCESS,
                "Token issued",
                mutable,
                NOW);
        mutable.put("extra", "mutated");

        assertThat(event.id()).isEqualTo(EVENT_ID);
        assertThat(event.action()).isEqualTo(AuditAction.TOKEN_ISSUED);
        assertThat(event.clientId()).isEqualTo(CLIENT_ID);
        assertThat(event.actor()).isEqualTo("partner-acme");
        assertThat(event.outcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(event.detail()).isEqualTo("Token issued");
        assertThat(event.metadata()).containsExactlyEntriesOf(Map.of("reason", "OK"));
        assertThat(event.occurredAt()).isEqualTo(NOW);
    }

    @Test
    void shouldAllowNullClientIdWhenSubjectIsUnknown() {
        AuditEvent event = new AuditEvent(
                EVENT_ID,
                AuditAction.ACCESS_DENIED,
                null,
                "anonymous",
                AuditOutcome.FAILURE,
                "Malformed JWT",
                Map.of(),
                NOW);

        assertThat(event.clientId()).isNull();
    }

    @Test
    void shouldRejectInvalidAuditEventInvariants() {
        assertThatThrownBy(() -> new AuditEvent(
                        null, AuditAction.TOKEN_ISSUED, CLIENT_ID, "actor", AuditOutcome.SUCCESS, "ok", Map.of(), NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() ->
                        new AuditEvent(EVENT_ID, null, CLIENT_ID, "actor", AuditOutcome.SUCCESS, "ok", Map.of(), NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuditEvent(
                        EVENT_ID, AuditAction.TOKEN_ISSUED, CLIENT_ID, null, AuditOutcome.SUCCESS, "ok", Map.of(), NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuditEvent(
                        EVENT_ID, AuditAction.TOKEN_ISSUED, CLIENT_ID, "  ", AuditOutcome.SUCCESS, "ok", Map.of(), NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuditEvent(
                        EVENT_ID, AuditAction.TOKEN_ISSUED, CLIENT_ID, "actor", null, "ok", Map.of(), NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuditEvent(
                        EVENT_ID,
                        AuditAction.TOKEN_ISSUED,
                        CLIENT_ID,
                        "actor",
                        AuditOutcome.SUCCESS,
                        null,
                        Map.of(),
                        NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuditEvent(
                        EVENT_ID,
                        AuditAction.TOKEN_ISSUED,
                        CLIENT_ID,
                        "actor",
                        AuditOutcome.SUCCESS,
                        "  ",
                        Map.of(),
                        NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuditEvent(
                        EVENT_ID, AuditAction.TOKEN_ISSUED, CLIENT_ID, "actor", AuditOutcome.SUCCESS, "ok", null, NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuditEvent(
                        EVENT_ID,
                        AuditAction.TOKEN_ISSUED,
                        CLIENT_ID,
                        "actor",
                        AuditOutcome.SUCCESS,
                        "ok",
                        Map.of(),
                        null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuditEvent(
                        EVENT_ID,
                        AuditAction.TOKEN_ISSUED,
                        CLIENT_ID,
                        "actor",
                        AuditOutcome.SUCCESS,
                        "ok",
                        Map.of("  ", "val"),
                        NOW))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
