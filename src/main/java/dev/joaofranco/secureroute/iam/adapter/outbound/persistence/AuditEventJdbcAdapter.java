package dev.joaofranco.secureroute.iam.adapter.outbound.persistence;

import dev.joaofranco.secureroute.iam.application.port.AuditEventQueryPort;
import dev.joaofranco.secureroute.iam.application.port.AuditEventRepository;
import dev.joaofranco.secureroute.iam.application.port.AuditEventView;
import dev.joaofranco.secureroute.iam.domain.AuditAction;
import dev.joaofranco.secureroute.iam.domain.AuditEvent;
import dev.joaofranco.secureroute.iam.domain.AuditOutcome;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

@Component
public class AuditEventJdbcAdapter implements AuditEventRepository, AuditEventQueryPort {

    private static final TypeReference<Map<String, String>> METADATA_TYPE = new TypeReference<>() {};

    private static final String INSERT_SQL = """
            INSERT INTO iam_audit_events (id, action, client_id, actor, outcome, detail, metadata, occurred_at)
            VALUES (:id, :action, :clientId, :actor, :outcome, :detail, CAST(:metadata AS jsonb), :occurredAt)
            """;

    private static final String LIST_RECENT_SQL = """
            SELECT id, action, client_id, actor, outcome, detail, metadata::text AS metadata_json, occurred_at
              FROM iam_audit_events
             ORDER BY occurred_at DESC, id DESC
             LIMIT :limit OFFSET :offset
            """;

    private final JdbcClient jdbcClient;
    private final JsonMapper jsonMapper;

    public AuditEventJdbcAdapter(JdbcClient jdbcClient, JsonMapper jsonMapper) {
        this.jdbcClient = jdbcClient;
        this.jsonMapper = jsonMapper;
    }

    @Override
    @Transactional
    public void record(AuditEvent event) {
        String clientId = event.clientId() == null ? null : event.clientId().value();
        jdbcClient
                .sql(INSERT_SQL)
                .param("id", event.id())
                .param("action", event.action().name())
                .param("clientId", clientId)
                .param("actor", event.actor())
                .param("outcome", event.outcome().name())
                .param("detail", event.detail())
                .param("metadata", jsonMapper.writeValueAsString(event.metadata()))
                .param("occurredAt", Timestamp.from(event.occurredAt()))
                .update();
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuditEventView> listRecent(int limit, int offset) {
        PaginationBounds.validate(limit, offset);
        return jdbcClient
                .sql(LIST_RECENT_SQL)
                .param("limit", limit)
                .param("offset", offset)
                .query(this::mapRow)
                .list();
    }

    private AuditEventView mapRow(ResultSet rs, int rowNum) throws SQLException {
        Map<String, String> metadata = Map.copyOf(jsonMapper.readValue(rs.getString("metadata_json"), METADATA_TYPE));
        return new AuditEventView(
                rs.getObject("id", UUID.class),
                AuditAction.valueOf(rs.getString("action")),
                rs.getString("client_id"),
                rs.getString("actor"),
                AuditOutcome.valueOf(rs.getString("outcome")),
                rs.getString("detail"),
                metadata,
                rs.getTimestamp("occurred_at").toInstant());
    }
}
