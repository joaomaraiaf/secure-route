package dev.joaofranco.secureroute.iam.adapter.outbound.persistence;

import dev.joaofranco.secureroute.iam.application.port.ApiClientQueryPort;
import dev.joaofranco.secureroute.iam.application.port.ApiClientSummary;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.ClientStatus;
import dev.joaofranco.secureroute.iam.domain.Role;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
public class ApiClientJdbcQueryAdapter implements ApiClientQueryPort {

    private static final String SELECT_SUMMARY_BASE = """
            SELECT c.id,
                   c.display_name,
                   c.status,
                   c.token_version,
                   c.created_at,
                   c.updated_at,
                   COALESCE(
                       array_agg(r.role ORDER BY r.role) FILTER (WHERE r.role IS NOT NULL),
                       ARRAY[]::varchar[]
                   ) AS roles
              FROM iam_clients c
              LEFT JOIN iam_client_roles r ON r.client_id = c.id
            """;

    private static final String FIND_BY_ID_SQL = SELECT_SUMMARY_BASE + """
             WHERE c.id = :id
             GROUP BY c.id, c.display_name, c.status, c.token_version, c.created_at, c.updated_at
            """;

    private static final String LIST_SUMMARIES_SQL = SELECT_SUMMARY_BASE + """
             GROUP BY c.id, c.display_name, c.status, c.token_version, c.created_at, c.updated_at
             ORDER BY c.created_at DESC, c.id ASC
             LIMIT :limit OFFSET :offset
            """;

    private final JdbcClient jdbcClient;

    public ApiClientJdbcQueryAdapter(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<ApiClientSummary> findSummaryById(ClientId id) {
        return jdbcClient
                .sql(FIND_BY_ID_SQL)
                .param("id", id.value())
                .query(ApiClientJdbcQueryAdapter::mapRow)
                .optional();
    }

    @Override
    @Transactional(readOnly = true)
    public List<ApiClientSummary> listSummaries(int limit, int offset) {
        PaginationBounds.validate(limit, offset);
        return jdbcClient
                .sql(LIST_SUMMARIES_SQL)
                .param("limit", limit)
                .param("offset", offset)
                .query(ApiClientJdbcQueryAdapter::mapRow)
                .list();
    }

    private static ApiClientSummary mapRow(ResultSet rs, int rowNum) throws SQLException {
        String[] rawRoles = (String[]) rs.getArray("roles").getArray();
        Set<Role> roles = Arrays.stream(rawRoles).map(Role::fromName).collect(Collectors.toUnmodifiableSet());
        return new ApiClientSummary(
                new ClientId(rs.getString("id")),
                rs.getString("display_name"),
                roles,
                ClientStatus.valueOf(rs.getString("status")),
                rs.getLong("token_version"),
                rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("updated_at").toInstant());
    }
}
