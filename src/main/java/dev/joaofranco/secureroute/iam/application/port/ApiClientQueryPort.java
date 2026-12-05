package dev.joaofranco.secureroute.iam.application.port;

import dev.joaofranco.secureroute.iam.domain.ClientId;
import java.util.List;
import java.util.Optional;

public interface ApiClientQueryPort {

    Optional<ApiClientSummary> findSummaryById(ClientId id);

    List<ApiClientSummary> listSummaries(int limit, int offset);
}
