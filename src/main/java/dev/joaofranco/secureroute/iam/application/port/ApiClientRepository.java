package dev.joaofranco.secureroute.iam.application.port;

import dev.joaofranco.secureroute.iam.domain.ApiClient;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import java.util.Optional;

public interface ApiClientRepository {

    boolean existsById(ClientId id);

    Optional<ApiClient> findById(ClientId id);

    ApiClient save(ApiClient client);
}
