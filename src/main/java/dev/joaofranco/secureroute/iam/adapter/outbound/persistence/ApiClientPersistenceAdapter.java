package dev.joaofranco.secureroute.iam.adapter.outbound.persistence;

import dev.joaofranco.secureroute.iam.application.port.ApiClientRepository;
import dev.joaofranco.secureroute.iam.domain.ApiClient;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import java.util.Optional;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
public class ApiClientPersistenceAdapter implements ApiClientRepository {

    private final ApiClientJpaRepository jpaRepository;

    public ApiClientPersistenceAdapter(ApiClientJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    @Transactional(readOnly = true)
    public boolean existsById(ClientId id) {
        return jpaRepository.existsById(id.value());
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<ApiClient> findById(ClientId id) {
        return jpaRepository.findById(id.value()).map(ApiClientJpaEntity::toDomain);
    }

    @Override
    @Transactional
    public ApiClient save(ApiClient client) {
        ApiClientJpaEntity entity = jpaRepository
                .findById(client.id().value())
                .map(existing -> {
                    existing.apply(client);
                    return existing;
                })
                .orElseGet(() -> ApiClientJpaEntity.fromDomain(client));
        return jpaRepository.saveAndFlush(entity).toDomain();
    }
}
