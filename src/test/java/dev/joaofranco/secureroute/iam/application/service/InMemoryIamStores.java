package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.application.port.ApiClientRepository;
import dev.joaofranco.secureroute.iam.application.port.AuditEventRepository;
import dev.joaofranco.secureroute.iam.domain.ApiClient;
import dev.joaofranco.secureroute.iam.domain.AuditEvent;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

final class InMemoryIamStores implements ApiClientRepository, AuditEventRepository {

    private final Map<ClientId, ApiClient> clients = new LinkedHashMap<>();
    private final List<AuditEvent> auditEvents = new ArrayList<>();

    @Override
    public boolean existsById(ClientId id) {
        return clients.containsKey(id);
    }

    @Override
    public Optional<ApiClient> findById(ClientId id) {
        return Optional.ofNullable(clients.get(id));
    }

    @Override
    public ApiClient save(ApiClient client) {
        clients.put(client.id(), client);
        return client;
    }

    @Override
    public void record(AuditEvent event) {
        auditEvents.add(event);
    }

    List<AuditEvent> auditEvents() {
        return List.copyOf(auditEvents);
    }
}
