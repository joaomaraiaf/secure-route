package dev.joaofranco.secureroute.iam.application.port;

import dev.joaofranco.secureroute.iam.domain.AuditEvent;

public interface AuditEventRepository {

    void record(AuditEvent event);
}
