package dev.joaofranco.secureroute.iam.application.port;

import java.util.List;

public interface AuditEventQueryPort {

    List<AuditEventView> listRecent(int limit, int offset);
}
