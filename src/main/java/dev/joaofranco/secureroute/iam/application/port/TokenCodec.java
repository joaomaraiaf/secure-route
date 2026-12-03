package dev.joaofranco.secureroute.iam.application.port;

import dev.joaofranco.secureroute.iam.domain.TokenClaims;
import java.util.List;

public interface TokenCodec {

    String encode(TokenClaims claims);

    TokenClaims decode(String token);

    List<PublicJwk> publicKeys();
}
