package org.example.keycloak.browsersession;

import org.keycloak.common.VerificationException;
import org.keycloak.models.ClientModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.representations.AccessToken;

import java.util.Arrays;
import java.util.Map;

record SsoTokenPolicy(String audience, String authorizedParty) {
    static final String AUDIENCE = "expected.audience";
    static final String AUTHORIZED_PARTY = "expected.azp";

    static SsoTokenPolicy forClient(ClientModel client) throws VerificationException {
        // Only the dedicated client scope is trusted. Requesting an optional scope must not select the policy.
        try (var mappers = client.getProtocolMappersStream()) {
            var policies = mappers.filter(mapper -> SsoTokenValidationMapper.PROVIDER_ID.equals(mapper.getProtocolMapper())
                    && OIDCLoginProtocol.LOGIN_PROTOCOL.equals(mapper.getProtocol())).limit(2).toList();
            if (policies.size() != 1) {
                throw new VerificationException("Exactly one SSO token validation policy is required");
            }
            return fromConfig(policies.get(0).getConfig());
        }
    }

    static SsoTokenPolicy fromConfig(Map<String, String> config) throws VerificationException {
        String audience = config == null ? null : config.get(AUDIENCE);
        String authorizedParty = config == null ? null : config.get(AUTHORIZED_PARTY);
        if (audience == null || audience.isBlank() || authorizedParty == null || authorizedParty.isBlank()) {
            throw new VerificationException("SSO expected aud and azp must be configured");
        }
        return new SsoTokenPolicy(audience, authorizedParty);
    }

    void verify(AccessToken token) throws VerificationException {
        if (token.getAudience() == null || !Arrays.asList(token.getAudience()).contains(audience)
                || !authorizedParty.equals(token.getIssuedFor())) {
            throw new VerificationException("Access token is not intended for this SSO scenario");
        }
    }
}
