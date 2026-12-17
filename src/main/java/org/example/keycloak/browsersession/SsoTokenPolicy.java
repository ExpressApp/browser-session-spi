package org.example.keycloak.browsersession;

import org.keycloak.common.VerificationException;
import org.keycloak.models.ClientModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.representations.AccessToken;

import java.util.Arrays;
import java.util.Map;

record SsoTokenPolicy(String audience, String authorizedParty) {
    static final String ENABLED = "browser-session.enabled";
    static final String AUDIENCE = "expected.audience";
    static final String AUTHORIZED_PARTY = "expected.azp";

    private static Map<String, String> dedicatedConfig(ClientModel client) {
        // Only the dedicated client scope is trusted. Requesting an optional scope must not select the policy.
        try (var mappers = client.getProtocolMappersStream()) {
            var policies = mappers.filter(mapper -> SsoTokenValidationMapper.PROVIDER_ID.equals(mapper.getProtocolMapper())
                    && OIDCLoginProtocol.LOGIN_PROTOCOL.equals(mapper.getProtocol())).limit(2).toList();
            return policies.size() == 1 ? policies.get(0).getConfig() : null;
        }
    }

    static boolean isEnabled(ClientModel client) {
        var config = dedicatedConfig(client);
        // Older mappers have no switch. An explicit Off must override the legacy client attribute.
        String enabled = config != null && config.containsKey(ENABLED) ? config.get(ENABLED) : client.getAttribute(ENABLED);
        return Boolean.parseBoolean(enabled);
    }

    static SsoTokenPolicy forClient(ClientModel client) throws VerificationException {
        var config = dedicatedConfig(client);
        if (config == null) {
            throw new VerificationException("Exactly one SSO token validation policy is required");
        }
        return fromConfig(config);
    }

    static SsoTokenPolicy fromConfig(Map<String, String> config) throws VerificationException {
        String audience = config == null ? null : config.get(AUDIENCE);
        String authorizedParty = config == null ? null : config.get(AUTHORIZED_PARTY);
        if (audience == null || audience.isBlank() || authorizedParty == null || authorizedParty.isBlank()) {
            throw new VerificationException("SSO expected aud and azp must be configured");
        }
        if (config.containsKey(ENABLED) && !"true".equalsIgnoreCase(config.get(ENABLED))
                && !"false".equalsIgnoreCase(config.get(ENABLED))) {
            throw new VerificationException("Browser session enabled must be true or false");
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
