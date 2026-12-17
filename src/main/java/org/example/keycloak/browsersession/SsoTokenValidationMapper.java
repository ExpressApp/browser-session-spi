package org.example.keycloak.browsersession;

import org.keycloak.common.VerificationException;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperContainerModel;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.ProtocolMapperConfigException;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

/** Exposes the SSO verifier policy in the standard Admin Console mapper editor without changing token claims. */
public final class SsoTokenValidationMapper extends AbstractOIDCProtocolMapper {
    public static final String PROVIDER_ID = "browser-session-sso-token-validation";

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "SSO token validation";
    }

    @Override
    public String getDisplayCategory() {
        return "SSO validation";
    }

    @Override
    public String getHelpText() {
        return "Enable Browser Session SSO and configure required aud and azp on this client's dedicated scope. "
                + "This mapper only configures validation; it does not add or change token claims.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of(new ProviderConfigProperty(SsoTokenPolicy.ENABLED, "Browser session enabled",
                        "Allow this client to create browser sessions. This setting overrides the browser-session.enabled client attribute.",
                        ProviderConfigProperty.BOOLEAN_TYPE, false),
                new ProviderConfigProperty(SsoTokenPolicy.AUDIENCE, "Expected audience (aud)",
                        "Required SSO bootstrap audience. A token's aud must contain this exact value.",
                        ProviderConfigProperty.STRING_TYPE, "bootstrap"),
                new ProviderConfigProperty(SsoTokenPolicy.AUTHORIZED_PARTY, "Allowed CTS client (azp)",
                        "Required authorized party. Enter the CTS client ID, which must also be the client authenticating to /sso/init.",
                        ProviderConfigProperty.STRING_TYPE, null));
    }

    @Override
    public void validateConfig(KeycloakSession session, RealmModel realm, ProtocolMapperContainerModel container,
                               ProtocolMapperModel mapper) throws ProtocolMapperConfigException {
        if (!(container instanceof ClientModel)) {
            throw invalidConfig("Configure SSO token validation on the client's dedicated scope");
        }
        try {
            SsoTokenPolicy.fromConfig(mapper.getConfig());
        } catch (VerificationException exception) {
            throw invalidConfig(exception.getMessage());
        }
        try (var mappers = container.getProtocolMappersStream()) {
            if (mappers.anyMatch(existing -> PROVIDER_ID.equals(existing.getProtocolMapper())
                    && (mapper.getId() == null || !mapper.getId().equals(existing.getId())))) {
                throw invalidConfig("Only one SSO token validation policy is allowed per client");
            }
        }
    }

    private static ProtocolMapperConfigException invalidConfig(String message) {
        // Keycloak 24–26 looks up messageKey without a null check when rendering validation errors.
        return new ProtocolMapperConfigException(message, message);
    }
}
