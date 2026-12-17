package org.example.keycloak.browsersession;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.common.VerificationException;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientScopeModel;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.protocol.ProtocolMapperConfigException;
import org.keycloak.representations.AccessToken;
import org.keycloak.util.JsonSerialization;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SsoTokenPolicyTest {
    private static final Map<String, String> CONFIG = Map.of(
            SsoTokenPolicy.AUDIENCE, "bootstrap", SsoTokenPolicy.AUTHORIZED_PARTY, "cts");
    private final SsoTokenPolicy policy = new SsoTokenPolicy("bootstrap", "cts");
    private final SsoTokenValidationMapper provider = new SsoTokenValidationMapper();

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"aud\":\"bootstrap\",\"azp\":\"cts\"}",
            "{\"aud\":[\"other\",\"bootstrap\"],\"azp\":\"cts\"}"
    })
    void acceptsExpectedAudienceInBothJwtFormats(String json) throws Exception {
        assertDoesNotThrow(() -> policy.verify(token(json)));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"azp\":\"cts\"}",
            "{\"aud\":null,\"azp\":\"cts\"}",
            "{\"aud\":[],\"azp\":\"cts\"}",
            "{\"aud\":[null],\"azp\":\"cts\"}",
            "{\"aud\":\"other\",\"azp\":\"cts\"}",
            "{\"aud\":[\"other\",\"bootstrap-extra\"],\"azp\":\"cts\"}",
            "{\"aud\":\"Bootstrap\",\"azp\":\"cts\"}",
            "{\"aud\":\"bootstrap\"}",
            "{\"aud\":\"bootstrap\",\"azp\":null}",
            "{\"aud\":\"bootstrap\",\"azp\":\"\"}",
            "{\"aud\":\"bootstrap\",\"azp\":\"other\"}",
            "{\"aud\":\"bootstrap\",\"azp\":\"CTS\"}"
    })
    void rejectsMissingOrUnexpectedClaims(String json) {
        assertThrows(VerificationException.class, () -> policy.verify(token(json)));
    }

    @Test
    void usesConfiguredValuesRatherThanDefaults() throws Exception {
        var custom = SsoTokenPolicy.fromConfig(Map.of(SsoTokenPolicy.AUDIENCE, "custom-bootstrap",
                SsoTokenPolicy.AUTHORIZED_PARTY, "another-cts"));
        assertDoesNotThrow(() -> custom.verify(token("{\"aud\":\"custom-bootstrap\",\"azp\":\"another-cts\"}")));
        assertThrows(VerificationException.class, () -> custom.verify(token("{\"aud\":\"bootstrap\",\"azp\":\"cts\"}")));
    }

    @Test
    void requiresBothExplicitSettings() {
        assertThrows(VerificationException.class, () -> SsoTokenPolicy.fromConfig(null));
        for (var config : List.of(Map.<String, String>of(), Map.of(SsoTokenPolicy.AUDIENCE, "bootstrap"),
                Map.of(SsoTokenPolicy.AUTHORIZED_PARTY, "cts"),
                Map.of(SsoTokenPolicy.AUDIENCE, " ", SsoTokenPolicy.AUTHORIZED_PARTY, "cts"),
                Map.of(SsoTokenPolicy.AUDIENCE, "bootstrap", SsoTokenPolicy.AUTHORIZED_PARTY, "\t"))) {
            assertThrows(VerificationException.class, () -> SsoTokenPolicy.fromConfig(config));
        }
    }

    @ParameterizedTest
    @CsvSource({
            "     ,      , false",
            "     , true , true",
            "true ,      , true",
            "true , false, true",
            "false, true , false",
            "bad  , true , false"
    })
    void mapperSwitchOverridesLegacyAttribute(String enabled, String attribute, boolean expected) {
        var config = new HashMap<>(CONFIG);
        if (enabled != null) {
            config.put(SsoTokenPolicy.ENABLED, enabled);
        }
        var client = clientWithAttribute(attribute, mapper("policy", config));
        assertEquals(expected, SsoTokenPolicy.isEnabled(client));
    }

    @Test
    void requiresExactlyOneDedicatedPolicy() throws Exception {
        var mapper = mapper("policy", CONFIG);
        assertEquals(policy, SsoTokenPolicy.forClient(client(mapper)));
        assertThrows(VerificationException.class, () -> SsoTokenPolicy.forClient(client()));
        assertThrows(VerificationException.class,
                () -> SsoTokenPolicy.forClient(client(mapper, mapper("duplicate", CONFIG))));
        assertThrows(VerificationException.class,
                () -> SsoTokenPolicy.forClient(client(mapper("empty", Map.of()))));
        mapper.setProtocol("saml");
        assertThrows(VerificationException.class, () -> SsoTokenPolicy.forClient(client(mapper)));
    }

    @Test
    void adminEditorValidatesCreationAndUpdate() {
        var mapper = mapper("policy", CONFIG);
        assertDoesNotThrow(() -> provider.validateConfig(null, null, client(), mapper));
        assertDoesNotThrow(() -> provider.validateConfig(null, null, client(mapper), mapper));
        assertThrows(ProtocolMapperConfigException.class,
                () -> provider.validateConfig(null, null, client(mapper), mapper("duplicate", CONFIG)));
        assertThrows(ProtocolMapperConfigException.class,
                () -> provider.validateConfig(null, null, client(), mapper("empty", Map.of())));
        var sharedScope = (ClientScopeModel) Proxy.newProxyInstance(ClientScopeModel.class.getClassLoader(),
                new Class<?>[]{ClientScopeModel.class}, (proxy, method, args) -> null);
        assertThrows(ProtocolMapperConfigException.class,
                () -> provider.validateConfig(null, null, sharedScope, mapper));
    }

    private static AccessToken token(String json) throws Exception {
        return JsonSerialization.readValue(json, AccessToken.class);
    }

    private static ProtocolMapperModel mapper(String id, Map<String, String> config) {
        var mapper = new ProtocolMapperModel();
        mapper.setId(id);
        mapper.setProtocol("openid-connect");
        mapper.setProtocolMapper(SsoTokenValidationMapper.PROVIDER_ID);
        mapper.setConfig(config);
        return mapper;
    }

    private static ClientModel client(ProtocolMapperModel... mappers) {
        return clientWithAttribute(null, mappers);
    }

    private static ClientModel clientWithAttribute(String enabled, ProtocolMapperModel... mappers) {
        return (ClientModel) Proxy.newProxyInstance(ClientModel.class.getClassLoader(), new Class<?>[]{ClientModel.class},
                (proxy, method, args) -> {
                    if (method.getName().equals("getAttribute") && SsoTokenPolicy.ENABLED.equals(args[0])) {
                        return enabled;
                    }
                    if (method.getName().equals("getProtocolMappersStream")) {
                        return List.of(mappers).stream();
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
    }
}
