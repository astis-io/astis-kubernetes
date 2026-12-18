package io.astis.example.workload;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * /healthz may say that each secret property is loaded and that the database connection
 * works, but must not report anything derived from the secrets: no hash prefix (a weak
 * secret can be guessed offline from it), no length, and not the database user, which is
 * itself one of the opened secrets.
 */
class SecretControllerTest {

    @Test
    void healthzReportsNothingDerivedFromTheSecrets() throws Exception {
        MockEnvironment env = new MockEnvironment()
                .withProperty("spring.datasource.username", "app-user")
                .withProperty("spring.datasource.password", "123456");
        DbStatus db = new DbStatus();
        db.connected = true;
        db.database = "appdb";
        db.version = "PostgreSQL 16";

        Map<String, Object> out = new SecretController(env, db).healthz();
        String body = out.toString();

        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest("123456".getBytes(StandardCharsets.UTF_8)));
        for (String leak : List.of("123456", hash.substring(0, 8), "sha256", "length", "current_user")) {
            assertFalse(body.contains(leak), "/healthz contains '" + leak + "': " + body);
        }
        assertEquals("ok", out.get("status"));
        assertEquals(Map.of("loaded", true),
                ((Map<?, ?>) out.get("secrets")).get("spring.datasource.password"));
    }
}
