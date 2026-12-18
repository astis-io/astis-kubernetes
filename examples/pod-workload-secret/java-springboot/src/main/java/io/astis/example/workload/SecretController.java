package io.astis.example.workload;

import org.springframework.core.env.Environment;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Proves the decrypted credentials are live in the Spring Environment — exactly where
 * the DataSource / Redis connection factories read them — WITHOUT exposing plaintext.
 * Reports only whether each secret property is loaded: nothing derived from the values
 * (no hash, no length), and not the database user, which is itself one of the secrets.
 */
@RestController
public class SecretController {

    /** The properties our EnvironmentPostProcessor injects. Reported as loaded or not only. */
    private static final String[] SECRET_PROPERTIES = {
            "spring.datasource.username",
            "spring.datasource.password",
    };

    private final Environment env;
    private final DbStatus db;

    public SecretController(Environment env, DbStatus db) {
        this.env = env;
        this.db = db;
    }

    @GetMapping("/healthz")
    public Map<String, Object> healthz() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", db.connected ? "ok" : "degraded");

        Map<String, Object> secrets = new LinkedHashMap<>();
        for (String prop : SECRET_PROPERTIES) {
            String value = env.getProperty(prop);
            secrets.put(prop, Map.of("loaded", value != null));
        }
        out.put("secrets", secrets);

        // Proof the decrypted credentials actually open a real PostgreSQL connection.
        Map<String, Object> database = new LinkedHashMap<>();
        database.put("connected", db.connected);
        if (db.connected) {
            database.put("database", db.database);
            database.put("version", db.version);
        } else if (db.error != null) {
            database.put("error", db.error);
        }
        out.put("database", database);

        out.put("note", "credentials decrypted in pod RAM; nothing derived from them is reported");
        return out;
    }
}
