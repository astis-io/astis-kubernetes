package io.astis.example.workload;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.AbstractDataSource;

import java.sql.Connection;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * When the database refuses the login, the server's message names the database user, which
 * is one of the opened secrets. The recorded error (logged, and returned by /healthz) must
 * not contain it.
 */
class DbProbeTest {

    @Test
    void failedLoginIsRecordedWithoutTheDatabaseUser() {
        AbstractDataSource refusing = new AbstractDataSource() {
            @Override
            public Connection getConnection() throws SQLException {
                throw new SQLException("FATAL: password authentication failed for user \"app-user\"", "28P01");
            }

            @Override
            public Connection getConnection(String username, String password) throws SQLException {
                return getConnection();
            }
        };
        DbStatus status = new DbStatus();
        new DbProbe(new JdbcTemplate(refusing), status).run(null);

        assertFalse(status.connected);
        assertTrue(status.error != null && !status.error.isEmpty(), "an error must be recorded");
        assertFalse(status.error.contains("app-user"), "recorded error names the database user: " + status.error);
    }
}
