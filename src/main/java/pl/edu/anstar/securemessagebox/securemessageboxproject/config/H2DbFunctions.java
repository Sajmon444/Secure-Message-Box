package pl.edu.anstar.securemessagebox.securemessageboxproject.config;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.LocalDateTime;

/**
 * Funkcje pomocnicze dla bazy H2 emulujące funkcje PL/pgSQL z PostgreSQL
 * (fn_unblock_expired_accounts oraz fn_count_recent_alerts_by_level).
 */
public final class H2DbFunctions {

    private H2DbFunctions() {
    }

    public static int unblockExpiredAccounts(Connection conn) throws SQLException {
        String sql = """
                UPDATE app_user
                SET account_status = 'ACTIVE',
                    blocked_until  = NULL,
                    block_reason   = NULL
                WHERE account_status = 'BLOCKED'
                  AND blocked_until IS NOT NULL
                  AND blocked_until <= CURRENT_TIMESTAMP
                """;
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            return ps.executeUpdate();
        }
    }

    public static int countRecentAlertsByLevel(Connection conn, long userId, int minutes, String level)
            throws SQLException {
        String sql = """
                SELECT COUNT(*)
                FROM security_alert
                WHERE user_id = ?
                  AND severity_level = ?
                  AND timestamp >= ?
                """;
        Timestamp threshold = Timestamp.valueOf(LocalDateTime.now().minusMinutes(minutes));
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, userId);
            ps.setString(2, level);
            ps.setTimestamp(3, threshold);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        }
    }
}
