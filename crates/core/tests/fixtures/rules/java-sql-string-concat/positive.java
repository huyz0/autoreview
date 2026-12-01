import java.sql.SQLException;
import java.sql.Statement;

class Positive {
    void lookup(Statement stmt, String userId) throws SQLException {
        stmt.executeQuery("SELECT id FROM users WHERE id = " + userId);
    }
}
