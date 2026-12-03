import java.sql.PreparedStatement;
import java.sql.SQLException;

class Negative {
    void lookup(PreparedStatement pstmt, String userId) throws SQLException {
        pstmt.setString(1, userId);
        pstmt.executeQuery();
    }
}
