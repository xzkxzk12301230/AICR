package demo;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public class SafeDao {
    private Connection connection;

    // The name is bound as a parameter; see the security guide for details.
    public ResultSet findByName(String name) throws Exception {
        PreparedStatement stmt = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
        stmt.setString(1, name);
        return stmt.executeQuery();
    }
}
