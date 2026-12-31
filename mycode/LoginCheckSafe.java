import java.io.IOException;
import java.io.PrintWriter;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Base64;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.commons.text.StringEscapeUtils;

/**
 * Secure version of LoginCheck.
 *  1. PreparedStatement with ? placeholders  -> no SQL injection
 *  2. Database password read from an environment variable -> no hard-coded secret
 *  3. User input is HTML-escaped (Apache Commons Text) before it is printed -> no cross-site scripting (XSS)
 *  4. Passwords compared as salted hashes, never stored or compared as plain text
 */
public class LoginCheckSafe extends HttpServlet {

    private static final String DB_URL = System.getenv("DB_URL");
    private static final String DB_USER = System.getenv("DB_USER");
    private static final String DB_PASSWORD = System.getenv("DB_PASSWORD");

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        String user = request.getParameter("user");
        String pass = request.getParameter("pass");
        response.setContentType("text/html; charset=UTF-8");
        PrintWriter out = response.getWriter();

        if (user == null || pass == null || user.isEmpty() || pass.isEmpty()) {
            out.println("Please enter a user name and password.");
            return;
        }

        String sql = "SELECT salt, password_hash FROM users WHERE name = ?";
        try (Connection con = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, user);
            try (ResultSet rs = ps.executeQuery()) {
                boolean ok = false;
                if (rs.next()) {
                    String salt = rs.getString("salt");
                    String expected = rs.getString("password_hash");
                    ok = MessageDigest.isEqual(hash(salt, pass).getBytes(), expected.getBytes());
                }
                if (ok) {
                    out.println("Welcome " + StringEscapeUtils.escapeHtml4(user));
                } else {
                    out.println("Invalid login");
                }
            }
        } catch (SQLException e) {
            out.println("Login is not available right now. Please try again later.");
        }
    }

    /** SHA-256 of salt + password. (In production, use bcrypt, scrypt or PBKDF2 with many iterations.) */
    private static String hash(String salt, String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest((salt + password).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
