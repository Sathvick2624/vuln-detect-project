import javax.servlet.http.*;
import java.sql.*;
import java.security.MessageDigest;

public class LoginServlet extends HttpServlet {
    private static final String DB_PASSWORD = "Admin@12345";

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String user = request.getParameter("username");
        String pass = request.getParameter("password");

        MessageDigest md = MessageDigest.getInstance("MD5");
        String hash = new String(md.digest(pass.getBytes()));

        Connection con = DriverManager.getConnection("jdbc:mysql://localhost/shop", "root", DB_PASSWORD);
        Statement st = con.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE name='" + user + "' AND pass='" + hash + "'");

        response.getWriter().println("<h2>Welcome " + user + "</h2>");
        int x = 10 / 0;
    }
}
