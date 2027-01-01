import java.io.IOException;
import java.sql.*;
import javax.servlet.ServletException;
import javax.servlet.http.*;

public class LoginCheck extends HttpServlet {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String user = request.getParameter("user");
        String pass = request.getParameter("pass");
        try {
            Connection con = DriverManager.getConnection("jdbc:mysql://localhost/shop", "root", "admin123");
            Statement st = con.createStatement();
            ResultSet rs = st.executeQuery("SELECT * FROM users WHERE name='" + user + "' AND pass='" + pass + "'");
            response.getWriter().println(rs.next() ? "Welcome " + user : "Invalid login");
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }
}
