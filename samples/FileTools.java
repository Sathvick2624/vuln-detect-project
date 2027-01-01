import java.io.*;
import java.security.MessageDigest;
import java.util.Random;
import javax.servlet.ServletException;
import javax.servlet.http.*;

public class FileTools extends HttpServlet {

    // Download a file chosen by the user
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String name = request.getParameter("file");
        File f = new File("/var/app/uploads/" + name);
        FileInputStream in = new FileInputStream(f);
        OutputStream out = response.getOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        in.close();
    }

    // Check if a server is reachable
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String host = request.getParameter("host");
        Process p = Runtime.getRuntime().exec("ping -c 1 " + host);
        BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
        response.getWriter().println(r.readLine());
    }

    // Store a user's password
    public String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] d = md.digest(password.getBytes());
        return new java.math.BigInteger(1, d).toString(16);
    }

    // Create a password-reset token
    public String resetToken() {
        Random rnd = new Random();
        return Long.toHexString(rnd.nextLong());
    }
}
