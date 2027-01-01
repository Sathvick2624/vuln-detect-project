import java.io.*;
import java.nio.file.*;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.servlet.http.*;
import org.apache.commons.io.FilenameUtils;

public class FileToolsSafe extends HttpServlet {

    private static final Path UPLOADS = Paths.get("/var/app/uploads").toAbsolutePath().normalize();
    private static final SecureRandom RANDOM = new SecureRandom();

    // Download a file: only a plain file name inside the uploads folder is allowed (no ../ tricks)
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("file");
        if (name == null || !name.matches("[A-Za-z0-9._-]{1,100}")) {
            response.sendError(400, "Invalid file name");
            return;
        }
        String safeName = FilenameUtils.getName(name);   // keeps only the file name: drops any "../" or folder part
        Path file = UPLOADS.resolve(safeName).normalize();
        if (!file.startsWith(UPLOADS) || !Files.isRegularFile(file)) {
            response.sendError(404, "File not found");
            return;
        }
        response.setContentType("application/octet-stream");
        Files.copy(file, response.getOutputStream());
    }

    // Check if a server is reachable: host is validated and checked in Java, with no system command at all
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String host = request.getParameter("host");
        if (host == null || !host.matches("[A-Za-z0-9.-]{1,253}")) {
            response.sendError(400, "Invalid host name");
            return;
        }
        boolean up = java.net.InetAddress.getByName(host).isReachable(2000);
        response.setContentType("text/plain; charset=UTF-8");
        response.getWriter().println(up ? "Reachable" : "Not reachable");
    }

    // Store a user's password: PBKDF2 with a random salt and many iterations
    public String hashPassword(String password) throws Exception {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 210000, 256);
        byte[] hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        return Base64.getEncoder().encodeToString(salt) + ":" + Base64.getEncoder().encodeToString(hash);
    }

    // Create a password-reset token: SecureRandom, 32 bytes
    public String resetToken() {
        byte[] token = new byte[32];
        RANDOM.nextBytes(token);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(token);
    }
}
