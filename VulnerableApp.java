import java.io.File;
import java.io.FileInputStream;
import java.io.ObjectInputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Scanner;

public class VulnerableApp {

    // SECURITY ISSUE 1: Hardcoded sensitive credentials
    private static final String DB_URL = "jdbc:mysql://localhost:3306/users_db";
    private static final String DB_USER = "admin";
    private static final String DB_PASS = "P@ssw0rd123!";

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        System.out.print("Enter username: ");
        String username = scanner.nextLine();

        System.out.print("Enter password: ");
        String password = scanner.nextLine();

        loginUser(username, password);

        System.out.print("Enter a filename to view logs: ");
        String fileName = scanner.nextLine();
        readLogs(fileName);

        System.out.print("Enter path to session file: ");
        String sessionPath = scanner.nextLine();
        loadSession(sessionPath);

        scanner.close();
    }

    public static void loginUser(String user, String pass) {
        try {
            Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASS);
            Statement stmt = conn.createStatement();

            // SECURITY ISSUE 2: SQL Injection via string concatenation
            String query = "SELECT * FROM users WHERE username = '" + user + "' AND password = '" + pass + "'";
            ResultSet rs = stmt.executeQuery(query);

            if (rs.next()) {
                System.out.println("Welcome, " + user);
            } else {
                System.out.println("Invalid credentials.");
            }

            // SECURITY ISSUE 3: Resource leak (Connection, Statement, and ResultSet are not closed)
        } catch (Exception e) {
            // SECURITY ISSUE 4: Information disclosure via stack trace exposure
            e.printStackTrace();
        }
    }

    public static void readLogs(String fileName) {
        try {
            // SECURITY ISSUE 5: OS Command Injection & Path Traversal
            Runtime.getRuntime().exec("cat /var/log/" + fileName);
        } catch (Exception e) {
            System.out.println("Could not read log file.");
        }
    }

    public static void loadSession(String filePath) {
        try {
            // SECURITY ISSUE 6: Insecure Deserialization of untrusted file input
            FileInputStream fileIn = new FileInputStream(new File(filePath));
            ObjectInputStream in = new ObjectInputStream(fileIn);
            Object sessionData = in.readObject();
            System.out.println("Loaded session: " + sessionData.toString());
            in.close();
        } catch (Exception e) {
            System.out.println("Failed to load session.");
        }
    }
}
