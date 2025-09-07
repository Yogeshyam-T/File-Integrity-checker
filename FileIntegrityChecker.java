import java.nio.file.*;
import java.io.*;
import java.security.*;
import java.util.Locale;

public class FileIntegrityChecker {
    private static final String ALGO = "SHA-256";

    public static void main(String[] args) {
        if (args.length < 2) {
            System.out.println("Usage: java FileIntegrityChecker <hash|verify> <path_to_file>");
            return;
        }
        String cmd = args[0].toLowerCase(Locale.ROOT);
        Path path = Paths.get(args[1]);
        if (!Files.exists(path) || Files.isDirectory(path)) {
            System.out.println("Error: file not found: " + path);
            return;
        }
        try {
            if (cmd.equals("hash")) {
                String sum = digest(path);
                System.out.println(ALGO + ": " + sum);
                Path baseline = baselinePath(path);
                Files.writeString(baseline, sum);
                System.out.println("Saved baseline: " + baseline.getFileName());
            } else if (cmd.equals("verify")) {
                Path baseline = baselinePath(path);
                if (!Files.exists(baseline)) {
                    System.out.println("No baseline found: " + baseline.getFileName() + " — run 'hash' first.");
                    return;
                }
                String current = digest(path);
                String expected = Files.readString(baseline).trim();
                System.out.println(ALGO + " (current):  " + current);
                System.out.println(ALGO + " (baseline): " + expected);
                if (current.equalsIgnoreCase(expected)) {
                    System.out.println("✔ File is authentic (matches baseline).");
                } else {
                    System.out.println("✘ File changed! (does not match baseline).");
                }
            } else {
                System.out.println("Unknown command: " + cmd);
            }
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private static Path baselinePath(Path original) {
        return original.resolveSibling(original.getFileName().toString() + ".sha256");
    }

    private static String digest(Path path) throws Exception {
        MessageDigest md = MessageDigest.getInstance(ALGO);
        try (InputStream in = Files.newInputStream(path)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
        }
        byte[] bytes = md.digest();
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
