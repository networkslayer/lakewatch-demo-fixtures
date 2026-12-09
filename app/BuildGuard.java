import java.nio.file.Files;
import java.nio.file.Path;
import javax.xml.parsers.DocumentBuilderFactory;

/** Guard runs before Maven: the vulnerable baseline may never become a runtime image. */
public class BuildGuard {
    public static void main(String[] args) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        var document = factory.newDocumentBuilder().parse(Path.of(args[0]).toFile());
        var versions = document.getElementsByTagName("log4j.version");
        if (versions.getLength() != 1) throw new IllegalArgumentException("Expected one dependency property");
        String version = versions.item(0).getTextContent().trim();
        String floor = Files.readString(Path.of(args[1])).trim();
        if (!version.matches("2\\.\\d+\\.\\d+") || compare(version, floor) < 0) {
            throw new IllegalArgumentException("Baseline/unapproved dependency: patch app/pom.xml before building runtime");
        }
        System.out.println("Runtime dependency guard passed: " + version);
    }
    private static int compare(String left, String right) {
        String[] a = left.split("\\."), b = right.split("\\.");
        for (int i = 0; i < 3; i++) {
            int difference = Integer.compare(Integer.parseInt(a[i]), Integer.parseInt(b[i]));
            if (difference != 0) return difference;
        }
        return 0;
    }
}
