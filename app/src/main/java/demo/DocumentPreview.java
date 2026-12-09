package demo;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

/** Synthetic document service. Uses only JDK APIs; never initializes Log4j. */
public final class DocumentPreview {
    private static final Pattern ACTIVE = Pattern.compile("\"active\"\\s*:\\s*true(?=\\s*[,}])");
    private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
    private final URI introspection;
    private final String clientId;
    private final String clientSecret;
    private final Path documents;

    private DocumentPreview() {
        String base = required("KEYCLOAK_URL").replaceAll("/$", "");
        String realm = required("KEYCLOAK_REALM");
        if (!realm.matches("[A-Za-z0-9_-]{1,128}")) throw new IllegalArgumentException("Invalid realm");
        introspection = URI.create(base + "/realms/" + realm + "/protocol/openid-connect/token/introspect");
        if (!introspection.getScheme().equals("http") && !introspection.getScheme().equals("https")) throw new IllegalArgumentException("Invalid Keycloak endpoint");
        clientId = required("DOCUMENT_CLIENT_ID");
        clientSecret = required("DOCUMENT_CLIENT_SECRET");
        documents = Path.of(System.getenv().getOrDefault("DOCUMENT_ROOT", "/data/documents")).toAbsolutePath().normalize();
    }

    public static void main(String[] args) throws Exception {
        var app = new DocumentPreview();
        String bind = System.getenv().getOrDefault("APP_BIND", "0.0.0.0");
        int port = Integer.parseInt(System.getenv().getOrDefault("APP_PORT", "8080"));
        var server = HttpServer.create(new InetSocketAddress(bind, port), 16);
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.createContext("/healthz", exchange -> send(exchange, 200, "{\"status\":\"ok\",\"runtime\":\"java17-compatible\",\"simulated_data\":true}"));
        server.createContext("/documents", app::documents);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> server.stop(0)));
        server.start();
        System.out.println("LISTENING " + server.getAddress().getPort());
        System.out.flush();
    }

    private void documents(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestURI().getPath().equals("/documents")) {
            send(exchange, 404, "{\"error\":\"not_found\"}");
            return;
        }
        if (!exchange.getRequestMethod().equals("GET")) {
            send(exchange, 405, "{\"error\":\"method_not_allowed\"}");
            return;
        }
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header == null || !header.startsWith("Bearer ") || header.length() > 8192) {
            send(exchange, 401, "{\"error\":\"authentication_required\"}");
            return;
        }
        try {
            String body = "client_id=" + encode(clientId) + "&client_secret=" + encode(clientSecret) + "&token=" + encode(header.substring(7));
            var request = HttpRequest.newBuilder(introspection).timeout(Duration.ofSeconds(5)).header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(body)).build();
            var response = client.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() != 200 || response.body().length() > 65536) {
                send(exchange, 503, "{\"error\":\"identity_backend_unavailable\"}");
                return;
            }
            if (!ACTIVE.matcher(response.body()).find()) {
                send(exchange, 401, "{\"error\":\"inactive_session\"}");
                return;
            }
            StringBuilder payload = new StringBuilder("{\"service\":\"document-preview\",\"simulated_data\":true,\"documents\":[");
            try (var files = Files.list(documents)) {
                boolean first = true;
                for (Path path : files.filter(p -> Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)).sorted().limit(10).toList()) {
                    if (Files.size(path) > 16384) throw new IOException("Document exceeds sandbox limit");
                    if (!first) payload.append(',');
                    payload.append("{\"name\":\"").append(escape(path.getFileName().toString())).append("\",\"content\":\"").append(escape(Files.readString(path))).append("\"}");
                    first = false;
                }
            }
            send(exchange, 200, payload.append("]}").toString());
        } catch (InterruptedException exc) {
            Thread.currentThread().interrupt();
            send(exchange, 503, "{\"error\":\"identity_check_interrupted\"}");
        } catch (IOException | IllegalArgumentException exc) {
            send(exchange, 503, "{\"error\":\"backend_unavailable\"}");
        }
    }

    private static String encode(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8); }
    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalArgumentException("Missing " + name);
        return value;
    }
    private static String escape(String value) {
        StringBuilder output = new StringBuilder();
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') output.append('\\').append(c);
            else if (c < 32) output.append(String.format("\\u%04x", (int)c));
            else output.append(c);
        }
        return output.toString();
    }
    private static void send(HttpExchange exchange, int status, String body) throws IOException {
        byte[] data = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, data.length);
        try (var stream = exchange.getResponseBody()) { stream.write(data); }
    }
}
