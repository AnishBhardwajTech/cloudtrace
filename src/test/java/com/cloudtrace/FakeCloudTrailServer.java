package com.cloudtrace;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * A local stand-in for the CloudTrail LookupEvents API (AWS JSON 1.1 protocol), serving the
 * synthetic dataset's records. Pages hold at most 20 events and come newest first, like AWS.
 * It is NOT AWS: it does not check signatures, it only records that one was sent.
 */
class FakeCloudTrailServer {

    static final int PAGE_SIZE = 20;
    static final String TARGET = "CloudTrail_20131101.LookupEvents";

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpServer server;
    private final List<JsonNode> records = new ArrayList<>();
    final List<JsonNode> requests = new CopyOnWriteArrayList<>();
    final List<String> authorizationHeaders = new CopyOnWriteArrayList<>();
    volatile boolean denyAccess;

    FakeCloudTrailServer(Path dataset) throws IOException {
        mapper.readTree(Files.readAllBytes(dataset)).get("Records").forEach(records::add);
        records.sort(Comparator.comparing((JsonNode r) -> r.get("eventTime").asText()).reversed());
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();
    }

    String endpoint() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    void stop() {
        server.stop(0);
    }

    private void handle(HttpExchange exchange) throws IOException {
        String target = exchange.getRequestHeaders().getFirst("X-Amz-Target");
        authorizationHeaders.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
        JsonNode body = mapper.readTree(exchange.getRequestBody().readAllBytes());
        requests.add(body);
        if (target == null || !target.endsWith(TARGET)) {
            send(exchange, 400, "{\"__type\":\"UnknownOperationException\",\"message\":\"unexpected target\"}");
            return;
        }
        if (denyAccess) {
            send(exchange, 400, "{\"__type\":\"AccessDeniedException\",\"message\":\"User is not authorized to "
                    + "perform: cloudtrail:LookupEvents\"}");
            return;
        }
        Instant start = Instant.ofEpochMilli((long) (body.path("StartTime").asDouble() * 1000));
        Instant end = Instant.ofEpochMilli((long) (body.path("EndTime").asDouble() * 1000));
        String userFilter = null;
        for (JsonNode a : body.path("LookupAttributes")) {
            if ("Username".equals(a.path("AttributeKey").asText())) {
                userFilter = a.path("AttributeValue").asText();
            }
        }
        List<JsonNode> matching = new ArrayList<>();
        for (JsonNode r : records) {
            Instant t = Instant.parse(r.get("eventTime").asText());
            String user = r.path("userIdentity").path("userName").asText(null);
            if (!t.isBefore(start) && !t.isAfter(end) && (userFilter == null || userFilter.equals(user))) {
                matching.add(r);
            }
        }
        int from = body.hasNonNull("NextToken") ? Integer.parseInt(body.get("NextToken").asText()) : 0;
        int size = Math.min(PAGE_SIZE, body.path("MaxResults").asInt(50));
        int to = Math.min(matching.size(), from + size);

        ObjectNode response = mapper.createObjectNode();
        ArrayNode events = response.putArray("Events");
        for (JsonNode r : matching.subList(from, to)) {
            ObjectNode e = events.addObject();
            e.put("EventId", r.path("eventID").asText());
            e.put("EventName", r.path("eventName").asText());
            e.put("EventTime", Instant.parse(r.get("eventTime").asText()).getEpochSecond());
            e.put("CloudTrailEvent", mapper.writeValueAsString(r));
        }
        if (to < matching.size()) {
            response.put("NextToken", String.valueOf(to));
        }
        send(exchange, 200, mapper.writeValueAsString(response));
    }

    private static void send(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/x-amz-json-1.1");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
