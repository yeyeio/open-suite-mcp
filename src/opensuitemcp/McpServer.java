package opensuitemcp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/**
 * Lightweight MCP Streamable HTTP server (JSON-RPC 2.0) built on JDK's HttpServer.
 *
 * Endpoints:
 *   POST   /mcp      JSON-RPC 2.0 (initialize, ping, tools/list, tools/call, notifications/*)
 *   DELETE /mcp      Session termination
 *   GET    /health   Health check
 */
public final class McpServer {

    private static final String SERVER_NAME = "opensuite-mcp";
    private static final String SERVER_VERSION = "latest";
    private static final String DEFAULT_PROTOCOL_VERSION = "2025-03-26";

    private final OpenSuiteTools tools;
    private final Consumer<String> logger;
    private HttpServer server;
    private ExecutorService executor;
    private String boundHost = "127.0.0.1";
    private int boundPort = 9876;
    private String bearerToken = "";

    public McpServer(OpenSuiteTools tools, Consumer<String> logger) {
        this.tools = tools;
        this.logger = logger != null ? logger : s -> {};
    }

    public synchronized void start(String host, int port, String bearerToken) throws IOException {
        stop();
        this.boundHost = (host == null || host.isBlank()) ? "127.0.0.1" : host.trim();
        this.boundPort = port;
        this.bearerToken = bearerToken == null ? "" : bearerToken.trim();

        HttpServer s = HttpServer.create(new InetSocketAddress(this.boundHost, this.boundPort), 0);
        s.createContext("/mcp", this::handleMcp);
        s.createContext("/health", this::handleHealth);
        ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor();
        s.setExecutor(exec);
        s.start();

        this.server = s;
        this.executor = exec;
        logger.accept("Started MCP server at http://" + this.boundHost + ":" + this.boundPort + "/mcp");
    }

    public synchronized void stop() {
        if (server != null) {
            server.stop(0);
            server = null;
            logger.accept("Stopped MCP server.");
        }
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
    }

    public synchronized boolean isRunning() {
        return server != null;
    }

    public String endpointUrl() {
        return "http://" + boundHost + ":" + boundPort + "/mcp";
    }

    private void handleHealth(HttpExchange ex) throws IOException {
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendEmpty(ex, 405);
            return;
        }
        Map<String, Object> body = Json.obj(
                "status", "ok",
                "server", SERVER_NAME,
                "version", SERVER_VERSION,
                "endpoint", endpointUrl(),
                "tools", tools.listTools().size()
        );
        sendJson(ex, 200, Json.stringify(body), null);
    }

    private void handleMcp(HttpExchange ex) throws IOException {
        String method = ex.getRequestMethod().toUpperCase(Locale.ROOT);

        // Handle CORS preflight for browser-based MCP inspectors
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.getResponseHeaders().set("Access-Control-Allow-Methods", "POST, DELETE, OPTIONS");
        ex.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization, Mcp-Session-Id");
        ex.getResponseHeaders().set("Access-Control-Expose-Headers", "Mcp-Session-Id");

        if ("OPTIONS".equals(method)) {
            sendEmpty(ex, 204);
            return;
        }

        if (!authorized(ex)) {
            sendJson(ex, 401, Json.stringify(Json.obj("error", "Unauthorized")), null);
            return;
        }

        if ("DELETE".equals(method)) {
            sendEmpty(ex, 200);
            return;
        }

        if (!"POST".equals(method)) {
            ex.getResponseHeaders().set("Allow", "POST, DELETE, OPTIONS");
            sendEmpty(ex, 405);
            return;
        }

        String rawBody = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        if (rawBody.isBlank()) {
            sendJson(ex, 400, jsonRpcError(null, -32700, "Empty request body"), null);
            return;
        }

        Map<String, Object> req;
        try {
            req = Json.parseObject(rawBody);
        } catch (Exception e) {
            sendJson(ex, 400, jsonRpcError(null, -32700, "Parse error: " + e.getMessage()), null);
            return;
        }

        Object id = req.get("id");
        String rpcMethod = req.get("method") instanceof String s ? s : "";
        @SuppressWarnings("unchecked")
        Map<String, Object> params = req.get("params") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();

        // JSON-RPC notifications have no "id"
        if (id == null || rpcMethod.startsWith("notifications/")) {
            logger.accept("<- notification: " + rpcMethod);
            sendEmpty(ex, 202);
            return;
        }

        try {
            switch (rpcMethod) {
                case "initialize" -> {
                    String clientVer = params.get("protocolVersion") instanceof String s && !s.isBlank()
                            ? s : DEFAULT_PROTOCOL_VERSION;
                    String sessionId = UUID.randomUUID().toString();
                    Map<String, Object> result = Json.obj(
                            "protocolVersion", clientVer,
                            "capabilities", Json.obj("tools", Json.obj("listChanged", false)),
                            "serverInfo", Json.obj("name", SERVER_NAME, "version", SERVER_VERSION)
                    );
                    logger.accept("<- initialize (protocol=" + clientVer + ", session=" + sessionId.substring(0, 8) + ")");
                    sendJson(ex, 200, jsonRpcResult(id, result), sessionId);
                }
                case "ping" -> {
                    sendJson(ex, 200, jsonRpcResult(id, Json.obj()), null);
                }
                case "tools/list" -> {
                    List<Map<String, Object>> list = tools.listTools();
                    logger.accept("<- tools/list (" + list.size() + " tools)");
                    sendJson(ex, 200, jsonRpcResult(id, Json.obj("tools", list)), null);
                }
                case "tools/call" -> {
                    String toolName = params.get("name") instanceof String s ? s : "";
                    @SuppressWarnings("unchecked")
                    Map<String, Object> toolArgs = params.get("arguments") instanceof Map<?, ?> m
                            ? (Map<String, Object>) m : Map.of();
                    logger.accept("<- tools/call: " + toolName);
                    try {
                        Object toolResult = tools.callTool(toolName, toolArgs);
                        String text = Json.stringify(toolResult);
                        Map<String, Object> callResult = Json.obj(
                                "content", Json.arr(Json.obj("type", "text", "text", text)),
                                "isError", false
                        );
                        sendJson(ex, 200, jsonRpcResult(id, callResult), null);
                    } catch (Exception toolErr) {
                        logger.accept("   ! tool error (" + toolName + "): " + toolErr.getMessage());
                        Map<String, Object> callResult = Json.obj(
                                "content", Json.arr(Json.obj("type", "text", "text", "Error: " + toolErr.getMessage())),
                                "isError", true
                        );
                        sendJson(ex, 200, jsonRpcResult(id, callResult), null);
                    }
                }
                default -> {
                    logger.accept("<- unknown method: " + rpcMethod);
                    sendJson(ex, 200, jsonRpcError(id, -32601, "Method not found: " + rpcMethod), null);
                }
            }
        } catch (Exception e) {
            logger.accept("! internal error on " + rpcMethod + ": " + e.getMessage());
            sendJson(ex, 200, jsonRpcError(id, -32603, "Internal error: " + e.getMessage()), null);
        }
    }

    private boolean authorized(HttpExchange ex) {
        if (bearerToken.isEmpty()) return true;
        String hdr = ex.getRequestHeaders().getFirst("Authorization");
        return hdr != null && hdr.equals("Bearer " + bearerToken);
    }

    private static String jsonRpcResult(Object id, Object result) {
        return Json.stringify(Json.obj("jsonrpc", "2.0", "id", id, "result", result));
    }

    private static String jsonRpcError(Object id, int code, String message) {
        return Json.stringify(Json.obj(
                "jsonrpc", "2.0",
                "id", id,
                "error", Json.obj("code", code, "message", message)
        ));
    }

    private static void sendJson(HttpExchange ex, int status, String json, String sessionId) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        if (sessionId != null) {
            ex.getResponseHeaders().set("Mcp-Session-Id", sessionId);
        }
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static void sendEmpty(HttpExchange ex, int status) throws IOException {
        ex.sendResponseHeaders(status, -1);
        ex.close();
    }
}
