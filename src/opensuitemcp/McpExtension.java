package opensuitemcp;

import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;

import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

/**
 * Open Suite extension entry point that exposes Open Suite via MCP (Streamable HTTP).
 */
public final class McpExtension implements ToolModule {

    private static final String KEY_HOST = "mcp.host";
    private static final String KEY_PORT = "mcp.port";
    private static final String KEY_TOKEN = "mcp.token";
    private static final String KEY_AUTOSTART = "mcp.autostart";
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private SuiteContext ctx;
    private OpenSuiteTools tools;
    private McpServer server;

    private JTextField hostField;
    private JTextField portField;
    private JTextField tokenField;
    private JCheckBox autoStartBox;
    private JButton toggleBtn;
    private JLabel statusLabel;
    private JTextArea logArea;

    @Override
    public String name() {
        return "mcp";
    }

    @Override
    public Tab[] tabs() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        // Top configuration panel
        JPanel top = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(4, 4, 4, 4);
        g.anchor = GridBagConstraints.WEST;

        hostField = new JTextField("127.0.0.1", 16);
        portField = new JTextField("9876", 7);
        tokenField = new JTextField("", 24);
        tokenField.setToolTipText("Optional Bearer token. Leave blank for no authentication on localhost.");
        autoStartBox = new JCheckBox("Auto-start when extension loads", true);
        toggleBtn = new JButton("Start Server");
        JButton copyConfigBtn = new JButton("Copy MCP Config JSON");
        JButton clearLogBtn = new JButton("Clear Log");
        statusLabel = new JLabel("Status: Stopped");
        statusLabel.setFont(statusLabel.getFont().deriveFont(Font.BOLD));

        g.gridx = 0; g.gridy = 0; top.add(new JLabel("Host:"), g);
        g.gridx = 1; top.add(hostField, g);
        g.gridx = 2; top.add(new JLabel("Port:"), g);
        g.gridx = 3; top.add(portField, g);
        g.gridx = 4; top.add(toggleBtn, g);
        g.gridx = 5; top.add(copyConfigBtn, g);

        g.gridx = 0; g.gridy = 1; top.add(new JLabel("Bearer Token (optional):"), g);
        g.gridx = 1; g.gridwidth = 3; g.fill = GridBagConstraints.HORIZONTAL; top.add(tokenField, g);
        g.gridx = 4; g.gridwidth = 2; g.fill = GridBagConstraints.NONE; top.add(autoStartBox, g);

        g.gridx = 0; g.gridy = 2; g.gridwidth = 5; top.add(statusLabel, g);
        g.gridx = 5; g.gridwidth = 1; g.anchor = GridBagConstraints.EAST; top.add(clearLogBtn, g);

        logArea = new JTextArea(20, 80);
        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        toggleBtn.addActionListener(e -> toggleServer());
        copyConfigBtn.addActionListener(e -> copyClientConfig());
        clearLogBtn.addActionListener(e -> logArea.setText(""));

        root.add(top, BorderLayout.NORTH);
        root.add(new JScrollPane(logArea), BorderLayout.CENTER);

        return new Tab[] { new Tab("MCP Server", root) };
    }

    @Override
    public void init(SuiteContext ctx) {
        this.ctx = ctx;
        this.tools = new OpenSuiteTools(ctx);
        this.server = new McpServer(this.tools, this::log);

        String savedHost = ctx.settings().get(KEY_HOST, "127.0.0.1");
        int savedPort = ctx.settings().getInt(KEY_PORT, 9876);
        String savedToken = ctx.settings().get(KEY_TOKEN, "");
        boolean autoStart = ctx.settings().getBool(KEY_AUTOSTART, true);

        SwingUtilities.invokeLater(() -> {
            if (hostField != null) hostField.setText(savedHost);
            if (portField != null) portField.setText(String.valueOf(savedPort));
            if (tokenField != null) tokenField.setText(savedToken);
            if (autoStartBox != null) autoStartBox.setSelected(autoStart);
        });

        if (autoStart) {
            startServer(savedHost, savedPort, savedToken);
        }
    }

    @Override
    public void shutdown() {
        if (tools != null) {
            tools.shutdown();
        }
        if (server != null) {
            server.stop();
        }
    }

    private void toggleServer() {
        if (server == null) return;
        if (server.isRunning()) {
            server.stop();
            updateUiState(false, null);
        } else {
            String host = hostField.getText().trim();
            int port;
            try {
                port = Integer.parseInt(portField.getText().trim());
                if (port < 1 || port > 65535) throw new NumberFormatException("out of range");
            } catch (NumberFormatException ex) {
                log("Invalid port: " + portField.getText());
                return;
            }
            String token = tokenField.getText().trim();
            saveSettings(host, port, token, autoStartBox.isSelected());
            startServer(host, port, token);
        }
    }

    private void startServer(String host, int port, String token) {
        try {
            server.start(host, port, token);
            if (ctx != null) {
                ctx.alert("mcp", "MCP server listening on " + server.endpointUrl());
            }
            updateUiState(true, server.endpointUrl());
        } catch (Exception e) {
            log("Failed to start MCP server: " + e.getMessage());
            updateUiState(false, e.getMessage());
        }
    }

    private void saveSettings(String host, int port, String token, boolean autoStart) {
        if (ctx == null) return;
        ctx.settings().set(KEY_HOST, host);
        ctx.settings().setInt(KEY_PORT, port);
        ctx.settings().set(KEY_TOKEN, token);
        ctx.settings().setBool(KEY_AUTOSTART, autoStart);
    }

    private void updateUiState(boolean running, String detail) {
        SwingUtilities.invokeLater(() -> {
            if (toggleBtn != null) {
                toggleBtn.setText(running ? "Stop Server" : "Start Server");
            }
            if (statusLabel != null) {
                if (running) {
                    statusLabel.setText("Status: Running at " + detail);
                } else if (detail != null && !detail.isBlank()) {
                    statusLabel.setText("Status: Error (" + detail + ")");
                } else {
                    statusLabel.setText("Status: Stopped");
                }
            }
        });
    }

    private void copyClientConfig() {
        String host = hostField.getText().trim().isEmpty() ? "127.0.0.1" : hostField.getText().trim();
        String port = portField.getText().trim().isEmpty() ? "9876" : portField.getText().trim();
        String token = tokenField.getText().trim();
        String url = "http://" + host + ":" + port + "/mcp";

        String snippet;
        if (token.isEmpty()) {
            snippet = """
                    {
                      "mcpServers": {
                        "opensuite": {
                          "serverUrl": "%s"
                        }
                      }
                    }""".formatted(url);
        } else {
            snippet = """
                    {
                      "mcpServers": {
                        "opensuite": {
                          "serverUrl": "%s",
                          "headers": {
                            "Authorization": "Bearer %s"
                          }
                        }
                      }
                    }""".formatted(url, token);
        }

        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(snippet), null);
        log("Copied MCP client config to clipboard.");
    }

    private void log(String message) {
        String line = "[" + LocalTime.now().format(TIME_FMT) + "] " + message + "\n";
        SwingUtilities.invokeLater(() -> {
            if (logArea != null) {
                logArea.append(line);
                logArea.setCaretPosition(logArea.getDocument().getLength());
            }
        });
    }
}
