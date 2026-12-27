package com.lorikeet.burp.ui;

import burp.api.montoya.MontoyaApi;

import com.lorikeet.burp.LorikeetAPI;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Panel that displays findings synced from the Lorikeet platform.
 *
 * <p>Contains a JTable with severity colour coding, a detail pane,
 * and action buttons for syncing and interacting with findings.
 * {@code findings.list} only returns summary fields, so selecting a row
 * lazily fetches the full body via {@code findings.get}.</p>
 */
public class FindingsPanel {

    private static final String[] COLUMN_NAMES = {"ID", "Title", "Severity", "Status", "Affected Asset", "CWE"};

    private final JPanel panel;
    private final DefaultTableModel tableModel;
    private final JTable findingsTable;
    private final JTextArea detailArea;
    private final JLabel countLabel;

    private final MontoyaApi api;
    private final LorikeetAPI lorikeetApi;

    /** Cached findings from the last sync (summary fields only). */
    private volatile List<Map<String, String>> findings = Collections.emptyList();

    /** Guards against a stale detail fetch overwriting a newer selection. */
    private final AtomicLong detailRequestSeq = new AtomicLong(0);

    /**
     * Constructs the findings panel.
     *
     * @param api         Montoya API reference
     * @param lorikeetApi Lorikeet API client
     */
    public FindingsPanel(MontoyaApi api, LorikeetAPI lorikeetApi) {
        this.api = api;
        this.lorikeetApi = lorikeetApi;

        panel = new JPanel(new BorderLayout(0, 4));
        panel.setBorder(new EmptyBorder(8, 8, 8, 8));

        // -- Toolbar --
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        toolbar.setOpaque(false);

        JButton syncButton = new JButton("Sync Findings");
        syncButton.addActionListener(e -> syncFindings());
        toolbar.add(syncButton);

        JButton pushButton = new JButton("Push to Lorikeet");
        pushButton.setToolTipText("Push selected Burp issues to the Lorikeet platform");
        pushButton.addActionListener(e -> pushSelectedToLorikeet());
        toolbar.add(pushButton);

        JButton repeaterButton = new JButton("Send to Repeater");
        repeaterButton.setToolTipText("Open the affected asset URL in Burp Repeater");
        repeaterButton.addActionListener(e -> sendToRepeater());
        toolbar.add(repeaterButton);

        countLabel = new JLabel("0 findings");
        countLabel.setBorder(new EmptyBorder(0, 12, 0, 0));
        toolbar.add(countLabel);

        panel.add(toolbar, BorderLayout.NORTH);

        // -- Table --
        tableModel = new DefaultTableModel(COLUMN_NAMES, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        findingsTable = new JTable(tableModel);
        findingsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        findingsTable.setAutoCreateRowSorter(true);
        findingsTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showSelectedDetail();
            }
        });

        // Severity colour renderer for column index 2
        findingsTable.getColumnModel().getColumn(2).setCellRenderer(new SeverityCellRenderer());

        // Column widths
        findingsTable.getColumnModel().getColumn(0).setPreferredWidth(50);
        findingsTable.getColumnModel().getColumn(1).setPreferredWidth(300);
        findingsTable.getColumnModel().getColumn(2).setPreferredWidth(80);
        findingsTable.getColumnModel().getColumn(3).setPreferredWidth(80);
        findingsTable.getColumnModel().getColumn(4).setPreferredWidth(200);
        findingsTable.getColumnModel().getColumn(5).setPreferredWidth(70);

        JScrollPane tableScroll = new JScrollPane(findingsTable);

        // -- Detail area --
        detailArea = new JTextArea();
        detailArea.setEditable(false);
        detailArea.setLineWrap(true);
        detailArea.setWrapStyleWord(true);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane detailScroll = new JScrollPane(detailArea);
        detailScroll.setPreferredSize(new Dimension(0, 200));

        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailScroll);
        splitPane.setResizeWeight(0.65);
        panel.add(splitPane, BorderLayout.CENTER);
    }

    /** Returns the root component. */
    public Component getComponent() {
        return panel;
    }

    /**
     * Pulls latest findings from the Lorikeet platform on a background thread
     * and refreshes the table.
     */
    public void syncFindings() {
        countLabel.setText("Syncing...");
        new SwingWorker<List<Map<String, String>>, Void>() {
            @Override
            protected List<Map<String, String>> doInBackground() {
                return lorikeetApi.getFindings();
            }

            @Override
            protected void done() {
                try {
                    findings = get();
                    refreshTable();
                    countLabel.setText(findings.size() + " finding" + (findings.size() == 1 ? "" : "s"));
                } catch (Exception ex) {
                    String message = rootCauseMessage(ex);
                    countLabel.setText("Sync failed");
                    api.logging().logToError("Sync error: " + message);
                    JOptionPane.showMessageDialog(panel, "Failed to sync findings: " + message,
                            "Lorikeet", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    // ---------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------

    private void refreshTable() {
        tableModel.setRowCount(0);
        for (Map<String, String> f : findings) {
            tableModel.addRow(new Object[]{
                    f.getOrDefault("id", ""),
                    f.getOrDefault("title", ""),
                    f.getOrDefault("severity", ""),
                    f.getOrDefault("status", ""),
                    f.getOrDefault("affected_asset", ""),
                    f.getOrDefault("cwe_id", "")
            });
        }
    }

    /**
     * {@code findings.list} only returns summary fields, so this fetches the
     * full body (description, evidence, remediation, attack scenario) via
     * {@code findings.get} in the background.
     */
    private void showSelectedDetail() {
        int viewRow = findingsTable.getSelectedRow();
        if (viewRow < 0) {
            detailArea.setText("");
            return;
        }
        int modelRow = findingsTable.convertRowIndexToModel(viewRow);
        if (modelRow < 0 || modelRow >= findings.size()) return;

        Map<String, String> summary = findings.get(modelRow);
        String idStr = summary.getOrDefault("id", "");
        int id;
        try {
            id = Integer.parseInt(idStr);
        } catch (NumberFormatException nfe) {
            detailArea.setText("Invalid finding id.");
            return;
        }

        detailArea.setText("Loading full finding detail...");
        final long requestSeq = detailRequestSeq.incrementAndGet();

        new SwingWorker<Map<String, String>, Void>() {
            @Override
            protected Map<String, String> doInBackground() {
                return lorikeetApi.getFinding(id);
            }

            @Override
            protected void done() {
                if (requestSeq != detailRequestSeq.get()) {
                    return; // a newer selection superseded this fetch
                }
                try {
                    Map<String, String> f = get();
                    detailArea.setText(formatDetail(f));
                    detailArea.setCaretPosition(0);
                } catch (Exception ex) {
                    detailArea.setText("Failed to load finding detail: " + rootCauseMessage(ex));
                }
            }
        }.execute();
    }

    private static String formatDetail(Map<String, String> f) {
        StringBuilder sb = new StringBuilder();
        sb.append("TITLE:          ").append(f.getOrDefault("title", "")).append("\n");
        sb.append("SEVERITY:       ").append(f.getOrDefault("severity", "")).append("\n");
        sb.append("STATUS:         ").append(f.getOrDefault("status", "")).append("\n");
        sb.append("AFFECTED ASSET: ").append(f.getOrDefault("affected_asset", "")).append("\n");
        sb.append("CWE:            ").append(f.getOrDefault("cwe_id", "")).append("\n");
        sb.append("CATEGORY:       ").append(f.getOrDefault("category", "")).append("\n");
        sb.append("DISCOVERED:     ").append(f.getOrDefault("discovered_at", "")).append("\n");
        String resolvedAt = f.getOrDefault("resolved_at", "");
        sb.append("RESOLVED:       ").append(resolvedAt.isBlank() ? "Not resolved" : resolvedAt).append("\n");
        sb.append("\n--- Description ---\n").append(f.getOrDefault("description", "")).append("\n");
        sb.append("\n--- Attack Scenario ---\n").append(f.getOrDefault("attack_scenario", "")).append("\n");
        sb.append("\n--- Evidence ---\n").append(f.getOrDefault("evidence", "")).append("\n");
        sb.append("\n--- Remediation ---\n").append(f.getOrDefault("remediation", "")).append("\n");
        String notes = f.getOrDefault("notes", "");
        if (!notes.isBlank()) {
            sb.append("\n--- Notes ---\n").append(notes).append("\n");
        }
        return sb.toString();
    }

    /**
     * Opens the affected asset URL for the selected finding in Burp Repeater.
     */
    private void sendToRepeater() {
        int viewRow = findingsTable.getSelectedRow();
        if (viewRow < 0) {
            JOptionPane.showMessageDialog(panel, "Select a finding first.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }
        int modelRow = findingsTable.convertRowIndexToModel(viewRow);
        if (modelRow < 0 || modelRow >= findings.size()) return;

        String asset = findings.get(modelRow).getOrDefault("affected_asset", "");
        if (asset.isBlank()) {
            JOptionPane.showMessageDialog(panel, "This finding has no affected asset URL.", "No Asset", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        try {
            // Build a minimal GET request for the asset URL
            String host;
            int port = 443;
            boolean useHttps = true;
            String path = "/";

            if (asset.startsWith("http://")) {
                useHttps = false;
                port = 80;
                asset = asset.substring(7);
            } else if (asset.startsWith("https://")) {
                asset = asset.substring(8);
            }
            int slashIdx = asset.indexOf('/');
            if (slashIdx != -1) {
                path = asset.substring(slashIdx);
                host = asset.substring(0, slashIdx);
            } else {
                host = asset;
            }
            int colonIdx = host.indexOf(':');
            if (colonIdx != -1) {
                port = Integer.parseInt(host.substring(colonIdx + 1));
                host = host.substring(0, colonIdx);
            }

            String rawRequest = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n";
            burp.api.montoya.http.message.requests.HttpRequest httpRequest =
                    burp.api.montoya.http.message.requests.HttpRequest.httpRequest(
                            burp.api.montoya.http.HttpService.httpService(host, port, useHttps),
                            rawRequest
                    );
            api.repeater().sendToRepeater(httpRequest, "Lorikeet: " + findings.get(modelRow).getOrDefault("title", "Finding"));
        } catch (Exception ex) {
            api.logging().logToError("Send to Repeater failed: " + ex.getMessage());
            JOptionPane.showMessageDialog(panel, "Failed to send to Repeater: " + ex.getMessage(),
                    "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Placeholder for pushing Burp-detected issues to the Lorikeet platform.
     * In a full implementation this would iterate Burp's site map audit issues.
     */
    private void pushSelectedToLorikeet() {
        JOptionPane.showMessageDialog(panel,
                "Use the right-click context menu in Proxy/Repeater to push specific\n" +
                "requests as findings to the Lorikeet platform.",
                "Push Findings", JOptionPane.INFORMATION_MESSAGE);
    }

    /** Unwraps a SwingWorker's ExecutionException to the underlying message. */
    private static String rootCauseMessage(Exception ex) {
        Throwable cause = ex.getCause();
        return (cause != null && cause.getMessage() != null) ? cause.getMessage() : ex.getMessage();
    }

    // ---------------------------------------------------------------
    // Custom renderer
    // ---------------------------------------------------------------

    /**
     * Renders the severity column with colour coding.
     */
    private static class SeverityCellRenderer extends DefaultTableCellRenderer {

        private static final Color CRITICAL_BG = new Color(0xD3, 0x2F, 0x2F);
        private static final Color HIGH_BG = new Color(0xF5, 0x7C, 0x00);
        private static final Color MEDIUM_BG = new Color(0xFF, 0xA0, 0x00);
        private static final Color LOW_BG = new Color(0x19, 0x76, 0xD2);
        private static final Color INFO_BG = new Color(0x60, 0x7D, 0x8B);

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                                                       boolean isSelected, boolean hasFocus, int row, int column) {
            super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            setHorizontalAlignment(SwingConstants.CENTER);

            if (!isSelected && value != null) {
                String sev = value.toString().toLowerCase();
                Color bg = switch (sev) {
                    case "critical" -> CRITICAL_BG;
                    case "high" -> HIGH_BG;
                    case "medium" -> MEDIUM_BG;
                    case "low" -> LOW_BG;
                    case "info", "informational" -> INFO_BG;
                    default -> table.getBackground();
                };
                setBackground(bg);
                setForeground(Color.WHITE);
            }
            return this;
        }
    }
}
