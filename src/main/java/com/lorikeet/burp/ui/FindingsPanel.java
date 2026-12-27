package com.lorikeet.burp.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

import com.lorikeet.burp.LorikeetAPI;
import com.lorikeet.burp.SarifExporter;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Panel that displays findings synced from the Lorikeet platform and
 * passive correlation detections.
 *
 * <p>Contains a filterable {@link JTable} with severity colour coding, a detail
 * pane, and action buttons for syncing, requesting retests, importing into
 * Burp SiteMap, sending to Repeater, and exporting SARIF/JSON.</p>
 */
public class FindingsPanel {

    private static final String[] COLUMN_NAMES = {"ID", "Title", "Severity", "Status", "Affected Asset", "CWE"};

    private final JPanel panel;
    private final DefaultTableModel tableModel;
    private final TableRowSorter<DefaultTableModel> rowSorter;
    private final JTable findingsTable;
    private final JTextArea detailArea;
    private final JLabel countLabel;
    private final JButton syncButton;
    private final JTextField searchField;
    private final JComboBox<String> severityFilter;
    private final JComboBox<String> statusFilter;

    private final MontoyaApi api;
    private final LorikeetAPI lorikeetApi;

    /** Cached findings from the last sync plus any passive detections. */
    private volatile List<Map<String, String>> findings = new ArrayList<>();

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

        // -- Top container: action toolbar + filter bar --
        JPanel topPanel = new JPanel(new GridLayout(2, 1, 0, 2));
        topPanel.setOpaque(false);

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        toolbar.setOpaque(false);

        syncButton = new JButton("Sync Findings");
        syncButton.addActionListener(e -> syncFindings());
        toolbar.add(syncButton);

        JButton retestButton = new JButton("Request Retest");
        retestButton.setToolTipText("Request a retest for the selected Lorikeet finding (retest.request)");
        retestButton.addActionListener(e -> requestRetestForSelected());
        toolbar.add(retestButton);

        JButton siteMapButton = new JButton("Import to SiteMap");
        siteMapButton.setToolTipText("Import the selected finding into Burp SiteMap as an AuditIssue");
        siteMapButton.addActionListener(e -> importSelectedToSiteMap());
        toolbar.add(siteMapButton);

        JButton repeaterButton = new JButton("Send to Repeater");
        repeaterButton.setToolTipText("Open the affected asset URL in Burp Repeater");
        repeaterButton.addActionListener(e -> sendToRepeater());
        toolbar.add(repeaterButton);

        JButton exportButton = new JButton("Export SARIF / JSON");
        exportButton.setToolTipText("Export visible findings to SARIF 2.1.0 or JSON");
        exportButton.addActionListener(e -> exportFindings());
        toolbar.add(exportButton);

        countLabel = new JLabel("0 findings");
        countLabel.setBorder(new EmptyBorder(0, 12, 0, 0));
        toolbar.add(countLabel);

        // -- Filter bar --
        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        filterBar.setOpaque(false);

        filterBar.add(new JLabel("Search:"));
        searchField = new JTextField(20);
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) { applyFilters(); }
            @Override
            public void removeUpdate(DocumentEvent e) { applyFilters(); }
            @Override
            public void changedUpdate(DocumentEvent e) { applyFilters(); }
        });
        filterBar.add(searchField);

        filterBar.add(new JLabel("Severity:"));
        severityFilter = new JComboBox<>(new String[]{"All", "Critical", "High", "Medium", "Low", "Info"});
        severityFilter.addActionListener(e -> applyFilters());
        filterBar.add(severityFilter);

        filterBar.add(new JLabel("Status:"));
        statusFilter = new JComboBox<>(new String[]{"All", "open", "in_progress", "resolved", "pending_review", "passive"});
        statusFilter.addActionListener(e -> applyFilters());
        filterBar.add(statusFilter);

        topPanel.add(toolbar);
        topPanel.add(filterBar);
        panel.add(topPanel, BorderLayout.NORTH);

        // -- Table --
        tableModel = new DefaultTableModel(COLUMN_NAMES, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        findingsTable = new JTable(tableModel);
        findingsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        rowSorter = new TableRowSorter<>(tableModel);
        findingsTable.setRowSorter(rowSorter);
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
        findingsTable.getColumnModel().getColumn(3).setPreferredWidth(90);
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
     * and refreshes the table. Disables the sync button while in flight.
     */
    public void syncFindings() {
        if (!syncButton.isEnabled()) {
            return;
        }
        syncButton.setEnabled(false);
        countLabel.setText("Syncing...");

        new SwingWorker<List<Map<String, String>>, Void>() {
            @Override
            protected List<Map<String, String>> doInBackground() {
                return lorikeetApi.getFindings();
            }

            @Override
            protected void done() {
                try {
                    List<Map<String, String>> remote = get();
                    findings = new ArrayList<>(remote);
                    refreshTable();
                } catch (Exception ex) {
                    String message = rootCauseMessage(ex);
                    countLabel.setText("Sync failed");
                    api.logging().logToError("Sync error: " + message);
                    JOptionPane.showMessageDialog(panel, "Failed to sync findings: " + message,
                            "Lorikeet", JOptionPane.ERROR_MESSAGE);
                } finally {
                    syncButton.setEnabled(true);
                }
            }
        }.execute();
    }

    /**
     * Adds a passively correlated finding to the table (safe to call from any thread).
     */
    public void addPassiveFinding(Map<String, String> finding) {
        if (finding == null) return;
        SwingUtilities.invokeLater(() -> {
            List<Map<String, String>> updated = new ArrayList<>(findings);
            updated.add(finding);
            findings = updated;
            tableModel.addRow(rowForFinding(finding));
            updateCountLabel();
        });
    }

    // ---------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------

    private void refreshTable() {
        tableModel.setRowCount(0);
        for (Map<String, String> f : findings) {
            tableModel.addRow(rowForFinding(f));
        }
        applyFilters();
    }

    private static Object[] rowForFinding(Map<String, String> f) {
        return new Object[]{
                f.getOrDefault("id", ""),
                f.getOrDefault("title", ""),
                f.getOrDefault("severity", ""),
                f.getOrDefault("status", ""),
                f.getOrDefault("affected_asset", ""),
                f.getOrDefault("cwe_id", "")
        };
    }

    private void applyFilters() {
        String search = searchField.getText() != null ? searchField.getText().trim().toLowerCase(Locale.ROOT) : "";
        String sev = (String) severityFilter.getSelectedItem();
        String status = (String) statusFilter.getSelectedItem();

        RowFilter<DefaultTableModel, Integer> filter = new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends DefaultTableModel, ? extends Integer> entry) {
                if (sev != null && !"All".equalsIgnoreCase(sev)) {
                    String rowSev = entry.getStringValue(2);
                    if (!sev.equalsIgnoreCase(rowSev)) {
                        return false;
                    }
                }
                if (status != null && !"All".equalsIgnoreCase(status)) {
                    String rowStatus = entry.getStringValue(3);
                    if (!status.equalsIgnoreCase(rowStatus)) {
                        return false;
                    }
                }
                if (!search.isEmpty()) {
                    for (int i = 0; i < entry.getValueCount(); i++) {
                        String val = entry.getStringValue(i);
                        if (val != null && val.toLowerCase(Locale.ROOT).contains(search)) {
                            return true;
                        }
                    }
                    return false;
                }
                return true;
            }
        };

        rowSorter.setRowFilter(filter);
        updateCountLabel();
    }

    private void updateCountLabel() {
        int total = tableModel.getRowCount();
        int visible = findingsTable.getRowCount();
        if (visible == total) {
            countLabel.setText(total + " finding" + (total == 1 ? "" : "s"));
        } else {
            countLabel.setText(visible + " / " + total + " findings");
        }
    }

    /**
     * {@code findings.list} only returns summary fields, so this fetches the
     * full body (description, evidence, remediation, attack scenario) via
     * {@code findings.get} in the background. Passive findings are displayed
     * directly from their local map.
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
        if (idStr.startsWith("P-")) {
            detailArea.setText(formatDetail(summary));
            detailArea.setCaretPosition(0);
            return;
        }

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
                    return;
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
        Map<String, String> selected = getSelectedFinding();
        if (selected == null) return;

        String asset = selected.getOrDefault("affected_asset", "");
        if (asset.isBlank()) {
            JOptionPane.showMessageDialog(panel, "This finding has no affected asset URL.", "No Asset", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        try {
            LorikeetAPI.HostPort hp = LorikeetAPI.parseHostPort(asset);
            String path = extractPathAndQuery(asset);
            String rawRequest = "GET " + path + " HTTP/1.1\r\nHost: " + hp.host() + "\r\n\r\n";
            HttpRequest httpRequest = HttpRequest.httpRequest(
                    HttpService.httpService(hp.host(), hp.port(), hp.https()),
                    rawRequest
            );
            api.repeater().sendToRepeater(httpRequest, "Lorikeet: " + selected.getOrDefault("title", "Finding"));
        } catch (Exception ex) {
            api.logging().logToError("Send to Repeater failed: " + ex.getMessage());
            JOptionPane.showMessageDialog(panel, "Failed to send to Repeater: " + ex.getMessage(),
                    "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Requests a retest for the selected Lorikeet finding via {@code retest.request}.
     */
    private void requestRetestForSelected() {
        Map<String, String> selected = getSelectedFinding();
        if (selected == null) return;

        String idStr = selected.getOrDefault("id", "");
        int findingId;
        try {
            findingId = Integer.parseInt(idStr);
        } catch (NumberFormatException e) {
            JOptionPane.showMessageDialog(panel,
                    "Retest requests are only supported for synced Lorikeet findings.",
                    "Request Retest", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String note = JOptionPane.showInputDialog(panel,
                "Optional note for the pentester (Finding #" + findingId + "):",
                "Request Retest", JOptionPane.QUESTION_MESSAGE);
        if (note == null) {
            return; // user cancelled
        }

        new SwingWorker<Map<String, String>, Void>() {
            @Override
            protected Map<String, String> doInBackground() {
                return lorikeetApi.requestRetest(findingId, note.trim());
            }

            @Override
            protected void done() {
                try {
                    Map<String, String> resp = get();
                    String msg = resp.getOrDefault("message", "Retest requested.");
                    String status = resp.getOrDefault("status", "");
                    JOptionPane.showMessageDialog(panel,
                            msg + (status.isBlank() ? "" : "\nStatus: " + status),
                            "Request Retest", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    String message = rootCauseMessage(ex);
                    api.logging().logToError("Retest request failed: " + message);
                    JOptionPane.showMessageDialog(panel, "Failed to request retest: " + message,
                            "Request Retest", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /**
     * Imports the selected finding into Burp's SiteMap as an {@link AuditIssue}.
     */
    private void importSelectedToSiteMap() {
        Map<String, String> selected = getSelectedFinding();
        if (selected == null) return;

        String title = selected.getOrDefault("title", "Lorikeet Finding");
        String asset = selected.getOrDefault("affected_asset", "");
        if (asset.isBlank()) {
            JOptionPane.showMessageDialog(panel, "This finding has no affected asset URL to attach to SiteMap.",
                    "Import to SiteMap", JOptionPane.WARNING_MESSAGE);
            return;
        }

        AuditIssueSeverity severity = mapSeverity(selected.getOrDefault("severity", ""));
        String detail = "<p>" + escapeHtml(selected.getOrDefault("description", title)) + "</p>";
        String remediation = "<p>" + escapeHtml(selected.getOrDefault("remediation", "")) + "</p>";

        AuditIssue issue = AuditIssue.auditIssue(
                title,
                detail,
                remediation,
                asset,
                severity,
                AuditIssueConfidence.FIRM,
                null,
                null,
                severity,
                Collections.emptyList()
        );
        api.siteMap().add(issue);
        JOptionPane.showMessageDialog(panel, "Imported \"" + title + "\" to Burp SiteMap.",
                "Import to SiteMap", JOptionPane.INFORMATION_MESSAGE);
    }

    /**
     * Exports visible findings to SARIF 2.1.0 or JSON.
     */
    private void exportFindings() {
        List<Map<String, String>> visible = getVisibleFindings();
        if (visible.isEmpty()) {
            JOptionPane.showMessageDialog(panel, "No findings to export.",
                    "Export Findings", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        String[] options = {"SARIF 2.1.0 (.sarif)", "JSON (.json)"};
        int choice = JOptionPane.showOptionDialog(panel,
                "Choose export format for " + visible.size() + " finding(s):",
                "Export Findings",
                JOptionPane.DEFAULT_OPTION,
                JOptionPane.QUESTION_MESSAGE,
                null,
                options,
                options[0]);
        if (choice < 0) return;

        boolean sarif = (choice == 0);
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(sarif ? "Export SARIF 2.1.0" : "Export JSON");
        chooser.setFileFilter(new FileNameExtensionFilter(
                sarif ? "SARIF files (*.sarif, *.json)" : "JSON files (*.json)",
                sarif ? "sarif" : "json", "json"));
        if (chooser.showSaveDialog(panel) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        java.io.File file = chooser.getSelectedFile();
        String output = sarif ? SarifExporter.toSarif(visible) : SarifExporter.toJson(visible);
        try {
            Files.writeString(file.toPath(), output, StandardCharsets.UTF_8);
            JOptionPane.showMessageDialog(panel, "Exported " + visible.size() + " finding(s) to " + file.getName(),
                    "Export Findings", JOptionPane.INFORMATION_MESSAGE);
        } catch (IOException ex) {
            api.logging().logToError("Export failed: " + ex.getMessage());
            JOptionPane.showMessageDialog(panel, "Failed to write export file: " + ex.getMessage(),
                    "Export Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private Map<String, String> getSelectedFinding() {
        int viewRow = findingsTable.getSelectedRow();
        if (viewRow < 0) {
            JOptionPane.showMessageDialog(panel, "Select a finding first.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return null;
        }
        int modelRow = findingsTable.convertRowIndexToModel(viewRow);
        if (modelRow < 0 || modelRow >= findings.size()) {
            return null;
        }
        return findings.get(modelRow);
    }

    private List<Map<String, String>> getVisibleFindings() {
        int rowCount = findingsTable.getRowCount();
        List<Map<String, String>> visible = new ArrayList<>(rowCount);
        for (int i = 0; i < rowCount; i++) {
            int modelRow = findingsTable.convertRowIndexToModel(i);
            if (modelRow >= 0 && modelRow < findings.size()) {
                visible.add(findings.get(modelRow));
            }
        }
        return visible;
    }

    private static String extractPathAndQuery(String rawUrl) {
        String normalized = rawUrl.trim().contains("://") ? rawUrl.trim() : "https://" + rawUrl.trim();
        URI uri = URI.create(normalized);
        String rawPath = uri.getRawPath();
        String path = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
        if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) {
            path = path + "?" + uri.getRawQuery();
        }
        return path;
    }

    private static AuditIssueSeverity mapSeverity(String severity) {
        if (severity == null) return AuditIssueSeverity.INFORMATION;
        return switch (severity.trim().toLowerCase(Locale.ROOT)) {
            case "critical", "high" -> AuditIssueSeverity.HIGH;
            case "medium" -> AuditIssueSeverity.MEDIUM;
            case "low" -> AuditIssueSeverity.LOW;
            default -> AuditIssueSeverity.INFORMATION;
        };
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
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

            if (isSelected) {
                setBackground(table.getSelectionBackground());
                setForeground(table.getSelectionForeground());
            } else if (value != null) {
                String sev = value.toString().toLowerCase(Locale.ROOT);
                Color bg = switch (sev) {
                    case "critical" -> CRITICAL_BG;
                    case "high" -> HIGH_BG;
                    case "medium" -> MEDIUM_BG;
                    case "low" -> LOW_BG;
                    case "info", "informational" -> INFO_BG;
                    default -> table.getBackground();
                };
                setBackground(bg);
                setForeground(bg.equals(table.getBackground()) ? table.getForeground() : Color.WHITE);
            } else {
                setBackground(table.getBackground());
                setForeground(table.getForeground());
            }
            return this;
        }
    }
}
