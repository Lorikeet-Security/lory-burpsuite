package com.lorikeet.burp.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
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
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Panel that displays findings synced from the Lorikeet platform, Lory AI
 * scans, and passive correlation detections.
 *
 * <p>Features an engagement/scan toolbar (store selector, Pull Findings,
 * View Assets, Scan Proxy Traffic, Export SARIF/JSON), a filter bar with live
 * counts, a severity-coded findings table with a right-click popup menu, and
 * a detail pane with a bottom action bar.</p>
 */
public class FindingsPanel {

    private static final String[] COLUMN_NAMES = {"ID", "Title", "Severity", "Status", "Affected Asset", "CWE"};
    private static final String[] STORE_OPTIONS = {"All Stores", "Lory Engagements", "Pentest"};
    private static final int MAX_PROXY_SCAN_TARGETS = 10;

    private final JPanel panel;
    private final DefaultTableModel tableModel;
    private final TableRowSorter<DefaultTableModel> rowSorter;
    private final JTable findingsTable;
    private final JTextArea detailArea;
    private final JLabel countLabel;
    private final JComboBox<String> storeCombo;
    private final JButton pullBurpButton;
    private final JButton pullButton;
    private final JButton viewAssetsButton;
    private final JButton scanProxyButton;
    private final JTextField searchField;
    private final JComboBox<String> severityFilter;
    private final JComboBox<String> statusFilter;

    private final MontoyaApi api;
    private final LorikeetAPI lorikeetApi;

    /** Cached findings from the last pull plus any AI scan or passive detections. */
    private volatile List<Map<String, String>> findings = new ArrayList<>();

    /** Guards against a stale detail fetch overwriting a newer selection. */
    private final AtomicLong detailRequestSeq = new AtomicLong(0);

    /** Local sequence for findings added from Lory AI scans without a server ID. */
    private final AtomicInteger localAiSeq = new AtomicInteger(1);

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

        // -- Top container: engagement/scan toolbar + filter bar --
        JPanel topPanel = new JPanel(new GridLayout(2, 1, 0, 2));
        topPanel.setOpaque(false);

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        toolbar.setOpaque(false);

        pullBurpButton = new JButton("Pull Burp Issues");
        pullBurpButton.setToolTipText("Pull discovered AuditIssues from Burp Suite SiteMap/Scanner into this table");
        pullBurpButton.addActionListener(e -> pullBurpIssues());
        toolbar.add(pullBurpButton);

        toolbar.add(new JLabel("Store:"));
        storeCombo = new JComboBox<>(STORE_OPTIONS);
        storeCombo.setToolTipText("Filter Talon findings by store");
        toolbar.add(storeCombo);

        pullButton = new JButton("Pull Talon");
        pullButton.setToolTipText("Pull existing findings from Lorikeet Talon (findings.search)");
        pullButton.addActionListener(e -> syncFindings());
        toolbar.add(pullButton);

        viewAssetsButton = new JButton("View Assets");
        viewAssetsButton.setToolTipText("View scoped assets, finding counts, and scope verdicts");
        viewAssetsButton.addActionListener(e -> viewAssets());
        toolbar.add(viewAssetsButton);

        scanProxyButton = new JButton("Scan Proxy Traffic");
        scanProxyButton.setToolTipText("Scan up to 10 recent unique in-scope proxy history endpoints with Lory AI");
        scanProxyButton.addActionListener(e -> scanProxyTraffic());
        toolbar.add(scanProxyButton);

        JButton exportButton = new JButton("Export SARIF / JSON");
        exportButton.setToolTipText("Export visible findings to SARIF 2.1.0 or JSON");
        exportButton.addActionListener(e -> exportFindings());
        toolbar.add(exportButton);

        // -- Second row: Filter bar --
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
        statusFilter = new JComboBox<>(new String[]{"All", "burp_issue", "open", "in_progress", "resolved", "pending_review", "passive", "ai_scan"});
        statusFilter.addActionListener(e -> applyFilters());
        filterBar.add(statusFilter);

        countLabel = new JLabel("0 findings");
        countLabel.setBorder(new EmptyBorder(0, 12, 0, 0));
        filterBar.add(countLabel);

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
        findingsTable.getColumnModel().getColumn(0).setPreferredWidth(70);
        findingsTable.getColumnModel().getColumn(1).setPreferredWidth(300);
        findingsTable.getColumnModel().getColumn(2).setPreferredWidth(80);
        findingsTable.getColumnModel().getColumn(3).setPreferredWidth(90);
        findingsTable.getColumnModel().getColumn(4).setPreferredWidth(200);
        findingsTable.getColumnModel().getColumn(5).setPreferredWidth(70);

        // Right-click popup menu on table rows
        JPopupMenu tablePopup = createRowActionPopupMenu();
        findingsTable.setComponentPopupMenu(tablePopup);
        findingsTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                selectRowAtPoint(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                selectRowAtPoint(e);
            }

            private void selectRowAtPoint(MouseEvent e) {
                if (e.isPopupTrigger()) {
                    int row = findingsTable.rowAtPoint(e.getPoint());
                    if (row >= 0 && row < findingsTable.getRowCount()) {
                        findingsTable.setRowSelectionInterval(row, row);
                    }
                }
            }
        });

        JScrollPane tableScroll = new JScrollPane(findingsTable);

        // -- Detail pane + bottom action bar --
        detailArea = new JTextArea();
        detailArea.setEditable(false);
        detailArea.setLineWrap(true);
        detailArea.setWrapStyleWord(true);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane detailScroll = new JScrollPane(detailArea);
        detailScroll.setPreferredSize(new Dimension(0, 200));

        JPanel detailActionBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        detailActionBar.setOpaque(false);

        JButton pushEngButton = new JButton("Push to Engagement");
        pushEngButton.setToolTipText("Push the selected Burp/AI finding to the client engagement in Lorikeet");
        pushEngButton.addActionListener(e -> pushSelectedToEngagement());
        detailActionBar.add(pushEngButton);

        JButton repeaterButton = new JButton("Send to Repeater");
        repeaterButton.setToolTipText("Open the affected asset URL in Burp Repeater");
        repeaterButton.addActionListener(e -> sendToRepeater());
        detailActionBar.add(repeaterButton);

        JButton retestButton = new JButton("Request Retest");
        retestButton.setToolTipText("Request a retest for the selected Lorikeet finding (retest.request)");
        retestButton.addActionListener(e -> requestRetestForSelected());
        detailActionBar.add(retestButton);

        JButton siteMapButton = new JButton("Import to SiteMap");
        siteMapButton.setToolTipText("Import the selected finding into Burp SiteMap as an AuditIssue");
        siteMapButton.addActionListener(e -> importSelectedToSiteMap());
        detailActionBar.add(siteMapButton);

        JPanel detailPane = new JPanel(new BorderLayout(0, 2));
        detailPane.add(detailScroll, BorderLayout.CENTER);
        detailPane.add(detailActionBar, BorderLayout.SOUTH);

        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailPane);
        splitPane.setResizeWeight(0.65);
        panel.add(splitPane, BorderLayout.CENTER);
    }

    /** Returns the root component. */
    public Component getComponent() {
        return panel;
    }

    public void pullBurpIssues() {
        List<AuditIssue> burpIssues = api.siteMap().issues();
        if (burpIssues == null || burpIssues.isEmpty()) {
            JOptionPane.showMessageDialog(panel,
                    "No issues found in Burp Suite SiteMap/Scanner yet. Run a scan or browse targets first.",
                    "Pull Burp Issues", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        Set<String> existingKeys = new HashSet<>();
        for (Map<String, String> existing : findings) {
            existingKeys.add(existing.getOrDefault("title", "") + "|" + existing.getOrDefault("affected_asset", ""));
        }

        List<Map<String, String>> imported = new ArrayList<>();
        for (AuditIssue issue : burpIssues) {
            if (issue == null) {
                continue;
            }
            String title = issue.name() != null ? issue.name() : "Burp Issue";
            String asset = issue.baseUrl() != null ? issue.baseUrl() : "";
            String key = title + "|" + asset;
            if (existingKeys.contains(key)) {
                continue;
            }
            existingKeys.add(key);

            Map<String, String> row = new LinkedHashMap<>();
            row.put("id", "BURP-" + localAiSeq.getAndIncrement());
            row.put("title", title);
            row.put("severity", issue.severity() != null ? issue.severity().name().toLowerCase(Locale.ROOT) : "info");
            row.put("status", "burp_issue");
            row.put("affected_asset", asset);
            row.put("cwe", "");
            row.put("description", stripHtmlTags(issue.detail()));
            row.put("remediation", stripHtmlTags(issue.remediation()));

            List<HttpRequestResponse> reqRes = issue.requestResponses();
            if (reqRes != null && !reqRes.isEmpty() && reqRes.get(0) != null && reqRes.get(0).request() != null) {
                HttpRequestResponse first = reqRes.get(0);
                String reqText = first.request().toString();
                String respText = first.response() != null ? first.response().toString() : "";
                row.put("evidence", LorikeetAPI.formatHttpTraffic(reqText, respText));
            }
            imported.add(row);
        }

        if (imported.isEmpty()) {
            JOptionPane.showMessageDialog(panel, "All current Burp Suite issues are already in the table.",
                    "Pull Burp Issues", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        addFindings(imported);
    }

    private static String stripHtmlTags(String html) {
        if (html == null || html.isBlank()) {
            return "";
        }
        return html.replaceAll("<[^>]+>", " ").replaceAll("\\s+", " ").trim();
    }

    /**
     * Pulls latest findings from the Lorikeet platform via {@code findings.search}
     * on a background thread and refreshes the table.
     */
    public void syncFindings() {
        if (!pullButton.isEnabled()) {
            return;
        }
        pullButton.setEnabled(false);
        countLabel.setText("Pulling...");

        String selectedStore = (String) storeCombo.getSelectedItem();

        new SwingWorker<List<Map<String, String>>, Void>() {
            @Override
            protected List<Map<String, String>> doInBackground() {
                return lorikeetApi.getFindings(selectedStore, null, 100);
            }

            @Override
            protected void done() {
                try {
                    List<Map<String, String>> remote = get();
                    findings = new ArrayList<>(remote);
                    refreshTable();
                } catch (Exception ex) {
                    String message = rootCauseMessage(ex);
                    countLabel.setText("Pull failed");
                    api.logging().logToError("Pull findings error: " + message);
                    JOptionPane.showMessageDialog(panel, "Failed to pull findings: " + message,
                            "Lorikeet", JOptionPane.ERROR_MESSAGE);
                } finally {
                    pullButton.setEnabled(true);
                }
            }
        }.execute();
    }

    /**
     * Adds a passively correlated finding to the table (safe to call from any thread).
     */
    public void addPassiveFinding(Map<String, String> finding) {
        if (finding == null) {
            return;
        }
        addFindings(List.of(finding));
    }

    /**
     * Appends one or more findings to the table (safe to call from any thread).
     */
    public void addFindings(List<Map<String, String>> newFindings) {
        if (newFindings == null || newFindings.isEmpty()) {
            return;
        }
        SwingUtilities.invokeLater(() -> {
            List<Map<String, String>> updated = new ArrayList<>(findings);
            for (Map<String, String> f : newFindings) {
                if (f != null) {
                    updated.add(f);
                    tableModel.addRow(rowForFinding(f));
                }
            }
            findings = updated;
            updateCountLabel();
        });
    }

    /**
     * Converts a finding map to a Burp {@link AuditIssue} and adds it to {@code api.siteMap()}.
     */
    public static AuditIssue toAuditIssue(Map<String, String> finding, HttpRequestResponse... evidence) {
        String title = finding.getOrDefault("title", "Lorikeet Finding");
        String asset = finding.getOrDefault("affected_asset", "");
        AuditIssueSeverity severity = mapSeverity(finding.getOrDefault("severity", ""));
        String detail = "<p>" + escapeHtml(finding.getOrDefault("description", title)) + "</p>";
        String remediation = "<p>" + escapeHtml(finding.getOrDefault("remediation", "")) + "</p>";
        List<HttpRequestResponse> reqResList = (evidence != null && evidence.length > 0 && evidence[0] != null)
                ? List.of(evidence[0])
                : Collections.emptyList();

        return AuditIssue.auditIssue(
                title,
                detail,
                remediation,
                asset,
                severity,
                AuditIssueConfidence.FIRM,
                null,
                null,
                severity,
                reqResList
        );
    }

    // ---------------------------------------------------------------
    // Toolbar actions: View Assets & Scan Proxy Traffic
    // ---------------------------------------------------------------

    private void viewAssets() {
        if (!viewAssetsButton.isEnabled()) {
            return;
        }
        viewAssetsButton.setEnabled(false);

        new SwingWorker<List<Map<String, String>>, Void>() {
            @Override
            protected List<Map<String, String>> doInBackground() {
                return lorikeetApi.getAssets(100);
            }

            @Override
            protected void done() {
                viewAssetsButton.setEnabled(true);
                try {
                    List<Map<String, String>> assets = get();
                    showAssetsDialog(assets);
                } catch (Exception ex) {
                    String message = rootCauseMessage(ex);
                    api.logging().logToError("View assets error: " + message);
                    JOptionPane.showMessageDialog(panel, "Failed to load assets: " + message,
                            "Lorikeet Assets", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private void showAssetsDialog(List<Map<String, String>> assets) {
        if (assets.isEmpty()) {
            JOptionPane.showMessageDialog(panel, "No scoped assets found.",
                    "Lorikeet Assets", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        String[] cols = {"Asset", "Findings", "High / Crit", "Scope Verdict"};
        DefaultTableModel assetModel = new DefaultTableModel(cols, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        for (Map<String, String> a : assets) {
            String asset = !a.getOrDefault("affected_asset", "").isBlank()
                    ? a.get("affected_asset") : a.getOrDefault("asset", "");
            String count = !a.getOrDefault("findings_count", "").isBlank()
                    ? a.get("findings_count") : a.getOrDefault("finding_count", "0");
            String highCrit = !a.getOrDefault("high_or_above", "").isBlank()
                    ? a.get("high_or_above") : a.getOrDefault("high_crit_count", "0");
            String scope = !a.getOrDefault("scope", "").isBlank()
                    ? a.get("scope") : a.getOrDefault("scope_verdict", "unknown");
            assetModel.addRow(new Object[]{asset, count, highCrit, scope});
        }

        JTable assetTable = new JTable(assetModel);
        assetTable.setAutoCreateRowSorter(true);
        assetTable.getColumnModel().getColumn(0).setPreferredWidth(280);
        assetTable.getColumnModel().getColumn(1).setPreferredWidth(80);
        assetTable.getColumnModel().getColumn(2).setPreferredWidth(90);
        assetTable.getColumnModel().getColumn(3).setPreferredWidth(130);

        JScrollPane scroll = new JScrollPane(assetTable);
        scroll.setPreferredSize(new Dimension(650, 360));

        JOptionPane.showMessageDialog(panel, scroll,
                "Lorikeet Scoped Assets (" + assets.size() + ")", JOptionPane.PLAIN_MESSAGE);
    }

    private void scanProxyTraffic() {
        if (!scanProxyButton.isEnabled()) {
            return;
        }

        List<ProxyHttpRequestResponse> history = api.proxy().history();
        List<ProxyHttpRequestResponse> targets = new ArrayList<>();
        Set<String> seenHostPath = new LinkedHashSet<>();

        for (int i = history.size() - 1; i >= 0 && targets.size() < MAX_PROXY_SCAN_TARGETS; i--) {
            ProxyHttpRequestResponse item = history.get(i);
            HttpRequest req = item.request();
            if (req == null) {
                continue;
            }
            String url = req.url();
            if (url == null || url.isBlank() || !api.scope().isInScope(url)) {
                continue;
            }
            String host = (req.httpService() != null && req.httpService().host() != null)
                    ? req.httpService().host().toLowerCase(Locale.ROOT)
                    : "";
            String path = req.pathWithoutQuery() != null ? req.pathWithoutQuery() : "/";
            String key = host + "|" + path;
            if (seenHostPath.add(key)) {
                targets.add(item);
            }
        }

        if (targets.isEmpty()) {
            JOptionPane.showMessageDialog(panel,
                    "No recent in-scope proxy history items found.\nEnsure your target is added to Burp Suite Scope.",
                    "Scan Proxy Traffic", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        scanProxyButton.setEnabled(false);
        countLabel.setText("Scanning " + targets.size() + " proxy item(s)...");

        new SwingWorker<ProxyScanSummary, Void>() {
            @Override
            protected ProxyScanSummary doInBackground() {
                List<Map<String, String>> discovered = new ArrayList<>();
                int errors = 0;

                for (ProxyHttpRequestResponse item : targets) {
                    HttpRequest req = item.request();
                    String url = req.url();
                    String rawResp = item.response() != null ? item.response().toString() : null;
                    String traffic = LorikeetAPI.formatHttpTraffic(req.toString(), rawResp);

                    try {
                        List<Map<String, String>> found = lorikeetApi.scanWithLory(url, traffic);
                        HttpRequestResponse reqRes = item.response() != null
                                ? HttpRequestResponse.httpRequestResponse(req, item.response())
                                : null;

                        for (Map<String, String> f : found) {
                            if (f.getOrDefault("id", "").startsWith("LORY-AI-")) {
                                f.put("id", "LORY-AI-" + localAiSeq.getAndIncrement());
                            }
                            discovered.add(f);
                            if (!f.getOrDefault("affected_asset", "").isBlank()) {
                                api.siteMap().add(toAuditIssue(f, reqRes));
                            }
                        }
                    } catch (Exception ex) {
                        errors++;
                        api.logging().logToError("Proxy scan failed for " + url + ": " + ex.getMessage());
                    }
                }
                return new ProxyScanSummary(targets.size(), discovered, errors);
            }

            @Override
            protected void done() {
                scanProxyButton.setEnabled(true);
                try {
                    ProxyScanSummary summary = get();
                    if (!summary.findings().isEmpty()) {
                        addFindings(summary.findings());
                    } else {
                        updateCountLabel();
                    }
                    String msg = "Scanned " + summary.scannedCount() + " unique in-scope endpoint(s).\n"
                            + "Findings discovered: " + summary.findings().size()
                            + (summary.errors() > 0 ? "\nErrors: " + summary.errors() + " (see Extensions > Errors)" : "");
                    JOptionPane.showMessageDialog(panel, msg,
                            "Scan Proxy Traffic", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    updateCountLabel();
                    String message = rootCauseMessage(ex);
                    api.logging().logToError("Proxy scan error: " + message);
                    JOptionPane.showMessageDialog(panel, "Proxy scan failed: " + message,
                            "Scan Proxy Traffic", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private record ProxyScanSummary(int scannedCount, List<Map<String, String>> findings, int errors) {
    }

    // ---------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------

    private JPopupMenu createRowActionPopupMenu() {
        JPopupMenu popup = new JPopupMenu();

        JMenuItem pushItem = new JMenuItem("Push to Engagement");
        pushItem.addActionListener(e -> pushSelectedToEngagement());
        popup.add(pushItem);

        JMenuItem repeaterItem = new JMenuItem("Send to Repeater");
        repeaterItem.addActionListener(e -> sendToRepeater());
        popup.add(repeaterItem);

        JMenuItem retestItem = new JMenuItem("Request Retest");
        retestItem.addActionListener(e -> requestRetestForSelected());
        popup.add(retestItem);

        JMenuItem siteMapItem = new JMenuItem("Import to SiteMap");
        siteMapItem.addActionListener(e -> importSelectedToSiteMap());
        popup.add(siteMapItem);

        return popup;
    }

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
     * {@code findings.search} / {@code findings.list} may only return summary fields,
     * so this fetches the full body (description, evidence, remediation, attack scenario)
     * via {@code findings.get} in the background. Local passive and Lory AI scan findings
     * are displayed directly from their local map.
     */
    private void showSelectedDetail() {
        int viewRow = findingsTable.getSelectedRow();
        if (viewRow < 0) {
            detailArea.setText("");
            return;
        }
        int modelRow = findingsTable.convertRowIndexToModel(viewRow);
        if (modelRow < 0 || modelRow >= findings.size()) {
            return;
        }

        Map<String, String> summary = findings.get(modelRow);
        String idStr = summary.getOrDefault("id", "");
        String ref = summary.getOrDefault("ref", "");
        if (idStr.startsWith("P-") || idStr.startsWith("LORY-AI-")) {
            detailArea.setText(formatDetail(summary));
            detailArea.setCaretPosition(0);
            return;
        }

        String lookupKey = !ref.isBlank() ? ref : idStr;
        if (lookupKey.isBlank()) {
            detailArea.setText(formatDetail(summary));
            detailArea.setCaretPosition(0);
            return;
        }

        detailArea.setText("Loading full finding detail...");
        final long requestSeq = detailRequestSeq.incrementAndGet();

        new SwingWorker<Map<String, String>, Void>() {
            @Override
            protected Map<String, String> doInBackground() {
                return lorikeetApi.getFinding(lookupKey);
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
        String store = f.getOrDefault("store", "");
        if (!store.isBlank()) {
            sb.append("STORE:          ").append(store).append("\n");
        }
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
        if (selected == null) {
            return;
        }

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
     * Pushes the selected Burp/AI finding to the client engagement via {@code findings.create}.
     */
    private void pushSelectedToEngagement() {
        Map<String, String> selected = getSelectedFinding();
        if (selected == null) {
            return;
        }

        JTextField titleField = new JTextField(selected.getOrDefault("title", ""), 32);
        JComboBox<String> sevCombo = new JComboBox<>(new String[]{"critical", "high", "medium", "low", "info"});
        String existingSev = selected.getOrDefault("severity", "medium").toLowerCase(Locale.ROOT);
        sevCombo.setSelectedItem(existingSev);
        JTextField assetField = new JTextField(selected.getOrDefault("affected_asset", ""), 32);
        JTextField cweField = new JTextField(selected.getOrDefault("cwe", ""), 14);
        JTextField engField = new JTextField("", 14);
        JTextArea descArea = new JTextArea(selected.getOrDefault("description", ""), 4, 32);
        descArea.setLineWrap(true);
        descArea.setWrapStyleWord(true);

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(4, 4, 4, 4);
        g.anchor = GridBagConstraints.WEST;
        g.fill = GridBagConstraints.HORIZONTAL;

        int r = 0;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Title:"), g);
        g.gridx = 1; form.add(titleField, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Severity:"), g);
        g.gridx = 1; form.add(sevCombo, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Affected Asset:"), g);
        g.gridx = 1; form.add(assetField, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("CWE ID (optional):"), g);
        g.gridx = 1; form.add(cweField, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Engagement ID (optional):"), g);
        g.gridx = 1; form.add(engField, g); r++;
        g.gridx = 0; g.gridy = r; g.anchor = GridBagConstraints.NORTHWEST; form.add(new JLabel("Description:"), g);
        g.gridx = 1; form.add(new JScrollPane(descArea), g);

        int confirm = JOptionPane.showConfirmDialog(panel, form, "Push Finding to Client Engagement",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (confirm != JOptionPane.OK_OPTION) {
            return;
        }

        String title = titleField.getText().trim();
        String asset = assetField.getText().trim();
        if (title.isEmpty() || asset.isEmpty()) {
            JOptionPane.showMessageDialog(panel, "Title and Affected Asset are required.",
                    "Push to Engagement", JOptionPane.WARNING_MESSAGE);
            return;
        }

        Map<String, String> payload = new LinkedHashMap<>();
        payload.put("title", title);
        payload.put("severity", (String) sevCombo.getSelectedItem());
        payload.put("affected_asset", asset);
        payload.put("description", descArea.getText().trim().isEmpty() ? title : descArea.getText().trim());
        payload.put("evidence", selected.getOrDefault("evidence", "Observed in Burp Suite: " + asset));
        if (!selected.getOrDefault("remediation", "").isBlank()) {
            payload.put("remediation", selected.get("remediation"));
        }
        if (!cweField.getText().trim().isEmpty()) {
            payload.put("cwe_id", cweField.getText().trim());
        }
        if (!engField.getText().trim().isEmpty()) {
            payload.put("engagement_id", engField.getText().trim());
        }

        new SwingWorker<Map<String, String>, Void>() {
            @Override
            protected Map<String, String> doInBackground() {
                return lorikeetApi.pushFinding(payload);
            }

            @Override
            protected void done() {
                try {
                    Map<String, String> res = get();
                    String id = res.getOrDefault("finding_id", "");
                    String state = res.getOrDefault("review_state", "pending_review");
                    String msg = res.getOrDefault("message", "");
                    String summary = id.isBlank()
                            ? "Finding submitted (" + state + "). " + msg
                            : "Finding #" + id + " created (" + state + ").";
                    JOptionPane.showMessageDialog(panel, summary.trim(), "Push to Engagement", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    String err = rootCauseMessage(ex);
                    api.logging().logToError("Push to engagement failed: " + err);
                    JOptionPane.showMessageDialog(panel, "Failed to push finding: " + err,
                            "Push to Engagement Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /**
     * Requests a retest for the selected Lorikeet finding via {@code retest.request}.
     */
    private void requestRetestForSelected() {
        Map<String, String> selected = getSelectedFinding();
        if (selected == null) {
            return;
        }

        String idStr = selected.getOrDefault("id", "");
        int findingId;
        try {
            String numericPart = idStr.contains(":") ? idStr.substring(idStr.indexOf(':') + 1) : idStr;
            findingId = Integer.parseInt(numericPart);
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
        if (selected == null) {
            return;
        }

        String title = selected.getOrDefault("title", "Lorikeet Finding");
        String asset = selected.getOrDefault("affected_asset", "");
        if (asset.isBlank()) {
            JOptionPane.showMessageDialog(panel, "This finding has no affected asset URL to attach to SiteMap.",
                    "Import to SiteMap", JOptionPane.WARNING_MESSAGE);
            return;
        }

        api.siteMap().add(toAuditIssue(selected));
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
        if (choice < 0) {
            return;
        }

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
        if (severity == null) {
            return AuditIssueSeverity.INFORMATION;
        }
        return switch (severity.trim().toLowerCase(Locale.ROOT)) {
            case "critical", "high" -> AuditIssueSeverity.HIGH;
            case "medium" -> AuditIssueSeverity.MEDIUM;
            case "low" -> AuditIssueSeverity.LOW;
            default -> AuditIssueSeverity.INFORMATION;
        };
    }

    private static String escapeHtml(String s) {
        if (s == null) {
            return "";
        }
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
