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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Panel that displays findings synced from the Lorikeet platform, Burp Suite
 * issues, Lory AI scans, and passive correlation detections.
 *
 * <p>Features a two-row toolbar (Row 1: Pull Burp Issues, Push to Talon, Scan
 * Proxy Traffic, Export SARIF/JSON; Row 2: Store selector, Pull Talon, View
 * Assets, and live Search/Severity/Status filters), a multi-select
 * severity-coded findings table with a right-click popup menu, and a detail
 * pane with a bottom action bar.</p>
 */
public class FindingsPanel {

    private static final String[] COLUMN_NAMES = {"ID", "Title", "Severity", "Status", "Affected Asset", "CWE"};
    private static final String EMPTY_DETAIL_TEXT =
            "Select a finding above to inspect its full description, evidence, and remediation.\n\n"
                    + "Use \"Pull Burp Issues\" to import Burp Scanner issues, \"Pull Talon\" to sync remote findings, "
                    + "or \"Scan Proxy Traffic\" to run Lory AI on recent traffic.";
    private static final int MAX_PROXY_SCAN_TARGETS = 10;

    private final JPanel panel;
    private final DefaultTableModel tableModel;
    private final TableRowSorter<DefaultTableModel> rowSorter;
    private final JTable findingsTable;
    private final JTextArea detailArea;
    private final JLabel countLabel;
    private final JLabel roleLabel;
    private final JComboBox<ProjectChoice> projectCombo;
    private final JButton pullBurpButton;
    private final JButton pushTalonButton;
    private final JButton pullButton;
    private final JButton viewAssetsButton;
    private final JButton scanProxyButton;
    private final JButton detailPushTalonButton;
    private final JButton detailRetestButton;
    private JMenuItem popupPushTalonItem;
    private JMenuItem popupRetestItem;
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

    /** Prevents concurrent project list refreshes. */
    private final AtomicBoolean projectsLoading = new AtomicBoolean(false);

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

        // -- Top container: Row 1 (Primary Actions) + Row 2 (Talon Sync & Filters) --
        JPanel topPanel = new JPanel(new GridLayout(2, 1, 0, 2));
        topPanel.setOpaque(false);

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        toolbar.setOpaque(false);

        pullBurpButton = new JButton("Pull Burp Issues");
        pullBurpButton.setToolTipText("Pull discovered AuditIssues from Burp Suite SiteMap/Scanner into this table");
        pullBurpButton.addActionListener(e -> pullBurpIssues());
        toolbar.add(pullBurpButton);

        pushTalonButton = new JButton("Create Finding");
        pushTalonButton.setToolTipText("Create a finding in a Talon project/engagement (from selected row(s) or new)");
        pushTalonButton.addActionListener(e -> pushSelectedToTalon());
        toolbar.add(pushTalonButton);

        scanProxyButton = new JButton("Scan Proxy Traffic");
        scanProxyButton.setToolTipText("Scan up to 10 recent unique in-scope proxy history endpoints with Lory AI");
        scanProxyButton.addActionListener(e -> scanProxyTraffic());
        toolbar.add(scanProxyButton);

        JButton exportButton = new JButton("Export SARIF / JSON");
        exportButton.setToolTipText("Export visible findings to SARIF 2.1.0 or JSON");
        exportButton.addActionListener(e -> exportFindings());
        toolbar.add(exportButton);

        // -- Row 2: Talon Sync & Filters --
        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        filterBar.setOpaque(false);

        filterBar.add(new JLabel("Project:"));
        projectCombo = new JComboBox<>(new DefaultComboBoxModel<>(
                new ProjectChoice[]{new ProjectChoice("", "All Projects")}));
        projectCombo.setToolTipText("Filter Talon findings by PTaaS project");
        projectCombo.addActionListener(e -> applyFilters());
        filterBar.add(projectCombo);

        pullButton = new JButton("Pull Talon");
        pullButton.setToolTipText("Pull existing findings from Lorikeet Talon (findings.search)");
        pullButton.addActionListener(e -> syncFindings());
        filterBar.add(pullButton);

        viewAssetsButton = new JButton("View Assets");
        viewAssetsButton.setToolTipText("View scoped assets, finding counts, and scope verdicts");
        viewAssetsButton.addActionListener(e -> viewAssets());
        filterBar.add(viewAssetsButton);

        filterBar.add(new JLabel("Search:"));
        searchField = new JTextField(16);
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
        statusFilter = new JComboBox<>(new String[]{
                "All", "Open", "In Progress", "Resolved", "Risk Accepted",
                "pending_review", "burp_issue", "ai_scan", "passive"
        });
        statusFilter.addActionListener(e -> applyFilters());
        filterBar.add(statusFilter);

        countLabel = new JLabel("0 findings");
        countLabel.setBorder(new EmptyBorder(0, 8, 0, 0));
        filterBar.add(countLabel);

        roleLabel = new JLabel("");
        roleLabel.setBorder(new EmptyBorder(0, 12, 0, 0));
        roleLabel.setForeground(new Color(0x9E, 0x9E, 0x9E));
        filterBar.add(roleLabel);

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
        findingsTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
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
                    if (row >= 0 && row < findingsTable.getRowCount() && !findingsTable.isRowSelected(row)) {
                        findingsTable.setRowSelectionInterval(row, row);
                    }
                }
            }
        });

        JScrollPane tableScroll = new JScrollPane(findingsTable);

        // -- Detail pane + bottom action bar --
        detailArea = new JTextArea(EMPTY_DETAIL_TEXT);
        detailArea.setEditable(false);
        detailArea.setLineWrap(true);
        detailArea.setWrapStyleWord(true);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane detailScroll = new JScrollPane(detailArea);
        detailScroll.setPreferredSize(new Dimension(0, 200));

        JPanel detailActionBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        detailActionBar.setOpaque(false);

        detailPushTalonButton = new JButton("Push to Talon");
        detailPushTalonButton.setToolTipText("Push the selected finding(s) to a Talon project or engagement");
        detailPushTalonButton.addActionListener(e -> pushSelectedToTalon());
        detailActionBar.add(detailPushTalonButton);

        JButton repeaterButton = new JButton("Send to Repeater");
        repeaterButton.setToolTipText("Open the affected asset URL in Burp Repeater");
        repeaterButton.addActionListener(e -> sendToRepeater());
        detailActionBar.add(repeaterButton);

        detailRetestButton = new JButton("Request Retest");
        detailRetestButton.setToolTipText("Request a retest for the selected Lorikeet finding (retest.request)");
        detailRetestButton.addActionListener(e -> requestRetestForSelected());
        detailActionBar.add(detailRetestButton);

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

        refreshRoleUi();
    }

    /**
     * Updates visible actions based on the connected token's MCP scopes
     * (Consultant / Admin mode vs. Client Read-Only mode).
     */
    public void refreshRoleUi() {
        boolean consultant = lorikeetApi.isConsultantMode();
        boolean canRetest = lorikeetApi.canRequestRetest();

        pushTalonButton.setVisible(consultant);
        detailPushTalonButton.setVisible(true);
        if (popupPushTalonItem != null) {
            popupPushTalonItem.setVisible(true);
        }

        detailRetestButton.setVisible(canRetest);
        if (popupRetestItem != null) {
            popupRetestItem.setVisible(canRetest);
        }

        if (!lorikeetApi.isConfigured()) {
            roleLabel.setText("Not connected");
        } else {
            if (projectCombo.getItemCount() <= 1) {
                refreshProjects();
            }
            if (consultant) {
                roleLabel.setText("Consultant Mode (Write)");
            } else if (canRetest) {
                roleLabel.setText("Client Mode (Retest Enabled)");
            } else {
                roleLabel.setText("Client Mode (Read-Only)");
            }
        }
        panel.revalidate();
        panel.repaint();
    }

    /**
     * Populates {@link #projectCombo} asynchronously from {@code projects.list}.
     */
    public void refreshProjects() {
        if (!lorikeetApi.isConfigured() || !projectsLoading.compareAndSet(false, true)) {
            return;
        }
        ProjectChoice current = (ProjectChoice) projectCombo.getSelectedItem();
        String prevSelectedId = current != null ? current.id() : "";

        new SwingWorker<List<Map<String, String>>, Void>() {
            @Override
            protected List<Map<String, String>> doInBackground() {
                try {
                    return lorikeetApi.getProjects(50);
                } catch (Exception ex) {
                    api.logging().logToOutput("Could not pull projects list: " + ex.getMessage());
                    return List.of();
                }
            }

            @Override
            protected void done() {
                try {
                    List<Map<String, String>> projects = get();
                    DefaultComboBoxModel<ProjectChoice> model = new DefaultComboBoxModel<>();
                    ProjectChoice allProjects = new ProjectChoice("", "All Projects", "");
                    model.addElement(allProjects);
                    ProjectChoice toSelect = allProjects;

                    for (Map<String, String> project : projects) {
                        String id = project.getOrDefault("id", "").trim();
                        if (id.isEmpty()) {
                            continue;
                        }
                        ProjectChoice choice = new ProjectChoice(id, formatProjectLabel(project), "project");
                        model.addElement(choice);
                        if (id.equals(prevSelectedId)) {
                            toSelect = choice;
                        }
                    }

                    projectCombo.setModel(model);
                    projectCombo.setSelectedItem(toSelect);
                } catch (Exception ignored) {
                } finally {
                    projectsLoading.set(false);
                }
            }
        }.execute();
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
        int skippedOutOfScope = 0;
        for (AuditIssue issue : burpIssues) {
            if (issue == null) {
                continue;
            }
            String title = issue.name() != null ? issue.name() : "Burp Issue";
            String asset = issue.baseUrl() != null ? issue.baseUrl() : "";
            if (asset.isBlank() || !api.scope().isInScope(asset)) {
                skippedOutOfScope++;
                continue;
            }
            String rawDetail = issue.detail() != null ? issue.detail() : "";
            if (title.startsWith("[Lory")
                    || rawDetail.contains("LorikeetScanCheck")
                    || rawDetail.contains("<!-- lorikeet-extension -->")
                    || title.equals("CORS Misconfiguration: Wildcard Origin with Credentials")
                    || title.equals("Missing Strict-Transport-Security Header")
                    || title.equals("Exposed Git Repository (.git/HEAD)")
                    || title.equals("Detailed Error / Stack Trace Disclosure")) {
                continue;
            }
            String key = title + "|" + asset;
            if (existingKeys.contains(key)) {
                continue;
            }
            existingKeys.add(key);

            burp.api.montoya.scanner.audit.issues.AuditIssueDefinition def = issue.definition();
            String bg = def != null ? stripHtmlTags(def.background()) : "";
            String detailText = stripHtmlTags(rawDetail);
            String fullDesc = !detailText.isBlank() && !bg.isBlank() && !detailText.equals(bg)
                    ? detailText + "\n\n" + bg
                    : (!detailText.isBlank() ? detailText : bg);

            String remText = stripHtmlTags(issue.remediation());
            if (remText.isBlank() && def != null) {
                remText = stripHtmlTags(def.remediation());
            }

            String cwe = extractCwe(rawDetail + " " + (def != null && def.background() != null ? def.background() : ""));
            String category = def != null && def.name() != null && !def.name().isBlank()
                    ? def.name()
                    : "Burp Suite";
            String conf = issue.confidence() == null ? "medium" : switch (issue.confidence()) {
                case CERTAIN -> "high";
                case FIRM -> "medium";
                case TENTATIVE -> "low";
            };

            Map<String, String> row = new LinkedHashMap<>();
            row.put("id", "BURP-" + localAiSeq.getAndIncrement());
            row.put("title", title);
            row.put("severity", issue.severity() != null ? issue.severity().name().toLowerCase(Locale.ROOT) : "info");
            row.put("confidence", conf);
            row.put("status", "burp_issue");
            row.put("affected_asset", asset);
            row.put("category", category);
            row.put("cwe_id", cwe);
            row.put("description", fullDesc);
            row.put("remediation", remText);

            List<HttpRequestResponse> reqRes = issue.requestResponses();
            if (reqRes != null && !reqRes.isEmpty() && reqRes.get(0) != null && reqRes.get(0).request() != null) {
                HttpRequestResponse first = reqRes.get(0);
                String reqText = first.request().toString();
                String respText = first.response() != null ? first.response().toString() : "";
                row.put("evidence", LorikeetAPI.formatHttpTraffic(reqText, respText));
            } else {
                row.put("evidence", "Observed in Burp Suite: " + asset);
            }
            imported.add(row);
        }

        if (imported.isEmpty()) {
            String msg = skippedOutOfScope > 0
                    ? "No in-scope Burp Suite issues found (" + skippedOutOfScope + " out-of-scope issue(s) skipped). Add your target to Target > Scope first."
                    : "All current in-scope Burp Suite issues are already in the table.";
            JOptionPane.showMessageDialog(panel, msg, "Pull Burp Issues", JOptionPane.INFORMATION_MESSAGE);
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

    private static String extractCwe(String text) {
        if (text == null || text.isBlank()) {
            return "";
        }
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("CWE-\\d+", java.util.regex.Pattern.CASE_INSENSITIVE).matcher(text);
        return m.find() ? m.group().toUpperCase(Locale.ROOT) : "";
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

        if (projectCombo.getItemCount() <= 1) {
            refreshProjects();
        }

        ProjectChoice selectedProject = (ProjectChoice) projectCombo.getSelectedItem();
        Integer projectId = null;
        if (selectedProject != null && !selectedProject.id().isBlank()) {
            try {
                int parsed = Integer.parseInt(selectedProject.id().trim());
                if (parsed > 0) {
                    projectId = parsed;
                }
            } catch (NumberFormatException ignored) {
            }
        }
        final Integer targetProjectId = projectId;

        new SwingWorker<List<Map<String, String>>, Void>() {
            @Override
            protected List<Map<String, String>> doInBackground() {
                return lorikeetApi.getFindings(null, null, null, null, 100, targetProjectId);
            }

            @Override
            protected void done() {
                try {
                    List<Map<String, String>> remote = get();
                    List<Map<String, String>> merged = new ArrayList<>(remote);
                    Set<String> seenIds = new HashSet<>();
                    Set<String> seenTitleAssets = new HashSet<>();
                    for (Map<String, String> f : remote) {
                        String id = f.getOrDefault("id", "");
                        if (!id.isBlank()) {
                            seenIds.add(id);
                        }
                        seenTitleAssets.add(titleAssetKey(f));
                    }
                    for (Map<String, String> existing : findings) {
                        String id = existing.getOrDefault("id", "");
                        if (isLocalFindingId(id)) {
                            String key = titleAssetKey(existing);
                            if (!seenIds.contains(id) && seenTitleAssets.add(key)) {
                                seenIds.add(id);
                                merged.add(existing);
                            }
                        }
                    }
                    findings = merged;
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
     * Appends one or more findings to the table (safe to call from any thread),
     * deduplicating by {@code id} or {@code title|affected_asset} and re-applying
     * active filters and sorting.
     */
    public void addFindings(List<Map<String, String>> newFindings) {
        if (newFindings == null || newFindings.isEmpty()) {
            return;
        }
        SwingUtilities.invokeLater(() -> {
            Set<String> existingIds = new HashSet<>();
            Set<String> existingTitleAssets = new HashSet<>();
            for (Map<String, String> existing : findings) {
                String id = existing.getOrDefault("id", "");
                if (!id.isBlank()) {
                    existingIds.add(id);
                }
                existingTitleAssets.add(titleAssetKey(existing));
            }

            List<Map<String, String>> updated = new ArrayList<>(findings);
            boolean addedAny = false;
            for (Map<String, String> f : newFindings) {
                if (f == null) {
                    continue;
                }
                String id = f.getOrDefault("id", "");
                String titleAsset = titleAssetKey(f);
                if ((!id.isBlank() && existingIds.contains(id)) || existingTitleAssets.contains(titleAsset)) {
                    continue;
                }
                if (!id.isBlank()) {
                    existingIds.add(id);
                }
                existingTitleAssets.add(titleAsset);
                updated.add(f);
                tableModel.addRow(rowForFinding(f));
                addedAny = true;
            }
            if (addedAny) {
                findings = updated;
                applyFilters();
                rowSorter.sort();
            } else {
                updateCountLabel();
            }
        });
    }

    private static boolean isLocalFindingId(String id) {
        return id != null && (id.startsWith("BURP-") || id.startsWith("LORY-AI-") || id.startsWith("P-"));
    }

    private static String titleAssetKey(Map<String, String> f) {
        return f.getOrDefault("title", "").trim().toLowerCase(Locale.ROOT)
                + "|"
                + f.getOrDefault("affected_asset", "").trim().toLowerCase(Locale.ROOT);
    }

    /**
     * Converts a finding map to a Burp {@link AuditIssue} and adds it to {@code api.siteMap()}.
     */
    public static AuditIssue toAuditIssue(Map<String, String> finding, HttpRequestResponse... evidence) {
        String title = finding.getOrDefault("title", "Lorikeet Finding");
        String asset = finding.getOrDefault("affected_asset", "");
        AuditIssueSeverity severity = mapSeverity(finding.getOrDefault("severity", ""));
        AuditIssueConfidence confidence = mapConfidence(finding.getOrDefault("confidence", ""), finding);
        String detail = "<p>" + escapeHtml(finding.getOrDefault("description", title)) + "</p><!-- lorikeet-extension -->";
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
                confidence,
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
            if (LorikeetAPI.isStaticOrBinaryAsset(url, item.response())) {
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
                            if ("low".equalsIgnoreCase(f.getOrDefault("confidence", "").trim())) {
                                continue;
                            }
                            discovered.add(f);
                            if (!f.getOrDefault("affected_asset", "").isBlank()) {
                                LorikeetAPI.addAuditIssueIfAbsent(api, toAuditIssue(f, reqRes));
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

        popupPushTalonItem = new JMenuItem("Create Finding in Talon");
        popupPushTalonItem.addActionListener(e -> pushSelectedToTalon());
        popup.add(popupPushTalonItem);

        JMenuItem repeaterItem = new JMenuItem("Send to Repeater");
        repeaterItem.addActionListener(e -> sendToRepeater());
        popup.add(repeaterItem);

        popupRetestItem = new JMenuItem("Request Retest");
        popupRetestItem.addActionListener(e -> requestRetestForSelected());
        popup.add(popupRetestItem);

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
        ProjectChoice selectedProject = (ProjectChoice) projectCombo.getSelectedItem();
        String selectedProjectId = selectedProject != null ? selectedProject.id().trim() : "";
        boolean filterProject = !selectedProjectId.isEmpty();

        RowFilter<DefaultTableModel, Integer> filter = new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends DefaultTableModel, ? extends Integer> entry) {
                if (filterProject) {
                    int modelIdx = entry.getIdentifier();
                    if (modelIdx >= 0 && modelIdx < findings.size()) {
                        Map<String, String> row = findings.get(modelIdx);
                        String rowProjectId = row.getOrDefault("project_id", "").trim();
                        if (!rowProjectId.isEmpty() && !selectedProjectId.equals(rowProjectId)) {
                            return false;
                        }
                    }
                }
                if (sev != null && !"All".equalsIgnoreCase(sev)) {
                    String rowSev = entry.getStringValue(2);
                    if (!sev.equalsIgnoreCase(rowSev)) {
                        return false;
                    }
                }
                if (status != null && !"All".equalsIgnoreCase(status)) {
                    String rowStatus = entry.getStringValue(3);
                    String normFilter = status.trim().replace(' ', '_');
                    String normRow = rowStatus != null ? rowStatus.trim().replace(' ', '_') : "";
                    if (!normFilter.equalsIgnoreCase(normRow)) {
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
            detailArea.setText(EMPTY_DETAIL_TEXT);
            detailArea.setCaretPosition(0);
            return;
        }
        int modelRow = findingsTable.convertRowIndexToModel(viewRow);
        if (modelRow < 0 || modelRow >= findings.size()) {
            return;
        }

        Map<String, String> summary = findings.get(modelRow);
        String idStr = summary.getOrDefault("id", "");
        String ref = summary.getOrDefault("ref", "");
        if (idStr.startsWith("BURP-") || idStr.startsWith("P-") || idStr.startsWith("LORY-AI-")) {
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
        String description = f.getOrDefault("description", "");
        if (!description.isBlank()) {
            sb.append("\n--- Description ---\n").append(description).append("\n");
        }
        String attackScenario = f.getOrDefault("attack_scenario", "");
        if (!attackScenario.isBlank()) {
            sb.append("\n--- Attack Scenario ---\n").append(attackScenario).append("\n");
        }
        String evidence = f.getOrDefault("evidence", "");
        if (!evidence.isBlank()) {
            sb.append("\n--- Evidence ---\n").append(evidence).append("\n");
        }
        String remediation = f.getOrDefault("remediation", "");
        if (!remediation.isBlank()) {
            sb.append("\n--- Remediation ---\n").append(remediation).append("\n");
        }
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
            boolean nonDefaultPort = (hp.https() && hp.port() != 443) || (!hp.https() && hp.port() != 80);
            String hostHeader = nonDefaultPort ? hp.host() + ":" + hp.port() : hp.host();
            String rawRequest = "GET " + path + " HTTP/1.1\r\nHost: " + hostHeader + "\r\n\r\n";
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
     * Pulls available projects/engagements from Talon and opens the Create Finding dialog
     * (pre-filled from selected Burp/AI rows, or blank when none are selected).
     */
    private void pushSelectedToTalon() {
        List<Map<String, String>> selectedList = new ArrayList<>();
        for (int viewRow : findingsTable.getSelectedRows()) {
            int modelRow = findingsTable.convertRowIndexToModel(viewRow);
            if (modelRow >= 0 && modelRow < findings.size()) {
                selectedList.add(findings.get(modelRow));
            }
        }

        pushTalonButton.setEnabled(false);
        detailPushTalonButton.setEnabled(false);
        countLabel.setText("Loading projects...");

        new SwingWorker<TargetLists, Void>() {
            @Override
            protected TargetLists doInBackground() {
                return fetchTargetLists(lorikeetApi, api);
            }

            @Override
            protected void done() {
                pushTalonButton.setEnabled(true);
                detailPushTalonButton.setEnabled(true);
                updateCountLabel();

                TargetLists targets = new TargetLists(List.of(), List.of());
                try {
                    targets = get();
                } catch (Exception ignored) {
                }

                if (selectedList.isEmpty()) {
                    pushSingleToTalon(Map.of(), targets.projects(), targets.engagements());
                } else if (selectedList.size() == 1) {
                    pushSingleToTalon(selectedList.get(0), targets.projects(), targets.engagements());
                } else {
                    pushBulkToTalon(selectedList, targets.projects(), targets.engagements());
                }
            }
        }.execute();
    }

    public record TargetLists(List<Map<String, String>> projects, List<Map<String, String>> engagements) {
    }

    public static TargetLists fetchTargetLists(LorikeetAPI lorikeetApi, MontoyaApi api) {
        List<Map<String, String>> projects = List.of();
        try {
            projects = lorikeetApi.getProjects(50);
        } catch (Exception ex) {
            api.logging().logToOutput("Could not pull projects list (falling back): " + ex.getMessage());
        }
        List<Map<String, String>> engagements = List.of();
        try {
            engagements = lorikeetApi.getEngagements(50);
        } catch (Exception ex) {
            api.logging().logToOutput("Could not pull engagements list (falling back to manual ID): " + ex.getMessage());
        }
        return new TargetLists(projects, engagements);
    }

    private static String formatProjectLabel(Map<String, String> project) {
        String id = project.getOrDefault("id", "").trim();
        String name = project.getOrDefault("project_name", "").trim();
        String sow = project.getOrDefault("sow", "").trim();
        String status = project.getOrDefault("status", "").trim();
        StringBuilder label = new StringBuilder();
        label.append(name.isEmpty() ? "Project #" + id : name);
        if (!sow.isEmpty()) {
            String formattedSow = sow.startsWith("#") ? sow : (sow.matches("\\d+") ? "#" + sow : sow);
            label.append(" (").append(formattedSow).append(")");
        } else if (!id.isEmpty()) {
            label.append(" (#").append(id).append(")");
        }
        if (!status.isEmpty()) {
            label.append(" [").append(status).append("]");
        }
        return label.toString();
    }

    public record ProjectChoice(String id, String label, String kind) {
        public ProjectChoice(String id, String label) {
            this(id, label, "");
        }

        @Override
        public String toString() {
            return label;
        }
    }

    public static JComboBox<ProjectChoice> buildProjectCombo(
            LorikeetAPI lorikeetApi,
            List<Map<String, String>> engagements,
            JTextField customIdField) {
        return buildProjectCombo(lorikeetApi, List.of(), engagements, customIdField);
    }

    public static JComboBox<ProjectChoice> buildProjectCombo(
            LorikeetAPI lorikeetApi,
            List<Map<String, String>> projects,
            List<Map<String, String>> engagements,
            JTextField customIdField) {
        DefaultComboBoxModel<ProjectChoice> model = new DefaultComboBoxModel<>();
        model.addElement(new ProjectChoice("", "(Workspace / No specific project)", ""));
        String savedId = lorikeetApi.getSavedEngagementId();
        ProjectChoice toSelect = null;

        for (Map<String, String> project : projects) {
            String id = project.getOrDefault("id", "").trim();
            if (id.isEmpty()) {
                continue;
            }
            String label = "[Project] " + formatProjectLabel(project);
            ProjectChoice choice = new ProjectChoice(id, label, "project");
            model.addElement(choice);
            if (toSelect == null && id.equals(savedId)) {
                toSelect = choice;
            }
        }

        for (Map<String, String> eng : engagements) {
            String id = eng.getOrDefault("id", "").trim();
            if (id.isEmpty()) {
                continue;
            }
            String asset = eng.getOrDefault("target_asset", "");
            String status = eng.getOrDefault("status", "");
            String label = "[Lory] #" + id + (asset.isEmpty() ? "" : " - " + asset) + (status.isEmpty() ? "" : " [" + status + "]");
            ProjectChoice choice = new ProjectChoice(id, label, "engagement");
            model.addElement(choice);
            if (toSelect == null && id.equals(savedId)) {
                toSelect = choice;
            }
        }
        ProjectChoice customChoice = new ProjectChoice("__custom__", "Custom ID...", "custom");
        model.addElement(customChoice);

        JComboBox<ProjectChoice> combo = new JComboBox<>(model);
        if (toSelect != null) {
            combo.setSelectedItem(toSelect);
            customIdField.setEnabled(false);
        } else if (!savedId.isEmpty()) {
            combo.setSelectedItem(customChoice);
            customIdField.setText(savedId);
            customIdField.setEnabled(true);
        } else {
            customIdField.setEnabled(false);
        }
        combo.addActionListener(e -> {
            ProjectChoice sel = (ProjectChoice) combo.getSelectedItem();
            boolean isCustom = sel != null && "__custom__".equals(sel.id());
            customIdField.setEnabled(isCustom);
        });
        return combo;
    }

    public static String resolveProjectId(JComboBox<ProjectChoice> combo, JTextField customIdField) {
        ProjectChoice sel = (ProjectChoice) combo.getSelectedItem();
        if (sel == null) {
            return "";
        }
        if ("__custom__".equals(sel.id())) {
            return customIdField.getText().trim();
        }
        return sel.id();
    }

    public static String applyProjectTarget(
            JComboBox<ProjectChoice> combo,
            JTextField customIdField,
            Map<String, String> payload) {
        ProjectChoice sel = (ProjectChoice) combo.getSelectedItem();
        if (sel == null) {
            return "";
        }
        if ("__custom__".equals(sel.id())) {
            String customId = customIdField.getText().trim();
            if (!customId.isEmpty()) {
                payload.put("engagement_id", customId);
            }
            return customId;
        }
        if (sel.id().isBlank()) {
            return "";
        }
        String key = "project".equals(sel.kind()) ? "project_id" : "engagement_id";
        payload.put(key, sel.id());
        return sel.id();
    }

    private void pushSingleToTalon(
            Map<String, String> selected,
            List<Map<String, String>> projects,
            List<Map<String, String>> engagements) {
        JTextField customEngField = new JTextField("", 14);
        JComboBox<ProjectChoice> targetCombo = buildProjectCombo(lorikeetApi, projects, engagements, customEngField);
        JTextField titleField = new JTextField(selected.getOrDefault("title", ""), 32);
        JComboBox<String> sevCombo = new JComboBox<>(new String[]{"critical", "high", "medium", "low", "info"});
        String existingSev = selected.getOrDefault("severity", "medium").toLowerCase(Locale.ROOT);
        sevCombo.setSelectedItem(existingSev);
        JTextField assetField = new JTextField(selected.getOrDefault("affected_asset", ""), 32);
        JTextField categoryField = new JTextField(selected.getOrDefault("category", ""), 20);
        JTextField cweField = new JTextField(selected.getOrDefault("cwe_id", ""), 14);
        JTextArea descArea = new JTextArea(selected.getOrDefault("description", ""), 4, 34);
        descArea.setLineWrap(true);
        descArea.setWrapStyleWord(true);
        JTextArea remArea = new JTextArea(selected.getOrDefault("remediation", ""), 3, 34);
        remArea.setLineWrap(true);
        remArea.setWrapStyleWord(true);
        String defaultEvidence = selected.getOrDefault("evidence", "");
        JTextArea evArea = new JTextArea(defaultEvidence, 4, 34);
        evArea.setLineWrap(true);
        evArea.setWrapStyleWord(true);

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(4, 4, 4, 4);
        g.anchor = GridBagConstraints.WEST;
        g.fill = GridBagConstraints.HORIZONTAL;

        int r = 0;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Project / Engagement:"), g);
        g.gridx = 1; form.add(targetCombo, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Custom ID (if selected):"), g);
        g.gridx = 1; form.add(customEngField, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Title:"), g);
        g.gridx = 1; form.add(titleField, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Severity:"), g);
        g.gridx = 1; form.add(sevCombo, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Affected Asset:"), g);
        g.gridx = 1; form.add(assetField, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("Category (optional):"), g);
        g.gridx = 1; form.add(categoryField, g); r++;
        g.gridx = 0; g.gridy = r; form.add(new JLabel("CWE ID (optional):"), g);
        g.gridx = 1; form.add(cweField, g); r++;
        g.gridx = 0; g.gridy = r; g.anchor = GridBagConstraints.NORTHWEST; form.add(new JLabel("Description:"), g);
        g.gridx = 1; form.add(new JScrollPane(descArea), g); r++;
        g.gridx = 0; g.gridy = r; g.anchor = GridBagConstraints.NORTHWEST; form.add(new JLabel("Remediation:"), g);
        g.gridx = 1; form.add(new JScrollPane(remArea), g); r++;
        g.gridx = 0; g.gridy = r; g.anchor = GridBagConstraints.NORTHWEST; form.add(new JLabel("Evidence:"), g);
        g.gridx = 1; form.add(new JScrollPane(evArea), g);

        int confirm = JOptionPane.showConfirmDialog(panel, form, "Push to Talon",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (confirm != JOptionPane.OK_OPTION) {
            return;
        }

        String title = titleField.getText().trim();
        String asset = assetField.getText().trim();
        if (title.isEmpty() || asset.isEmpty()) {
            JOptionPane.showMessageDialog(panel, "Title and Affected Asset are required.",
                    "Push to Talon", JOptionPane.WARNING_MESSAGE);
            return;
        }

        Map<String, String> payload = new LinkedHashMap<>();
        String targetId = applyProjectTarget(targetCombo, customEngField, payload);
        lorikeetApi.saveEngagementId(targetId);

        payload.put("title", title);
        payload.put("severity", (String) sevCombo.getSelectedItem());
        payload.put("affected_asset", asset);
        payload.put("description", descArea.getText().trim().isEmpty() ? title : descArea.getText().trim());
        String evidence = evArea.getText().trim();
        payload.put("evidence", evidence.isEmpty() ? "Observed in Burp Suite: " + asset : evidence);
        if (!remArea.getText().trim().isEmpty()) {
            payload.put("remediation", remArea.getText().trim());
        }
        if (!categoryField.getText().trim().isEmpty()) {
            payload.put("category", categoryField.getText().trim());
        }
        if (!cweField.getText().trim().isEmpty()) {
            payload.put("cwe_id", cweField.getText().trim());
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
                    JOptionPane.showMessageDialog(panel, summary.trim(), "Create Finding", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    String err = rootCauseMessage(ex);
                    api.logging().logToError("Create finding failed: " + err);
                    JOptionPane.showMessageDialog(panel, "Failed to create finding: " + err,
                            "Create Finding Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private void pushBulkToTalon(
            List<Map<String, String>> selectedList,
            List<Map<String, String>> projects,
            List<Map<String, String>> engagements) {
        JTextField customEngField = new JTextField("", 14);
        JComboBox<ProjectChoice> targetCombo = buildProjectCombo(lorikeetApi, projects, engagements, customEngField);
        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(4, 4, 4, 4);
        g.anchor = GridBagConstraints.WEST;
        g.fill = GridBagConstraints.HORIZONTAL;

        g.gridx = 0; g.gridy = 0; g.gridwidth = 2;
        form.add(new JLabel("Create " + selectedList.size() + " selected findings in Talon."), g);
        g.gridy = 1; g.gridwidth = 1;
        form.add(new JLabel("Project / Engagement:"), g);
        g.gridx = 1;
        form.add(targetCombo, g);
        g.gridx = 0; g.gridy = 2;
        form.add(new JLabel("Custom ID (if selected):"), g);
        g.gridx = 1;
        form.add(customEngField, g);

        int confirm = JOptionPane.showConfirmDialog(panel, form,
                "Create " + selectedList.size() + " Findings in Talon",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (confirm != JOptionPane.OK_OPTION) {
            return;
        }

        Map<String, String> targetSelection = new LinkedHashMap<>();
        String targetId = applyProjectTarget(targetCombo, customEngField, targetSelection);
        lorikeetApi.saveEngagementId(targetId);

        pushTalonButton.setEnabled(false);
        detailPushTalonButton.setEnabled(false);
        countLabel.setText("Pushing " + selectedList.size() + "...");

        new SwingWorker<PushSummary, Void>() {
            @Override
            protected PushSummary doInBackground() {
                int created = 0;
                int duplicates = 0;
                int errors = 0;
                for (Map<String, String> item : selectedList) {
                    String title = item.getOrDefault("title", "").trim();
                    String asset = item.getOrDefault("affected_asset", "").trim();
                    if (title.isEmpty() || asset.isEmpty()) {
                        errors++;
                        continue;
                    }
                    Map<String, String> payload = new LinkedHashMap<>(targetSelection);
                    payload.put("title", title);
                    String sev = item.getOrDefault("severity", "medium").toLowerCase(Locale.ROOT);
                    payload.put("severity", sev.isBlank() ? "medium" : sev);
                    payload.put("affected_asset", asset);
                    String desc = item.getOrDefault("description", "").trim();
                    payload.put("description", desc.isEmpty() ? title : desc);
                    payload.put("evidence", item.getOrDefault("evidence", "Observed in Burp Suite: " + asset));
                    if (!item.getOrDefault("remediation", "").isBlank()) {
                        payload.put("remediation", item.get("remediation"));
                    }
                    if (!item.getOrDefault("category", "").isBlank()) {
                        payload.put("category", item.get("category"));
                    }
                    if (!item.getOrDefault("cwe_id", "").isBlank()) {
                        payload.put("cwe_id", item.get("cwe_id"));
                    }
                    try {
                        Map<String, String> res = lorikeetApi.pushFinding(payload);
                        String createdFlag = res.getOrDefault("created", "");
                        String state = res.getOrDefault("review_state", "");
                        String msg = res.getOrDefault("message", "").toLowerCase(Locale.ROOT);
                        if ("false".equalsIgnoreCase(createdFlag)
                                || "duplicate".equalsIgnoreCase(state)
                                || msg.contains("duplicate")) {
                            duplicates++;
                        } else {
                            created++;
                        }
                    } catch (Exception ex) {
                        errors++;
                        api.logging().logToError("Bulk push failed for \"" + title + "\": " + ex.getMessage());
                    }
                }
                return new PushSummary(created, duplicates, errors);
            }

            @Override
            protected void done() {
                pushTalonButton.setEnabled(true);
                detailPushTalonButton.setEnabled(true);
                updateCountLabel();
                try {
                    PushSummary summary = get();
                    JOptionPane.showMessageDialog(panel,
                            "Create Finding complete:\nCreated: " + summary.created()
                                    + "\nDuplicates: " + summary.duplicates()
                                    + "\nErrors: " + summary.errors(),
                            "Create Finding", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    String err = rootCauseMessage(ex);
                    api.logging().logToError("Bulk create finding failed: " + err);
                    JOptionPane.showMessageDialog(panel, "Failed to create findings: " + err,
                            "Create Finding Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private record PushSummary(int created, int duplicates, int errors) {
    }

    /**
     * Requests a retest for the selected Lorikeet finding via {@code retest.request}.
     */
    private void requestRetestForSelected() {
        Map<String, String> selected = getSelectedFinding();
        if (selected == null) {
            return;
        }

        String ref = selected.getOrDefault("ref", "");
        String idStr = !ref.isBlank() ? ref : selected.getOrDefault("id", "");
        if (idStr.isBlank() || isLocalFindingId(idStr)) {
            JOptionPane.showMessageDialog(panel,
                    "Retest requests are only supported for synced Lorikeet findings.",
                    "Request Retest", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String note = JOptionPane.showInputDialog(panel,
                "Optional note for the pentester (Finding " + idStr + "):",
                "Request Retest", JOptionPane.QUESTION_MESSAGE);
        if (note == null) {
            return; // user cancelled
        }

        new SwingWorker<Map<String, String>, Void>() {
            @Override
            protected Map<String, String> doInBackground() {
                return lorikeetApi.requestRetest(idStr, note.trim());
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
     * Imports one or more selected findings into Burp's SiteMap as {@link AuditIssue} entries.
     */
    private void importSelectedToSiteMap() {
        List<Map<String, String>> selectedList = getSelectedFindings();
        if (selectedList.isEmpty()) {
            return;
        }

        int imported = 0;
        int skipped = 0;
        String lastTitle = "Lorikeet Finding";
        for (Map<String, String> selected : selectedList) {
            String asset = selected.getOrDefault("affected_asset", "");
            if (asset.isBlank()) {
                skipped++;
                continue;
            }
            lastTitle = selected.getOrDefault("title", "Lorikeet Finding");
            LorikeetAPI.addAuditIssueIfAbsent(api, toAuditIssue(selected));
            imported++;
        }

        if (selectedList.size() == 1 && skipped == 1) {
            JOptionPane.showMessageDialog(panel, "This finding has no affected asset URL to attach to SiteMap.",
                    "Import to SiteMap", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String msg = selectedList.size() == 1
                ? "Imported \"" + lastTitle + "\" to Burp SiteMap."
                : "Imported " + imported + " finding(s) to Burp SiteMap."
                        + (skipped > 0 ? "\nSkipped " + skipped + " finding(s) without an affected asset URL." : "");
        JOptionPane.showMessageDialog(panel, msg, "Import to SiteMap", JOptionPane.INFORMATION_MESSAGE);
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

    private List<Map<String, String>> getSelectedFindings() {
        int[] viewRows = findingsTable.getSelectedRows();
        if (viewRows == null || viewRows.length == 0) {
            JOptionPane.showMessageDialog(panel, "Select one or more findings first.",
                    "No Selection", JOptionPane.WARNING_MESSAGE);
            return Collections.emptyList();
        }
        List<Map<String, String>> selected = new ArrayList<>(viewRows.length);
        for (int viewRow : viewRows) {
            int modelRow = findingsTable.convertRowIndexToModel(viewRow);
            if (modelRow >= 0 && modelRow < findings.size()) {
                selected.add(findings.get(modelRow));
            }
        }
        return selected;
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

    private static AuditIssueConfidence mapConfidence(String confidence, Map<String, String> finding) {
        if (confidence != null && !confidence.isBlank()) {
            return switch (confidence.trim().toLowerCase(Locale.ROOT)) {
                case "high", "certain" -> AuditIssueConfidence.CERTAIN;
                case "medium", "firm" -> AuditIssueConfidence.FIRM;
                case "low", "tentative" -> AuditIssueConfidence.TENTATIVE;
                default -> AuditIssueConfidence.TENTATIVE;
            };
        }
        String status = finding != null ? finding.getOrDefault("status", "").trim().toLowerCase(Locale.ROOT) : "";
        String id = finding != null ? finding.getOrDefault("id", "").trim() : "";
        String store = finding != null ? finding.getOrDefault("store", "").trim() : "";
        boolean isAi = "ai_scan".equals(status) || id.startsWith("LORY-AI-");
        boolean isConfirmedTalon = !isAi && (!store.isBlank() || (!id.isBlank() && !id.startsWith("BURP-") && !id.startsWith("P-")));
        if (isConfirmedTalon && !"pending_review".equals(status)) {
            return AuditIssueConfidence.FIRM;
        }
        return AuditIssueConfidence.TENTATIVE;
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
