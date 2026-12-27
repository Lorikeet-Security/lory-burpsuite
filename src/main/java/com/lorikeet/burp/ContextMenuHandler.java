package com.lorikeet.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import com.lorikeet.burp.ui.FindingsPanel;
import com.lorikeet.burp.ui.LorikeetTab;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Provides right-click context menu items in Proxy, Repeater, Target,
 * and Intruder tabs for interacting with the Lorikeet platform.
 */
public class ContextMenuHandler implements ContextMenuItemsProvider {

    private final MontoyaApi api;
    private final LorikeetAPI lorikeetApi;
    private final LorikeetTab tab;
    private final FindingsPanel findingsPanel;

    /**
     * @param api         Montoya API reference
     * @param lorikeetApi Lorikeet API client
     * @param tab         main extension tab (for refreshing findings)
     */
    public ContextMenuHandler(MontoyaApi api, LorikeetAPI lorikeetApi, LorikeetTab tab) {
        this(api, lorikeetApi, tab, tab != null ? tab.getFindingsPanel() : null);
    }

    /**
     * @param api           Montoya API reference
     * @param lorikeetApi   Lorikeet API client
     * @param tab           main extension tab
     * @param findingsPanel findings panel to receive AI scan results (may be null)
     */
    public ContextMenuHandler(MontoyaApi api, LorikeetAPI lorikeetApi, LorikeetTab tab, FindingsPanel findingsPanel) {
        this.api = api;
        this.lorikeetApi = lorikeetApi;
        this.tab = tab;
        this.findingsPanel = findingsPanel;
    }

    /**
     * Called by Burp whenever a context menu is about to be shown.
     *
     * @param event the context menu event
     * @return list of menu items to add, or empty list
     */
    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<Component> items = new ArrayList<>();

        List<HttpRequestResponse> selectedMessages = event.messageEditorRequestResponse().isPresent()
                ? List.of(event.messageEditorRequestResponse().get().requestResponse())
                : event.selectedRequestResponses();

        if (selectedMessages.isEmpty()) {
            return items;
        }

        // -- Check Lorikeet Scope --
        JMenuItem scopeItem = new JMenuItem("Check Lorikeet Scope");
        scopeItem.addActionListener(e -> {
            HttpRequest request = selectedMessages.get(0).request();
            if (request == null) {
                JOptionPane.showMessageDialog(suiteFrame(), "Selected item has no HTTP request.",
                        "Lorikeet Scope Check", JOptionPane.WARNING_MESSAGE);
                return;
            }
            try {
                checkScope(LorikeetAPI.parseHostPort(request.url()).host());
            } catch (LorikeetAPI.LorikeetApiException ex) {
                JOptionPane.showMessageDialog(suiteFrame(), "Invalid URL: " + ex.getMessage(),
                        "Lorikeet Scope Check", JOptionPane.ERROR_MESSAGE);
            }
        });
        items.add(scopeItem);

        // -- Create Finding in Talon (Consultant / Admin tokens with findings:write only) --
        if (lorikeetApi.isConsultantMode()) {
            JMenuItem reportItem = new JMenuItem("Create Finding in Talon");
            reportItem.addActionListener(e -> {
                HttpRequestResponse reqRes = selectedMessages.get(0);
                if (reqRes.request() == null) {
                    JOptionPane.showMessageDialog(suiteFrame(), "Selected item has no HTTP request.",
                            "Create Finding in Talon", JOptionPane.WARNING_MESSAGE);
                    return;
                }
                openCreateFindingDialog(reqRes);
            });
            items.add(reportItem);
        }

        // -- Scan with Lory AI --
        JMenuItem scanItem = new JMenuItem("Scan with Lory AI");
        scanItem.addActionListener(e -> {
            HttpRequestResponse reqRes = selectedMessages.get(0);
            if (reqRes.request() == null) {
                JOptionPane.showMessageDialog(suiteFrame(), "Selected item has no HTTP request.",
                        "Scan with Lory AI", JOptionPane.WARNING_MESSAGE);
                return;
            }
            scanWithLoryAi(reqRes);
        });
        items.add(scanItem);

        // -- Search Lorikeet KB --
        JMenuItem kbItem = new JMenuItem("Search Lorikeet Knowledge Base");
        kbItem.addActionListener(e -> {
            HttpRequest request = selectedMessages.get(0).request();
            if (request == null) {
                JOptionPane.showMessageDialog(suiteFrame(), "Selected item has no HTTP request.",
                        "Search Lorikeet Knowledge Base", JOptionPane.WARNING_MESSAGE);
                return;
            }
            searchKnowledgeBase(request.pathWithoutQuery());
        });
        items.add(kbItem);

        return items;
    }

    /**
     * Checks whether the given host is within the company's authorised
     * testing scope and shows the verdict.
     */
    private void checkScope(String host) {
        new SwingWorker<Map<String, String>, Void>() {
            @Override
            protected Map<String, String> doInBackground() {
                return lorikeetApi.checkScope(host);
            }

            @Override
            protected void done() {
                try {
                    Map<String, String> result = get();
                    String verdict = result.getOrDefault("verdict", "unknown");
                    String matchCount = result.getOrDefault("match_count", "0");
                    JOptionPane.showMessageDialog(suiteFrame(),
                            host + " is " + verdict.replace('_', ' ') + "\n(" + matchCount + " matching scope rule(s))",
                            "Lorikeet Scope Check", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    String message = rootCauseMessage(ex);
                    api.logging().logToError("Scope check error: " + message);
                    JOptionPane.showMessageDialog(suiteFrame(), "Scope check failed: " + message,
                            "Lorikeet Scope Check", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /**
     * Fetches engagements in the background and then opens the Create Finding dialog.
     */
    private void openCreateFindingDialog(HttpRequestResponse reqRes) {
        new SwingWorker<List<Map<String, String>>, Void>() {
            @Override
            protected List<Map<String, String>> doInBackground() {
                try {
                    return lorikeetApi.getEngagements(50);
                } catch (Exception ex) {
                    api.logging().logToOutput("Could not pull engagements list (falling back to manual ID): " + ex.getMessage());
                    return List.of();
                }
            }

            @Override
            protected void done() {
                List<Map<String, String>> engagements = List.of();
                try {
                    engagements = get();
                } catch (Exception ignored) {
                }
                reportFinding(reqRes, engagements);
            }
        }.execute();
    }

    /**
     * Opens a dialog to compose a finding from the selected request/response,
     * then pushes it to the Lorikeet platform. The server scope-checks the
     * affected asset and will reject out-of-scope targets.
     */
    private void reportFinding(HttpRequestResponse reqRes, List<Map<String, String>> engagements) {
        HttpRequest request = reqRes.request();
        String url = request.url();

        JTextField customEngField = new JTextField("", 14);
        JComboBox<FindingsPanel.ProjectChoice> projectCombo =
                FindingsPanel.buildProjectCombo(lorikeetApi, engagements, customEngField);
        JTextField assetField = new JTextField(truncateUrl(url, 255), 30);
        assetField.setToolTipText(truncateUrl(url, 255));
        JTextField titleField = new JTextField("", 30);
        JComboBox<String> severityBox = new JComboBox<>(new String[]{"Critical", "High", "Medium", "Low", "Info"});
        severityBox.setSelectedItem("Medium");
        JTextField cweField = new JTextField("", 10);
        JTextArea descArea = new JTextArea(5, 30);
        descArea.setLineWrap(true);
        descArea.setWrapStyleWord(true);

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.anchor = GridBagConstraints.NORTHWEST;

        int row = 0;
        gbc.gridx = 0; gbc.gridy = row;
        form.add(new JLabel("Project / Engagement:"), gbc);
        gbc.gridx = 1; gbc.fill = GridBagConstraints.HORIZONTAL; gbc.weightx = 1;
        form.add(projectCombo, gbc);
        row++;

        gbc.gridx = 0; gbc.gridy = row; gbc.fill = GridBagConstraints.NONE; gbc.weightx = 0;
        form.add(new JLabel("Custom ID (if selected):"), gbc);
        gbc.gridx = 1; gbc.fill = GridBagConstraints.HORIZONTAL; gbc.weightx = 1;
        form.add(customEngField, gbc);
        row++;

        gbc.gridx = 0; gbc.gridy = row; gbc.fill = GridBagConstraints.NONE; gbc.weightx = 0;
        form.add(new JLabel("Affected Asset:"), gbc);
        gbc.gridx = 1; gbc.fill = GridBagConstraints.HORIZONTAL; gbc.weightx = 1;
        form.add(assetField, gbc);
        row++;

        gbc.gridx = 0; gbc.gridy = row; gbc.fill = GridBagConstraints.NONE; gbc.weightx = 0;
        form.add(new JLabel("Title:"), gbc);
        gbc.gridx = 1; gbc.fill = GridBagConstraints.HORIZONTAL; gbc.weightx = 1;
        form.add(titleField, gbc);
        row++;

        gbc.gridx = 0; gbc.gridy = row; gbc.fill = GridBagConstraints.NONE; gbc.weightx = 0;
        form.add(new JLabel("Severity:"), gbc);
        gbc.gridx = 1;
        form.add(severityBox, gbc);
        row++;

        gbc.gridx = 0; gbc.gridy = row;
        form.add(new JLabel("CWE ID:"), gbc);
        gbc.gridx = 1;
        form.add(cweField, gbc);
        row++;

        gbc.gridx = 0; gbc.gridy = row;
        form.add(new JLabel("Description:"), gbc);
        gbc.gridx = 1; gbc.fill = GridBagConstraints.BOTH; gbc.weighty = 1;
        form.add(new JScrollPane(descArea), gbc);

        int result = JOptionPane.showConfirmDialog(suiteFrame(), form,
                "Create Finding in Talon", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (result != JOptionPane.OK_OPTION) return;

        String asset = assetField.getText().trim();
        if (titleField.getText().isBlank() || asset.isEmpty()) {
            JOptionPane.showMessageDialog(suiteFrame(), "Title and Affected Asset are required.", "Validation", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String engagementId = FindingsPanel.resolveProjectId(projectCombo, customEngField);
        lorikeetApi.saveEngagementId(engagementId);

        Map<String, String> finding = new LinkedHashMap<>();
        finding.put("title", titleField.getText().trim());
        finding.put("severity", ((String) severityBox.getSelectedItem()).toLowerCase());
        finding.put("description", descArea.getText().trim());
        finding.put("affected_asset", asset);
        finding.put("cwe_id", cweField.getText().trim());
        if (!engagementId.isEmpty()) {
            finding.put("engagement_id", engagementId);
        }

        // Include the raw request as evidence
        String evidence = request.toString();
        if (reqRes.response() != null) {
            String responseSnippet = reqRes.response().toString();
            if (responseSnippet.length() > 2000) {
                responseSnippet = responseSnippet.substring(0, 2000) + "\n... (truncated)";
            }
            evidence += "\n\n--- Response ---\n" + responseSnippet;
        }
        finding.put("evidence", evidence);

        new SwingWorker<Map<String, String>, Void>() {
            @Override
            protected Map<String, String> doInBackground() {
                return lorikeetApi.pushFinding(finding);
            }

            @Override
            protected void done() {
                try {
                    Map<String, String> resp = get();
                    String id = resp.getOrDefault("finding_id", "");
                    api.logging().logToOutput("Finding pushed: ID " + id);
                    JOptionPane.showMessageDialog(suiteFrame(),
                            "Finding created in Talon successfully (ID: " + id + "). It is held for human review before it reaches any client report.",
                            "Create Finding in Talon", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    String message = rootCauseMessage(ex);
                    api.logging().logToError("Create finding error: " + message);
                    JOptionPane.showMessageDialog(suiteFrame(), "Failed to create finding: " + message,
                            "Create Finding in Talon", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /**
     * Prompts for a query and searches the Lorikeet vulnerability knowledge
     * base, showing results in a scrollable dialog.
     */
    private void searchKnowledgeBase(String defaultQuery) {
        Object input = JOptionPane.showInputDialog(
                suiteFrame(),
                "Search the Lorikeet vulnerability knowledge base:",
                "Search Lorikeet Knowledge Base",
                JOptionPane.QUESTION_MESSAGE,
                null,
                null,
                defaultQuery != null ? defaultQuery : ""
        );
        if (input == null) return;
        String query = input.toString();
        if (query.isBlank()) return;
        final String q = query.trim();

        new SwingWorker<List<Map<String, String>>, Void>() {
            @Override
            protected List<Map<String, String>> doInBackground() {
                return lorikeetApi.searchKb(q, 15);
            }

            @Override
            protected void done() {
                try {
                    List<Map<String, String>> results = get();
                    if (results.isEmpty()) {
                        JOptionPane.showMessageDialog(suiteFrame(), "No knowledge base entries found for \"" + q + "\".",
                                "Lorikeet Knowledge Base", JOptionPane.INFORMATION_MESSAGE);
                        return;
                    }

                    StringBuilder sb = new StringBuilder();
                    for (Map<String, String> r : results) {
                        sb.append("[").append(r.getOrDefault("severity", "").toUpperCase()).append("] ")
                          .append(r.getOrDefault("title", "")).append("\n");
                        String cwe = r.getOrDefault("cwe_id", "");
                        String source = r.getOrDefault("source", "");
                        sb.append(source).append(cwe.isBlank() ? "" : " - " + cwe).append("\n");
                        sb.append(r.getOrDefault("snippet", "")).append("\n\n");
                    }

                    JTextArea textArea = new JTextArea(sb.toString());
                    textArea.setLineWrap(true);
                    textArea.setWrapStyleWord(true);
                    textArea.setEditable(false);
                    textArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
                    textArea.setBackground(new Color(20, 43, 73));
                    textArea.setForeground(new Color(213, 217, 216));
                    textArea.setCaretColor(Color.WHITE);
                    textArea.setCaretPosition(0);

                    JScrollPane scrollPane = new JScrollPane(textArea);
                    scrollPane.setPreferredSize(new Dimension(600, 400));

                    JOptionPane.showMessageDialog(suiteFrame(), scrollPane,
                            "Lorikeet Knowledge Base: " + q, JOptionPane.PLAIN_MESSAGE);
                } catch (Exception ex) {
                    String message = rootCauseMessage(ex);
                    api.logging().logToError("KB search error: " + message);
                    JOptionPane.showMessageDialog(suiteFrame(), "Knowledge base search failed: " + message,
                            "Lorikeet Knowledge Base", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /**
     * Formats the selected request/response (truncated to 48 KB), submits it to
     * {@code lory.scan}, adds any discovered findings to {@link FindingsPanel}
     * and Burp SiteMap, and shows a summary dialog.
     */
    private void scanWithLoryAi(HttpRequestResponse reqRes) {
        HttpRequest request = reqRes.request();
        String url = request.url();
        if (url == null || url.isBlank() || !api.scope().isInScope(url)) {
            JOptionPane.showMessageDialog(suiteFrame(),
                    "Target URL is not in Burp Suite Scope.\nAdd it to Target > Scope before scanning with Lory AI.",
                    "Scan with Lory AI", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (LorikeetAPI.isStaticOrBinaryAsset(url, reqRes.response())) {
            JOptionPane.showMessageDialog(suiteFrame(),
                    "Skipping static/binary or empty (204/304) response:\n" + truncateUrl(url, 80),
                    "Scan with Lory AI", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        String rawResponse = reqRes.response() != null ? reqRes.response().toString() : null;
        String traffic = LorikeetAPI.formatHttpTraffic(request.toString(), rawResponse);

        new SwingWorker<List<Map<String, String>>, Void>() {
            @Override
            protected List<Map<String, String>> doInBackground() {
                return lorikeetApi.scanWithLory(url, traffic);
            }

            @Override
            protected void done() {
                try {
                    List<Map<String, String>> found = get();
                    List<Map<String, String>> filtered = new ArrayList<>();
                    for (Map<String, String> f : found) {
                        if (!"low".equalsIgnoreCase(f.getOrDefault("confidence", "").trim())) {
                            filtered.add(f);
                        }
                    }

                    if (filtered.isEmpty()) {
                        JOptionPane.showMessageDialog(suiteFrame(),
                                "Lory AI scan completed for " + truncateUrl(url, 80) + ".\nNo vulnerabilities detected.",
                                "Scan with Lory AI", JOptionPane.INFORMATION_MESSAGE);
                        return;
                    }

                    if (findingsPanel != null) {
                        findingsPanel.addFindings(filtered);
                    }
                    for (Map<String, String> f : filtered) {
                        if (!f.getOrDefault("affected_asset", "").isBlank()) {
                            LorikeetAPI.addAuditIssueIfAbsent(api, FindingsPanel.toAuditIssue(f, reqRes));
                        }
                    }

                    StringBuilder summary = new StringBuilder();
                    summary.append("Lory AI found ").append(filtered.size())
                           .append(" issue(s) for ").append(truncateUrl(url, 80)).append(":\n\n");
                    for (Map<String, String> f : filtered) {
                        summary.append("• [").append(f.getOrDefault("severity", "info").toUpperCase())
                               .append("] ").append(f.getOrDefault("title", "Finding")).append("\n");
                    }
                    JOptionPane.showMessageDialog(suiteFrame(), summary.toString(),
                            "Scan with Lory AI", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    String message = rootCauseMessage(ex);
                    api.logging().logToError("Lory AI scan error: " + message);
                    JOptionPane.showMessageDialog(suiteFrame(), "Lory AI scan failed: " + message,
                            "Scan with Lory AI", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private Frame suiteFrame() {
        return api.userInterface().swingUtils().suiteFrame();
    }

    /** Truncates long URLs for compact dialog labels. */
    private static String truncateUrl(String url, int maxLen) {
        if (url == null || url.length() <= maxLen) {
            return url != null ? url : "";
        }
        return url.substring(0, maxLen - 3) + "...";
    }

    /** Unwraps a SwingWorker's ExecutionException to the underlying message. */
    private static String rootCauseMessage(Exception ex) {
        Throwable cause = ex.getCause();
        return (cause != null && cause.getMessage() != null) ? cause.getMessage() : ex.getMessage();
    }
}
