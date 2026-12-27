package com.lorikeet.burp.ui;

import burp.api.montoya.MontoyaApi;

import com.lorikeet.burp.LorikeetAPI;

import javax.swing.*;
import java.awt.*;

/**
 * Main UI tab registered in the Burp Suite tab bar.
 *
 * <p>Contains a {@link SettingsPanel} and a {@link FindingsPanel} arranged
 * in a vertical split pane. All API calls triggered from this tab run on
 * background threads via {@link SwingWorker}.</p>
 */
public class LorikeetTab {

    private final JPanel rootPanel;
    private final SettingsPanel settingsPanel;
    private final FindingsPanel findingsPanel;

    /**
     * Constructs the tab UI.
     *
     * @param api         Montoya API reference
     * @param lorikeetApi Lorikeet platform API client
     */
    public LorikeetTab(MontoyaApi api, LorikeetAPI lorikeetApi) {
        this.findingsPanel = new FindingsPanel(api, lorikeetApi);
        this.settingsPanel = new SettingsPanel(api, lorikeetApi, findingsPanel::refreshRoleUi);

        if (lorikeetApi.isConfigured()) {
            new SwingWorker<Void, Void>() {
                @Override
                protected Void doInBackground() {
                    try {
                        lorikeetApi.authenticateDetailed(lorikeetApi.getApiUrl(), lorikeetApi.getApiKey());
                    } catch (Exception ignored) {
                    }
                    return null;
                }

                @Override
                protected void done() {
                    findingsPanel.refreshRoleUi();
                    findingsPanel.refreshProjects();
                }
            }.execute();
        }

        rootPanel = new JPanel(new BorderLayout());
        rootPanel.setBackground(new Color(0x2B, 0x2B, 0x2B));

        // Header
        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 6));
        header.setOpaque(false);
        JLabel titleLabel = new JLabel("Lory  |  Lorikeet Security Integration");
        titleLabel.setFont(titleLabel.getFont().deriveFont(Font.BOLD, 14f));
        header.add(titleLabel);
        rootPanel.add(header, BorderLayout.NORTH);

        // Tabbed content area
        JTabbedPane tabbedPane = new JTabbedPane();
        tabbedPane.addTab("Findings", findingsPanel.getComponent());
        tabbedPane.addTab("Settings", settingsPanel.getComponent());
        rootPanel.add(tabbedPane, BorderLayout.CENTER);
    }

    /**
     * Returns the root Swing component to register with Burp.
     *
     * @return the tab's root {@link JPanel}
     */
    public Component getUiComponent() {
        return rootPanel;
    }

    /**
     * Returns the findings panel so external callers (e.g. context menu)
     * can trigger a refresh after pushing data.
     *
     * @return the findings panel instance
     */
    public FindingsPanel getFindingsPanel() {
        return findingsPanel;
    }
}
