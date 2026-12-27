package com.lorikeet.burp.ui;

import burp.api.montoya.MontoyaApi;

import com.lorikeet.burp.LorikeetAPI;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.util.Map;

/**
 * Settings panel for configuring the Lorikeet API connection.
 *
 * <p>Provides text fields for the API URL and API key, a test-connection
 * button, and save/load support via Burp's persistence API.</p>
 */
public class SettingsPanel {

    private final JPanel panel;
    private final JTextField urlField;
    private final JPasswordField keyField;
    private final JLabel statusLabel;
    private final MontoyaApi api;
    private final LorikeetAPI lorikeetApi;
    private final Runnable onCapabilitiesChanged;

    /**
     * Builds the settings UI.
     *
     * @param api         Montoya API reference
     * @param lorikeetApi Lorikeet API client
     */
    public SettingsPanel(MontoyaApi api, LorikeetAPI lorikeetApi) {
        this(api, lorikeetApi, null);
    }

    /**
     * Builds the settings UI with a callback invoked when connection/token scopes update.
     */
    public SettingsPanel(MontoyaApi api, LorikeetAPI lorikeetApi, Runnable onCapabilitiesChanged) {
        this.api = api;
        this.lorikeetApi = lorikeetApi;
        this.onCapabilitiesChanged = onCapabilitiesChanged;

        panel = new JPanel(new GridBagLayout());
        panel.setBorder(new EmptyBorder(20, 20, 20, 20));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.anchor = GridBagConstraints.WEST;

        // Section title
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.gridwidth = 3;
        JLabel sectionTitle = new JLabel("Lorikeet Platform Connection");
        sectionTitle.setFont(sectionTitle.getFont().deriveFont(Font.BOLD, 14f));
        panel.add(sectionTitle, gbc);

        // API URL
        gbc.gridy = 1;
        gbc.gridwidth = 1;
        panel.add(new JLabel("API URL:"), gbc);

        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1.0;
        urlField = new JTextField(lorikeetApi.getApiUrl(), 40);
        panel.add(urlField, gbc);

        // API Key
        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.gridwidth = 1;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(new JLabel("MCP API Key:"), gbc);

        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1.0;
        keyField = new JPasswordField(lorikeetApi.getApiKey(), 40);
        panel.add(keyField, gbc);

        // Hint
        gbc.gridx = 1;
        gbc.gridy = 3;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        JLabel hintLabel = new JLabel("Starts with lkmcp_. Generate one in the PTaaS portal under Settings > MCP Tokens.");
        hintLabel.setFont(hintLabel.getFont().deriveFont(Font.ITALIC, 11f));
        hintLabel.setForeground(Color.GRAY);
        panel.add(hintLabel, gbc);

        // Buttons row
        gbc.gridx = 0;
        gbc.gridy = 4;
        gbc.gridwidth = 3;
        gbc.fill = GridBagConstraints.NONE;
        gbc.anchor = GridBagConstraints.WEST;
        JPanel buttonRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        buttonRow.setOpaque(false);

        JButton testButton = new JButton("Test Connection");
        testButton.addActionListener(e -> testConnection());
        buttonRow.add(testButton);

        JButton saveButton = new JButton("Save Settings");
        saveButton.addActionListener(e -> saveSettings());
        buttonRow.add(saveButton);

        panel.add(buttonRow, gbc);

        // Status label
        gbc.gridy = 5;
        statusLabel = new JLabel(" ");
        statusLabel.setFont(statusLabel.getFont().deriveFont(Font.ITALIC));
        panel.add(statusLabel, gbc);

        // Spacer to push everything to the top
        gbc.gridy = 6;
        gbc.weighty = 1.0;
        gbc.fill = GridBagConstraints.BOTH;
        panel.add(Box.createVerticalGlue(), gbc);
    }

    /** Returns the panel component. */
    public Component getComponent() {
        return panel;
    }

    /**
     * Saves the current field values to Burp's persistence store.
     */
    private void saveSettings() {
        String url = urlField.getText().trim();
        String key = new String(keyField.getPassword()).trim();
        try {
            lorikeetApi.saveSettings(url, key);
            statusLabel.setForeground(new Color(0x4C, 0xAF, 0x50));
            statusLabel.setText("Settings saved.");
            api.logging().logToOutput("Settings saved. API URL: " + url);
        } catch (LorikeetAPI.LorikeetApiException ex) {
            statusLabel.setForeground(new Color(0xF4, 0x43, 0x36));
            statusLabel.setText("Invalid settings: " + ex.getMessage());
            JOptionPane.showMessageDialog(panel, ex.getMessage(),
                    "Invalid Settings", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Tests the API connection on a background thread.
     */
    private void testConnection() {
        statusLabel.setForeground(Color.GRAY);
        statusLabel.setText("Testing connection...");

        String url = urlField.getText().trim();
        String key = new String(keyField.getPassword()).trim();

        new SwingWorker<Map<String, String>, Void>() {
            @Override
            protected Map<String, String> doInBackground() {
                return lorikeetApi.authenticateDetailed(url, key);
            }

            @Override
            protected void done() {
                try {
                    Map<String, String> result = get();
                    lorikeetApi.saveSettings(url, key);
                    statusLabel.setForeground(new Color(0x4C, 0xAF, 0x50));
                    String summary = result.getOrDefault("summary", "");
                    statusLabel.setText(summary.isBlank()
                            ? "Connection successful -- authenticated."
                            : summary);
                    if (onCapabilitiesChanged != null) {
                        onCapabilitiesChanged.run();
                    }
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    statusLabel.setForeground(new Color(0xF4, 0x43, 0x36));
                    statusLabel.setText("Connection failed: " + cause.getMessage());
                }
            }
        }.execute();
    }
}
