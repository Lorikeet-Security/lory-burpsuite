package com.lorikeet.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;

import com.lorikeet.burp.ui.LorikeetTab;

import javax.swing.SwingUtilities;

/**
 * Main entry point for the Lorikeet Security Burp Suite extension.
 *
 * <p>Registers the extension tab, context menu handler, and initializes
 * the API client and scan handler for communicating with the Lorikeet
 * PTaaS/ASM platform.</p>
 */
public class LorikeetExtension implements BurpExtension {

    public static final String EXTENSION_NAME = "Lorikeet Security";
    public static final String VERSION = "1.3.0";

    private MontoyaApi api;
    private Logging logging;
    private LorikeetAPI lorikeetApi;
    private LorikeetTab tab;

    /**
     * Called by Burp Suite when the extension is loaded.
     *
     * @param api the Montoya API instance provided by Burp
     */
    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.logging = api.logging();

        api.extension().setName(EXTENSION_NAME);
        logging.logToOutput(EXTENSION_NAME + " v" + VERSION + " loading...");

        // Initialize the API client with persistence support
        this.lorikeetApi = new LorikeetAPI(api);

        // Build UI and register handlers on the Swing EDT
        SwingUtilities.invokeLater(() -> {
            this.tab = new LorikeetTab(api, lorikeetApi);
            api.userInterface().registerSuiteTab(EXTENSION_NAME, tab.getUiComponent());

            api.userInterface().registerContextMenuItemsProvider(
                    new ContextMenuHandler(api, lorikeetApi, tab, tab.getFindingsPanel())
            );

            api.http().registerHttpHandler(
                    new PassiveCorrelationHandler(api, tab.getFindingsPanel())
            );
        });

        api.scanner().registerScanCheck(new LorikeetScanCheck(api));

        // Register unload handler
        api.extension().registerUnloadingHandler(() ->
                logging.logToOutput(EXTENSION_NAME + " unloaded.")
        );

        logging.logToOutput(EXTENSION_NAME + " v" + VERSION + " loaded successfully.");
    }
}
