//
//  ViewController.swift
//  SafariKeePassXC
//
//  Created by Markus Griesslehner on 29.07.26.
//

import Cocoa
import SafariServices
import WebKit

let extensionBundleIdentifier = "at.griesslehner.SafariKeePassXC.Extension"

class ViewController: NSViewController, WKNavigationDelegate, WKScriptMessageHandler {

    @IBOutlet var webView: WKWebView!

    private var bridgeStateTask: Task<Void, Never>?

    deinit {
        bridgeStateTask?.cancel()
    }

    override func viewDidLoad() {
        super.viewDidLoad()

        self.webView.navigationDelegate = self
        self.webView.configuration.userContentController.add(self, name: "controller")
        self.webView.loadFileURL(Bundle.main.url(forResource: "Main", withExtension: "html")!, allowingReadAccessTo: Bundle.main.resourceURL!)
    }

    // Shows whether the bridge runs, waits for the extension or failed. The state can
    // change while the window is open (user turns the extension on), so poll it.
    private func watchBridgeState() {
        guard bridgeStateTask == nil,
              let server = (NSApp.delegate as? AppDelegate)?.bridgeServer else { return }
        bridgeStateTask = Task { [weak self] in
            var shown: BridgeServer.State?
            while !Task.isCancelled {
                let state = await server.state
                if state != shown {
                    shown = state
                    _ = try? await self?.webView.evaluateJavaScript("showBridge('\(Self.name(of: state))')")
                }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private static func name(of state: BridgeServer.State) -> String {
        switch state {
        case .listening: return "listening"
        case .waitingForExtension: return "waiting"
        case .failed: return "failed"
        case .stopped: return "starting"
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        watchBridgeState()

        SFSafariExtensionManager.getStateOfSafariExtension(withIdentifier: extensionBundleIdentifier) { (state, error) in
            guard let state = state, error == nil else {
                // Insert code to inform the user that something went wrong.
                return
            }

            DispatchQueue.main.async {
                if #available(macOS 13, *) {
                    webView.evaluateJavaScript("show(\(state.isEnabled), true)")
                } else {
                    webView.evaluateJavaScript("show(\(state.isEnabled), false)")
                }
            }
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? String,
                body == "open-preferences" else {
            return
        }

        SFSafariApplication.showPreferencesForExtension(
            withIdentifier: extensionBundleIdentifier
        ) { error in
            if let error {
                print("Could not open Safari Extension preferences:")
                print("   \(error)")
                print("   domain: \((error as NSError).domain)")
                print("   code: \((error as NSError).code)")
                print("   userInfo: \((error as NSError).userInfo)")
                return
            }

            DispatchQueue.main.async {
                if let window = self.view.window {
                    (NSApp.delegate as? AppDelegate)?.moveToMenuBar(window)
                }
            }
        }
    }

}
