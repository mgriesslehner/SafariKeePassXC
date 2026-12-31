//
//  SafariWebExtensionHandler.swift
//  SafariKeePassXC Extension
//
//  Created by Markus Griesslehner on 29.07.26.
//
//  Validates incoming JSON from the JS side and forwards it to the host
//  app's BridgeServer - the extension itself can't reach KeePassXC.
//

import SafariServices
import os.log

class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {

    // Everything background.js sends to the native side (get-version is answered
    // here). A second line of defence behind background.js's own allowlists:
    // nothing else is forwarded to the host app. set-login has to stay, the save
    // banner needs it; which caller may use it is checked in background.js.
    // ExtensionScriptTests checks this list against background.js.
    static let forwardedActions: Set<String> = [
        "status",
        "associate",
        "get-logins",
        "set-login",
        "get-database-groups",
        "generate-password",
        "clear-clipboard-later",
    ]

    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem

        let message: Any?
        if #available(iOS 15.0, macOS 11.0, *) {
            message = item?.userInfo?[SFExtensionMessageKey]
        } else {
            message = item?.userInfo?["message"]
        }

        guard let request = message as? [String: Any], request["action"] is String else {
            complete(context, with: ["success": false, "error": "invalid_request"])
            return
        }

        if request["action"] as? String == "get-version" {
            let info = Bundle.main.infoDictionary
            var response: [String: Any] = [
                "success": true,
                "result": [
                    "version": info?["CFBundleShortVersionString"] as? String ?? "",
                    "build": info?["CFBundleVersion"] as? String ?? "",
                ],
            ]
            if let id = request["id"] as? Int { response["id"] = id }
            complete(context, with: response)
            return
        }

        guard let action = request["action"] as? String, Self.forwardedActions.contains(action) else {
            os_log(.error, "Refusing action: %{public}@", (request["action"] as? String) ?? "?")
            var failure: [String: Any] = ["success": false, "error": "forbidden_action"]
            if let id = request["id"] as? Int { failure["id"] = id }
            complete(context, with: failure)
            return
        }

        os_log(.default, "Forwarding action to host app: %{public}@", action)

        Task {
            do {
                let response = try await HostBridgeConnection.roundTrip(request)
                complete(context, with: response)
            } catch {
                var failure: [String: Any] = [
                    "success": false,
                    "error": (error as? LocalizedError)?.errorDescription ?? String(describing: error),
                ]
                if let id = request["id"] as? Int { failure["id"] = id }
                complete(context, with: failure)
            }
        }
    }

    private func complete(_ context: NSExtensionContext, with body: [String: Any]) {
        let response = NSExtensionItem()
        if #available(iOS 15.0, macOS 11.0, *) {
            response.userInfo = [SFExtensionMessageKey: body]
        } else {
            response.userInfo = ["message": body]
        }
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }
}
