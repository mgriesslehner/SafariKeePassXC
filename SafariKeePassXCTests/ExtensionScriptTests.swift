//
//  ExtensionScriptTests.swift
//  SafariKeePassXCTests
//
//  Runs the real background.js / popup.js in JavaScriptCore agaist a mocked
//  `browser` API. Only tests our logic, not Safari's APIs (frameId etc.),
//  those still need a manual check.
//

import Testing
import Foundation
import JavaScriptCore

// MARK: - Harness

private enum HarnessError: Error {
    case noContext
    case scriptNotFound(String)
    case scriptFailed([String])
}

private final class ScriptHarness {

    let context: JSContext
    private(set) var exceptions: [String] = []

    init(prelude: String, script: String? = nil) throws {
        guard let context = JSContext() else { throw HarnessError.noContext }
        self.context = context
        context.exceptionHandler = { [weak self] _, exception in
            self?.exceptions.append(exception?.toString() ?? "unknown exception")
        }
        context.evaluateScript(prelude)
        if let script {
            context.evaluateScript(try Self.source(of: script))
        }
        // a script that fails to load would make the negative tests pass for nothing
        if !exceptions.isEmpty { throw HarnessError.scriptFailed(exceptions) }
    }

    // scripts are read from the source tree, not the test bundle
    private static func source(of name: String) throws -> String {
        let repositoryRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // SafariKeePassXCTests
            .deletingLastPathComponent() // repository root
        let url = repositoryRoot.appendingPathComponent("SafariKeePassXC Extension/Resources/\(name)")
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            throw HarnessError.scriptNotFound(url.path)
        }
        return text
    }

    func eval(_ javaScript: String) {
        context.evaluateScript(javaScript)
    }

    func json(_ expression: String) -> Any? {
        guard let value = context.evaluateScript("JSON.stringify(\(expression))"),
              !value.isUndefined, !value.isNull,
              let text = value.toString(),
              let data = text.data(using: .utf8) else { return nil }
        return try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
    }
}

private func literal(_ value: Any) -> String {
    guard let data = try? JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed]) else {
        preconditionFailure("not JSON serializable: \(value)")
    }
    return String(decoding: data, as: UTF8.self)
}

// JSC has no URL, this is the minimum the scripts need.
// Handles userinfo and default ports, no IPv6.
private let urlPolyfill = """
function URL(href) {
    var match = /^([a-z][a-z0-9+.-]*):\\/\\/(?:[^\\/?#@]*@)?([^\\/?#:\\s]+)(?::(\\d+))?(?:[\\/?#]|$)/i.exec(String(href));
    if (!match) throw new TypeError("Invalid URL");
    var defaultPorts = { "http:": "80", "https:": "443" };
    this.protocol = match[1].toLowerCase() + ":";
    this.hostname = match[2].toLowerCase();
    this.port = match[3] && match[3] !== defaultPorts[this.protocol] ? match[3] : "";
    this.host = this.hostname + (this.port ? ":" + this.port : "");
    this.origin = this.protocol + "//" + this.host;
    this.href = String(href);
}
"""

// MARK: - URL polyfill

// the security checks rely on it, so check it against what the real URL gives
@Suite("URL polyfill")
struct URLPolyfillTests {

    private func parse(_ input: String, _ property: String) throws -> Any? {
        let harness = try ScriptHarness(prelude: urlPolyfill)
        return harness.json("new URL(\(literal(input))).\(property)")
    }

    @Test(arguments: [
        ("https://example.com/login", "example.com", "https://example.com"),
        ("https://EXAMPLE.com:443/a", "example.com", "https://example.com"),
        ("http://example.com:80", "example.com", "http://example.com"),
        ("https://example.com:8443/", "example.com", "https://example.com:8443"),
        ("https://evil.test@example.com/", "example.com", "https://example.com"),
        ("https://example.com@evil.test/", "evil.test", "https://evil.test"),
        ("https://example.com?x=1", "example.com", "https://example.com"),
    ])
    func parsesLikeTheRealURL(input: String, hostname: String, origin: String) throws {
        #expect(try parse(input, "hostname") as? String == hostname)
        #expect(try parse(input, "origin") as? String == origin)
    }

    @Test(arguments: ["not a url", "/relative", "https://", "https://exa mple.com/", "https://example.com:abc/", ""])
    func rejectsWhatTheRealURLRejects(input: String) throws {
        let harness = try ScriptHarness(prelude: urlPolyfill)
        let threw = harness.json("(function () { try { new URL(\(literal(input))); return false; } catch (e) { return true; } })()")
        #expect(threw as? Bool == true)
    }
}

// MARK: - background.js: save banner

private let backgroundPrelude = urlPolyfill + """

var __sent = [];
var __listener = null;
var __clock = 1000000;
var __storage = {};
var __reply;
// What KeePassXC answers to get-logins; by default it knows nothing for the page.
var __logins = { success: false, error: "keepassxc_error 15: No logins found" };
Date.now = function () { return __clock; };
var browser = {
    runtime: {
        onMessage: { addListener: function (listener) { __listener = listener; } },
        sendNativeMessage: function (appId, message) {
            __sent.push(message);
            if (message.action === "get-logins") return Promise.resolve(__logins);
            return Promise.resolve({ success: true, result: {} });
        },
    },
    storage: { local: { get: function () { return Promise.resolve(__storage); } } },
};
function __send(request, sender) {
    __reply = undefined;
    Promise.resolve(__listener(request, sender)).then(function (value) { __reply = value; });
}
"""

private let pageURL = "https://example.com/login"

private let topFrame: [String: Any] = [
    "tab": ["id": 1, "url": pageURL],
    "frameId": 0,
    "url": pageURL,
]

private func iframe(_ url: String, tabURL: String? = pageURL) -> [String: Any] {
    var tab: [String: Any] = ["id": 1]
    if let tabURL { tab["url"] = tabURL }
    return ["tab": tab, "frameId": 7, "url": url]
}

// every part can be left out, to build the odd senders
private func sender(url: String? = nil, tabId: Int? = 1, tabURL: String? = nil, frameId: Int? = 0) -> [String: Any] {
    var result: [String: Any] = [:]
    if let tabId {
        var tab: [String: Any] = ["id": tabId]
        if let tabURL { tab["url"] = tabURL }
        result["tab"] = tab
    }
    if let frameId { result["frameId"] = frameId }
    if let url { result["url"] = url }
    return result
}

private extension ScriptHarness {
    @discardableResult
    func send(_ request: [String: Any], from sender: [String: Any]) -> [String: Any] {
        eval("__send(\(literal(request)), \(literal(sender)));")
        return json("__reply") as? [String: Any] ?? [:]
    }

    @discardableResult
    func queue(_ login: String, from sender: [String: Any]) -> [String: Any] {
        send(["action": "queue-save", "login": login, "password": "pw-\(login)"], from: sender)
    }

    @discardableResult
    func confirm(from sender: [String: Any]) -> [String: Any] {
        send(["action": "confirm-pending-save", "id": 1], from: sender)
    }

    var nativeMessages: [[String: Any]] {
        json("__sent") as? [[String: Any]] ?? []
    }

    // what actually got written to KeePassXC
    var saves: [[String: Any]] {
        nativeMessages.filter { $0["action"] as? String == "set-login" }
    }

    var lookups: [[String: Any]] {
        nativeMessages.filter { $0["action"] as? String == "get-logins" }
    }
}

@Suite("background.js save banner")
struct SaveBannerTests {

    private func makeHarness() throws -> ScriptHarness {
        try ScriptHarness(prelude: backgroundPrelude, script: "background.js")
    }

    @Test func topFrameLoginIsSavedOnConfirm() throws {
        let harness = try makeHarness()
        #expect(harness.queue("alice", from: topFrame)["success"] as? Bool == true)

        let reply = harness.confirm(from: topFrame)

        #expect(reply["success"] as? Bool == true)
        let sent = harness.saves
        #expect(sent.count == 1)
        #expect(sent.first?["action"] as? String == "set-login")
        #expect(sent.first?["login"] as? String == "alice")
        #expect(sent.first?["password"] as? String == "pw-alice")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func foreignIframeCannotReplaceThePendingSave() throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)

        let reply = harness.queue("mallory", from: iframe("https://evil.test/frame"))

        #expect(reply["success"] as? Bool == false)
        #expect(reply["error"] as? String == "foreign_frame")

        // still alice, we dont want mallory here
        harness.confirm(from: topFrame)
        let sent = harness.saves
        #expect(sent.count == 1)
        #expect(sent.first?["login"] as? String == "alice")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func iframeOnTheSameHostMayQueueASave() throws {
        let harness = try makeHarness()

        let reply = harness.queue("alice", from: iframe("https://example.com/embedded"))

        #expect(reply["success"] as? Bool == true)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func iframeIsRejectedWhenTheTabURLIsUnknown() throws {
        let harness = try makeHarness()

        let reply = harness.queue("alice", from: iframe("https://example.com/embedded", tabURL: nil))

        #expect(reply["error"] as? String == "foreign_frame")
        #expect(harness.exceptions.isEmpty)
    }

    @Test(arguments: [
        "https://sub.example.com/",
        "https://example.com.evil.test/",
        "https://evil.test/?https://example.com",
        "https://evil.test/#example.com",
        "https://example.com@evil.test/",
    ])
    func iframeOnAForeignHostIsRejected(url: String) throws {
        let harness = try makeHarness()

        let reply = harness.queue("mallory", from: iframe(url))

        #expect(reply["error"] as? String == "foreign_frame")
        #expect(harness.exceptions.isEmpty)
    }

    // same host is not enough, scheme and port have to match too
    @Test(arguments: ["http://example.com/", "https://example.com:8443/"])
    func iframeOnAnotherSchemeOrPortOfTheSameHostIsRejected(url: String) throws {
        let harness = try makeHarness()

        let reply = harness.queue("mallory", from: iframe(url))

        #expect(reply["error"] as? String == "foreign_frame")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func iframeWithTheDefaultPortWrittenOutIsTheSameOrigin() throws {
        let harness = try makeHarness()

        let reply = harness.queue("alice", from: iframe("https://example.com:443/embedded"))

        #expect(reply["success"] as? Bool == true)
    }

    @Test func frameWithoutFrameIdIsTreatedLikeAnIframe() throws {
        let harness = try makeHarness()

        let foreign = harness.queue("mallory", from: sender(url: "https://evil.test/", tabURL: pageURL, frameId: nil))
        let same = harness.queue("alice", from: sender(url: "https://example.com/x", tabURL: pageURL, frameId: nil))

        #expect(foreign["error"] as? String == "foreign_frame")
        #expect(same["success"] as? Bool == true)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func topFrameMayQueueEvenWithoutATabURL() throws {
        let harness = try makeHarness()

        let reply = harness.queue("alice", from: sender(url: pageURL, tabURL: nil))

        #expect(reply["success"] as? Bool == true)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func queueWithoutATabFails() throws {
        let harness = try makeHarness()

        let reply = harness.queue("alice", from: sender(url: pageURL, tabId: nil))

        // without a tab the sender counts as the popup, which may not queue saves
        #expect(reply["error"] as? String == "forbidden_action")
        #expect(harness.nativeMessages.isEmpty)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func confirmFromAnotherHostStoresNothing() throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)

        let reply = harness.confirm(from: sender(url: "https://other.test/", tabURL: "https://other.test/"))

        #expect(reply["error"] as? String == "nothing_pending")
        #expect(harness.saves.isEmpty)
        #expect(harness.exceptions.isEmpty)
    }

    // the banner lives 60 s, confirm gets 15 s on top
    @Test(arguments: [(0, true), (74_900, true), (75_100, false)])
    func confirmOnlyWorksWithinTheTimeLimit(elapsedMs: Int, accepted: Bool) throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)
        harness.eval("__clock += \(elapsedMs);")

        let reply = harness.confirm(from: topFrame)

        #expect((reply["success"] as? Bool == true) == accepted)
        #expect(harness.saves.count == (accepted ? 1 : 0))
        #expect(harness.exceptions.isEmpty)
    }

    @Test func confirmWithNothingPendingFails() throws {
        let harness = try makeHarness()

        let reply = harness.confirm(from: topFrame)

        #expect(reply["error"] as? String == "nothing_pending")
        #expect(harness.saves.isEmpty)
    }

    @Test func aPendingSaveCanOnlyBeConfirmedOnce() throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)
        harness.confirm(from: topFrame)

        let second = harness.confirm(from: topFrame)

        #expect(second["error"] as? String == "nothing_pending")
        #expect(harness.saves.count == 1)
    }

    @Test func aPendingSaveBelongsToItsTab() throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)

        let otherTab = harness.confirm(from: sender(url: pageURL, tabId: 2, tabURL: pageURL))

        #expect(otherTab["error"] as? String == "nothing_pending")
        #expect(harness.saves.isEmpty)
        // tab 1 still has its save
        #expect(harness.confirm(from: topFrame)["success"] as? Bool == true)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func aNewerSaveReplacesTheOlderOne() throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)
        harness.queue("bob", from: topFrame)

        harness.confirm(from: topFrame)

        let sent = harness.saves
        #expect(sent.count == 1)
        #expect(sent.first?["login"] as? String == "bob")
    }

    @Test func dismissDropsThePendingSave() throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)

        let dismissed = harness.send(["action": "dismiss-pending-save"], from: topFrame)
        let reply = harness.confirm(from: topFrame)

        #expect(dismissed["success"] as? Bool == true)
        #expect(reply["error"] as? String == "nothing_pending")
        #expect(harness.saves.isEmpty)
    }

    @Test func queueStoresTheSenderURLNotTheOneInTheMessage() throws {
        let harness = try makeHarness()
        harness.send(
            ["action": "queue-save", "login": "alice", "password": "x", "url": "https://evil.test/"],
            from: topFrame
        )

        harness.confirm(from: topFrame)

        #expect(harness.saves.first?["url"] as? String == pageURL)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func confirmUsesTheSavedGroup() throws {
        let harness = try makeHarness()
        harness.eval(#"__storage = { saveGroup: { name: "Work", uuid: "g1" } };"#)
        harness.queue("alice", from: topFrame)

        harness.confirm(from: topFrame)

        let message = harness.saves.first
        #expect(message?["group"] as? String == "Work")
        #expect(message?["groupUuid"] as? String == "g1")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func setLoginIsNeverForwardedDirectly() throws {
        let harness = try makeHarness()

        let reply = harness.send(
            ["action": "set-login", "url": pageURL, "login": "x", "password": "y"],
            from: topFrame
        )

        #expect(reply["error"] as? String == "forbidden_action")
        #expect(harness.nativeMessages.isEmpty)
    }

    @Test func queueWithoutASenderURLFails() throws {
        let harness = try makeHarness()

        let reply = harness.send(
            ["action": "queue-save", "login": "mallory", "password": "x", "url": "https://evil.test/"],
            from: sender(url: nil, tabURL: pageURL)
        )

        #expect(reply["error"] as? String == "no_sender_url")
        // nothing was queued, so there is nothing to confirm
        #expect(harness.confirm(from: topFrame)["error"] as? String == "nothing_pending")
        #expect(harness.nativeMessages.isEmpty)
    }

    @Test func getLoginsFromAPageWithoutSenderURLIsRefused() throws {
        let harness = try makeHarness()

        let reply = harness.send(
            ["action": "get-logins", "url": "https://evil.test/"],
            from: sender(url: nil, tabURL: pageURL)
        )

        #expect(reply["error"] as? String == "no_sender_url")
        #expect(harness.nativeMessages.isEmpty)
    }

    // only the top frame owns the banner, other frames cant touch the pending save
    @Test(arguments: [pageURL, "https://evil.test/frame"])
    func otherFramesCannotTouchThePendingSave(frameURL: String) throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)
        let frame = iframe(frameURL)

        let query = harness.send(["action": "get-pending-save"], from: frame)
        let confirmed = harness.confirm(from: frame)
        harness.send(["action": "dismiss-pending-save"], from: frame)

        #expect(query["result"] is NSNull)
        #expect(confirmed["error"] as? String == "not_top_frame")
        #expect(harness.saves.isEmpty)
        // still there for the top frame
        harness.confirm(from: topFrame)
        #expect(harness.saves.first?["login"] as? String == "alice")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func aSenderWithoutFrameIdStillCountsAsTheTopFrame() throws {
        let harness = try makeHarness()
        let noFrameId = sender(url: pageURL, tabURL: pageURL, frameId: nil)
        harness.queue("alice", from: noFrameId)

        let query = harness.send(["action": "get-pending-save"], from: noFrameId)
        let confirmed = harness.confirm(from: noFrameId)

        #expect((query["result"] as? [String: Any])?["login"] as? String == "alice")
        #expect(confirmed["success"] as? Bool == true)
    }

    // MARK: get-pending-save

    @Test func bannerNeverLearnsThePassword() throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)

        let reply = harness.send(["action": "get-pending-save"], from: topFrame)

        let result = reply["result"] as? [String: Any]
        #expect(result?["login"] as? String == "alice")
        #expect(result?["isUpdate"] as? Bool == false)
        #expect(result?["password"] == nil)
        #expect(!String(describing: reply).contains("pw-alice"))
        #expect(harness.exceptions.isEmpty)
    }

    // MARK: new, update or unchanged: KeePassXC decides, not the page

    private let knowsAlice = #"__logins = { success: true, result: { entries: [{ login: "alice", password: "old", uuid: "u1" }] } };"#

    @Test func aKnownLoginWithANewPasswordIsAnUpdateOfThatEntry() throws {
        let harness = try makeHarness()
        harness.eval(knowsAlice)

        let queued = harness.send(["action": "queue-save", "login": "alice", "password": "new"], from: topFrame)
        let reply = harness.send(["action": "get-pending-save"], from: topFrame)
        harness.confirm(from: topFrame)

        #expect((queued["result"] as? [String: Any])?["isUpdate"] as? Bool == true)
        #expect((reply["result"] as? [String: Any])?["isUpdate"] as? Bool == true)
        #expect(harness.saves.first?["uuid"] as? String == "u1")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func aUuidFromThePageIsIgnored() throws {
        let harness = try makeHarness()

        harness.send(
            ["action": "queue-save", "login": "mallory", "password": "x", "uuid": "someone-elses-entry"],
            from: topFrame
        )
        harness.confirm(from: topFrame)

        #expect(harness.saves.count == 1)
        #expect(harness.saves.first?["uuid"] == nil)
    }

    @Test func alreadySavedCredentialsQueueNothing() throws {
        let harness = try makeHarness()
        harness.eval(knowsAlice)

        let queued = harness.send(["action": "queue-save", "login": "alice", "password": "old"], from: topFrame)

        #expect(queued["success"] as? Bool == true)
        #expect(queued["result"] is NSNull)
        #expect(harness.send(["action": "get-pending-save"], from: topFrame)["result"] is NSNull)
        #expect(harness.confirm(from: topFrame)["error"] as? String == "nothing_pending")
        #expect(harness.saves.isEmpty)
    }

    @Test func theLookupUsesTheSenderURL() throws {
        let harness = try makeHarness()

        harness.send(["action": "queue-save", "login": "alice", "password": "x", "url": "https://evil.test/"], from: topFrame)

        #expect(harness.lookups.count == 1)
        #expect(harness.lookups.first?["url"] as? String == pageURL)
    }

    @Test func aFailedLookupStillOffersToSave() throws {
        let harness = try makeHarness()
        harness.eval(#"__logins = { success: false, error: "keepassxc_not_reachable" };"#)

        let queued = harness.queue("alice", from: topFrame)

        #expect((queued["result"] as? [String: Any])?["isUpdate"] as? Bool == false)
        #expect(harness.exceptions.isEmpty)
    }

    @Test(arguments: [
        ["action": "queue-save", "login": "alice"],
        ["action": "queue-save", "login": "alice", "password": ""],
        ["action": "queue-save", "login": "alice", "password": 42],
        ["action": "queue-save", "login": ["alice"], "password": "x"],
    ] as [[String: any Sendable]])
    func malformedCredentialsAreRefused(request: [String: any Sendable]) throws {
        let harness = try makeHarness()

        let reply = harness.send(request, from: topFrame)

        #expect(reply["error"] as? String == "invalid_credentials")
        #expect(harness.nativeMessages.isEmpty)
    }

    @Test func bannerQueryAfterTheTimeLimitIsEmpty() throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)
        harness.eval("__clock += 61000;")

        let reply = harness.send(["action": "get-pending-save"], from: topFrame)

        #expect(reply["success"] as? Bool == true)
        #expect(reply["result"] is NSNull)
    }

    @Test func foreignIframeLearnsNothingAboutThePendingSave() throws {
        let harness = try makeHarness()
        harness.queue("alice", from: topFrame)

        let reply = harness.send(["action": "get-pending-save"], from: iframe("https://evil.test/frame"))

        #expect(reply["result"] is NSNull)
        #expect(!String(describing: reply).contains("alice"))
    }

    // MARK: native forwarding

    @Test func getLoginsAlwaysAsksForTheSenderURL() throws {
        let harness = try makeHarness()

        harness.send(["action": "get-logins", "url": "https://evil.test/"], from: topFrame)

        let message = harness.nativeMessages.first
        #expect(message?["action"] as? String == "get-logins")
        #expect(message?["url"] as? String == pageURL)
    }

    @Test func getLoginsFromThePopupKeepsItsURL() throws {
        let harness = try makeHarness()

        // the popup has no tab, so there is no sender url to bind to
        harness.send(["action": "get-logins", "url": "https://other.test/"], from: [:])

        #expect(harness.nativeMessages.first?["url"] as? String == "https://other.test/")
    }

    @Test func otherActionsAreForwardedAsTheyAre() throws {
        let harness = try makeHarness()

        harness.send(["action": "status", "id": 3], from: [:])

        let message = harness.nativeMessages.first
        #expect(message?["action"] as? String == "status")
        #expect(message?["id"] as? Int == 3)
        #expect(harness.exceptions.isEmpty)
    }

    // MARK: who may ask for what

    @Test(arguments: ["status", "associate", "generate-password", "get-database-groups",
                      "clear-clipboard-later", "get-version", "set-login", "made-up"])
    func pagesOnlyGetWhatFillingAndTheBannerNeed(action: String) throws {
        let harness = try makeHarness()

        let reply = harness.send(["action": action], from: topFrame)

        #expect(reply["error"] as? String == "forbidden_action")
        #expect(harness.nativeMessages.isEmpty)
    }

    @Test(arguments: ["status", "associate", "generate-password", "get-database-groups",
                      "clear-clipboard-later", "get-version", "get-logins"])
    func thePopupMayUseItsActions(action: String) throws {
        let harness = try makeHarness()

        harness.send(["action": action], from: [:])

        #expect(harness.nativeMessages.first?["action"] as? String == action)
    }

    @Test(arguments: ["queue-save", "confirm-pending-save", "set-login", "made-up"])
    func thePopupCannotUsePageActions(action: String) throws {
        let harness = try makeHarness()

        let reply = harness.send(["action": action], from: [:])

        #expect(reply["error"] as? String == "forbidden_action")
        #expect(harness.nativeMessages.isEmpty)
    }
}

// MARK: - Native allowlists match background.js

// The AppEx handler and the host router keep their own lists. If background.js
// gets a new native action and one of them is forgotten, the feature just breaks.
@Suite("native action lists")
struct NativeActionListTests {

    private func swiftSource(_ path: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8)
    }

    // What background.js may send to the native side.
    private func nativeActions() throws -> Set<String> {
        let harness = try ScriptHarness(prelude: backgroundPrelude, script: "background.js")
        let allowed = harness.json("[...POPUP_ACTIONS, ...CONTENT_ACTIONS]") as? [String] ?? []
        // handled inside background.js, never forwarded as they are
        let local: Set<String> = ["queue-save", "get-pending-save", "confirm-pending-save", "dismiss-pending-save"]
        // set-login only comes from background.js itself (confirm-pending-save)
        return Set(allowed).subtracting(local).union(["set-login"])
    }

    @Test func appExForwardsExactlyWhatBackgroundSends() throws {
        let source = try swiftSource("SafariKeePassXC Extension/SafariWebExtensionHandler.swift")
        let block = try #require(source.range(of: #"forwardedActions: Set<String> = \[[^\]]*\]"#, options: .regularExpression))
        let listed = Set(source[block].matches(of: /"([a-z-]+)"/).map { String($0.1) })

        // get-version is answered by the AppEx itself
        #expect(listed == (try nativeActions()).subtracting(["get-version"]))
    }

    @Test func hostRouterKnowsEveryForwardedAction() throws {
        let source = try swiftSource("SafariKeePassXC/KeePassXC/BridgeServer.swift")

        for action in try nativeActions().subtracting(["get-version"]) {
            #expect(source.contains("case \"\(action)\":"), "BridgeRouter has no case for \(action)")
        }
    }
}

// MARK: - popup.js: fill from the popup

private let defaultTab = #"{ id: 5, url: "https://example.com/login" }"#

private func popupPrelude(loginsResponse: String, tab: String, storage: String = "{}") -> String {
    urlPolyfill + """

var __elements = {};
var __all = [];
function __stub() {
    var element = {
        hidden: false, textContent: "", className: "", title: "", value: "", dataset: {},
        addEventListener: function () {}, append: function () {}, replaceChildren: function () {},
    };
    __all.push(element);
    return element;
}
var document = {
    getElementById: function (id) { return __elements[id] || (__elements[id] = __stub()); },
    createElement: function () { return __stub(); },
    querySelectorAll: function () { return []; },
};
var __closed = false;
var window = { close: function () { __closed = true; } };
var __clipboard = null;
var navigator = { clipboard: { writeText: function (text) { __clipboard = text; return Promise.resolve(); } } };
var __tab = \(tab);
var __sendFails = false;
var __messages = [];
var __api = [];
var __loginsResponse = \(loginsResponse);
var browser = {
    i18n: { getMessage: function (key) { return key; } },
    tabs: {
        query: function () { return Promise.resolve([__tab]); },
        sendMessage: function (tabId, message) {
            if (__sendFails) return Promise.reject(new Error("no receiver"));
            __messages.push({ tabId: tabId, message: message });
            return Promise.resolve({ success: true });
        },
    },
    runtime: {
        sendMessage: function (message) {
            __api.push(message);
            switch (message.action) {
            case "status":
                return Promise.resolve({ success: true, result: { connected: true, associated: true, keePassXCVersion: "2.7.9" } });
            case "get-logins":
                return Promise.resolve(__loginsResponse);
            case "get-database-groups":
                return Promise.resolve({ success: true, result: { groups: [] } });
            case "generate-password":
                return Promise.resolve({ success: true, result: { password: "generated-pw" } });
            default:
                return Promise.resolve({ success: true, result: {} });
            }
        },
    },
    storage: { local: { get: function () { return Promise.resolve(\(storage)); }, set: function () { return Promise.resolve(); } } },
};
"""
}

private let oneLogin = #"{ success: true, result: { entries: [{ name: "Example", login: "alice", password: "secret" }] } }"#
private let noLogins = #"{ success: false, error: "keepassxc_error 15" }"#

private extension ScriptHarness {
    func fill() {
        eval("fill({ login: 'alice', password: 'secret' });")
    }

    var filledTabs: [[String: Any]] {
        json("__messages") as? [[String: Any]] ?? []
    }

    var resultText: String? {
        json("__elements['result'].textContent") as? String
    }

    var loginRequests: [[String: Any]] {
        json("__api.filter(function (m) { return m.action === 'get-logins'; })") as? [[String: Any]] ?? []
    }
}

@Suite("popup.js fill")
struct PopupFillTests {

    private func makeHarness(logins: String = oneLogin, tab: String = defaultTab) throws -> ScriptHarness {
        try ScriptHarness(prelude: popupPrelude(loginsResponse: logins, tab: tab), script: "popup.js")
    }

    @Test func fillsTheTabTheEntriesWereLoadedFor() throws {
        let harness = try makeHarness()

        harness.fill()

        let sent = harness.filledTabs
        #expect(sent.count == 1)
        #expect(sent.first?["tabId"] as? Int == 5)
        let message = sent.first?["message"] as? [String: Any]
        #expect(message?["action"] as? String == "fill-credentials")
        #expect(message?["url"] as? String == "https://example.com/login")
        #expect(message?["login"] as? String == "alice")
        #expect(harness.json("__closed") as? Bool == true)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func refusesToFillAfterTheTabMovedToAnotherOrigin() throws {
        let harness = try makeHarness()
        harness.eval(#"__tab = { id: 5, url: "https://evil.test/" };"#)

        harness.fill()

        #expect(harness.filledTabs.isEmpty)
        #expect(harness.resultText == "fill_tab_changed")
        #expect(harness.json("__closed") as? Bool == false)
        #expect(harness.exceptions.isEmpty)
    }

    @Test(arguments: ["http://example.com/login", "https://example.com:8443/login", "https://example.com.evil.test/"])
    func refusesToFillWhenSchemePortOrHostChanged(url: String) throws {
        let harness = try makeHarness()
        harness.eval("__tab = { id: 5, url: \(literal(url)) };")

        harness.fill()

        #expect(harness.filledTabs.isEmpty)
        #expect(harness.resultText == "fill_tab_changed")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func stillFillsWhenOnlyThePathChanged() throws {
        let harness = try makeHarness()
        harness.eval(#"__tab = { id: 5, url: "https://example.com/account" };"#)

        harness.fill()

        let sent = harness.filledTabs
        #expect(sent.count == 1)
        // url stays the one from loading, not the current tab url
        let message = sent.first?["message"] as? [String: Any]
        #expect(message?["url"] as? String == "https://example.com/login")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func refusesToFillIntoADifferentTab() throws {
        let harness = try makeHarness()
        harness.eval(#"__tab = { id: 9, url: "https://example.com/login" };"#)

        harness.fill()

        #expect(harness.filledTabs.isEmpty)
        #expect(harness.resultText == "fill_tab_changed")
    }

    @Test func refusesToFillWhenTheTabHasNoURLAnymore() throws {
        let harness = try makeHarness()
        harness.eval("__tab = { id: 5 };")

        harness.fill()

        #expect(harness.filledTabs.isEmpty)
        #expect(harness.resultText == "fill_tab_changed")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func refusesToFillWhenNoEntriesWereLoaded() throws {
        let harness = try makeHarness(logins: noLogins)

        harness.fill()

        #expect(harness.filledTabs.isEmpty)
        #expect(harness.resultText == "fill_tab_changed")
    }

    @Test func doesNotLoadEntriesForANonWebTab() throws {
        let harness = try makeHarness(tab: #"{ id: 5, url: "about:blank" }"#)

        harness.fill()

        #expect(harness.loginRequests.isEmpty)
        #expect(harness.filledTabs.isEmpty)
        #expect(harness.resultText == "fill_tab_changed")
        #expect(harness.exceptions.isEmpty)
    }

    @Test func asksForTheLoginsOfTheActiveTab() throws {
        let harness = try makeHarness()

        let requests = harness.loginRequests

        #expect(requests.count == 1)
        #expect(requests.first?["url"] as? String == "https://example.com/login")
    }

    @Test func keepsThePopupOpenWhenThePageCannotBeFilled() throws {
        let harness = try makeHarness()
        harness.eval("__sendFails = true;")

        harness.fill()

        #expect(harness.resultText == "fill_no_form")
        #expect(harness.json("__closed") as? Bool == false)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func neverShowsThePassword() throws {
        let harness = try makeHarness()

        let shown = harness.json("__all.map(function (e) { return e.textContent + ' ' + e.title; }).join(' ')") as? String

        // alice must be in there, otherwise the check proves nothing
        #expect(shown?.contains("alice") == true)
        #expect(shown?.contains("secret") == false)
    }
}

// MARK: - popup.js: autofill setting

@Suite("popup.js autofill setting")
struct PopupAutofillSettingTests {

    private func checkboxState(storage: String) throws -> Bool? {
        let harness = try ScriptHarness(
            prelude: popupPrelude(loginsResponse: oneLogin, tab: defaultTab, storage: storage),
            script: "popup.js"
        )
        return harness.json("__elements['autofill-on-load'].checked") as? Bool
    }

    @Test func isOffWhenNeverSet() throws {
        #expect(try checkboxState(storage: "{}") == false)
    }

    @Test func isOnOnlyWhenTurnedOn() throws {
        #expect(try checkboxState(storage: "{ autofillOnLoad: true }") == true)
        #expect(try checkboxState(storage: "{ autofillOnLoad: false }") == false)
    }

    @Test func fillOnClickIsOnUnlessTurnedOff() throws {
        func state(_ storage: String) throws -> Bool? {
            let harness = try ScriptHarness(
                prelude: popupPrelude(loginsResponse: oneLogin, tab: defaultTab, storage: storage),
                script: "popup.js"
            )
            return harness.json("__elements['fill-on-click'].checked") as? Bool
        }
        #expect(try state("{}") == true)
        #expect(try state("{ fillOnClick: true }") == true)
        #expect(try state("{ fillOnClick: false }") == false)
    }
}

// MARK: - popup.js: clipboard and error texts

@Suite("popup.js clipboard and errors")
struct PopupClipboardAndErrorTests {

    private func makeHarness() throws -> ScriptHarness {
        try ScriptHarness(prelude: popupPrelude(loginsResponse: oneLogin, tab: defaultTab), script: "popup.js")
    }

    @Test func aGeneratedPasswordIsClearedFromTheClipboardLater() throws {
        let harness = try makeHarness()

        harness.eval("generatePassword();")

        #expect(harness.json("__clipboard") as? String == "generated-pw")
        let clears = harness.json("__api.filter(function (m) { return m.action === 'clear-clipboard-later'; })") as? [[String: Any]]
        #expect(clears?.count == 1)
        // the password itself must not go along
        #expect(clears?.first?["value"] == nil)
        #expect(harness.resultText == "password_copied")
        #expect(harness.exceptions.isEmpty)
    }

    @Test(arguments: ["bridge_transport_failed: timeout", "keepassxc_not_reachable: socket_connection_failed: timeout"])
    func timeoutsGetTheirOwnMessage(error: String) throws {
        let harness = try makeHarness()

        #expect(harness.json("friendlyError(\(literal(error)))") as? String == "error_timeout")
    }

    @Test func otherErrorsKeepTheirMessages() throws {
        let harness = try makeHarness()

        #expect(harness.json("friendlyError('keepassxc_not_reachable: socket_connection_failed: No such file')") as? String
                == "error_keepassxc_not_reachable")
    }
}

// MARK: - content.js: autofill on page load

// The frame the content script runs in, as far as content.js can see it.
private enum Frame {
    case top
    // ancestorOrigins as WebKit reports them, closest parent first
    case iframe(ancestors: [String])
    // no ancestorOrigins; nil topOrigin means top is cross-origin (reading it throws)
    case iframeWithoutAncestorOrigins(topOrigin: String?)

    var setup: String {
        switch self {
        case .top:
            return ""
        case .iframe(let ancestors):
            return "window.top = {}; window.location.ancestorOrigins = \(literal(ancestors));"
        case .iframeWithoutAncestorOrigins(let topOrigin?):
            return "window.top = { location: { origin: \(literal(topOrigin)) } };"
        case .iframeWithoutAncestorOrigins(nil):
            return #"window.top = { get location() { throw new Error("SecurityError"); } };"#
        }
    }
}

// Just enough DOM for content.js: one username, one password and optionally a TOTP field.
private func contentPrelude(url: String, frame: Frame, storage: String, totpField: Bool) -> String {
    urlPolyfill + """

var __url = new URL(\(literal(url)));
var __storage = \(storage);
var __requests = [];
var __messageListener = null;
var Node = { DOCUMENT_POSITION_PRECEDING: 2 };
this.console = { debug: function () {}, log: function () {} };
function setTimeout() { return 0; }
function clearTimeout() {}
function MutationObserver() { this.observe = function () {}; }
function Event(type) { this.type = type; }
function __input(type) {
    return {
        tagName: "INPUT", type: type, value: "", disabled: false, readOnly: false, form: null,
        parentElement: null, opacity: "1",
        getBoundingClientRect: function () { return { width: 100, height: 20 }; },
        focus: function () {}, blur: function () {}, dispatchEvent: function () {},
        compareDocumentPosition: function () { return Node.DOCUMENT_POSITION_PRECEDING; },
    };
}
var __username = __input("text");
var __password = __input("password");
var __totp = __input("text");
var __submitListener = null;
function HTMLFormElement() {}
var __form = new HTMLFormElement();
__form.querySelectorAll = function (selector) { return document.querySelectorAll(selector); };
function __submitForm() { __submitListener({ target: __form }); }
var __listeners = {};
function __dispatch(type, event) { (__listeners[type] || []).forEach(function (l) { l(event); }); }
// A real mouse click: trusted pointerdown with the primary button (then click).
function __click(target, trusted, button) {
    var event = { target: target, isTrusted: trusted !== false, button: button || 0 };
    __dispatch("pointerdown", event);
    __dispatch("click", event);
}
// element.click() from a page script: Safari reports it as trusted, but no pointerdown.
function __scriptClick(target) { __dispatch("click", { target: target, isTrusted: true, button: 0 }); }
var document = {
    documentElement: {},
    body: { append: function () {} },
    addEventListener: function (type, listener) {
        if (type === "submit") __submitListener = listener;
        (__listeners[type] = __listeners[type] || []).push(listener);
    },
    querySelectorAll: function (selector) {
        if (selector.indexOf("one-time-code") >= 0) return \(totpField) ? [__totp] : [];
        if (selector.indexOf('type="password"') >= 0) return [__password];
        if (selector.indexOf('type="text"') >= 0) return [__username];
        return [];
    },
};
var window = {
    location: { href: __url.href, protocol: __url.protocol, origin: __url.origin },
    getComputedStyle: function (element) {
        return { visibility: "visible", display: "block", opacity: element.opacity || "1" };
    },
};
window.top = window;
\(frame.setup)
var browser = {
    i18n: { getMessage: function (key) { return key; } },
    runtime: {
        sendMessage: function (message) {
            __requests.push(message);
            if (message.action === "get-logins") {
                return Promise.resolve({ success: true, result: { entries: [
                    { name: "Example", login: "alice", password: "secret", totp: "123456" },
                ] } });
            }
            return Promise.resolve({ success: true, result: null });
        },
        onMessage: { addListener: function (listener) { __messageListener = listener; } },
    },
    storage: {
        local: { get: function () { return Promise.resolve(__storage); } },
        onChanged: { addListener: function () {} },
    },
};
"""
}

private let autofillOn = "{ autofillOnLoad: true }"

@Suite("content.js autofill on page load")
struct ContentAutofillTests {

    private func load(
        url: String = pageURL,
        frame: Frame = .top,
        storage: String = autofillOn,
        totpField: Bool = false
    ) throws -> ScriptHarness {
        try ScriptHarness(
            prelude: contentPrelude(url: url, frame: frame, storage: storage, totpField: totpField),
            script: "content.js"
        )
    }

    private func filledPassword(_ harness: ScriptHarness) -> String? {
        harness.json("__password.value") as? String
    }

    // Where nothing gets filled, the page must not receive any passwords either.
    private func lookupCount(_ harness: ScriptHarness) -> Int? {
        (harness.json("__requests.filter(function (m) { return m.action === 'get-logins'; })") as? [Any])?.count
    }

    @Test func fillsTheTopFrameOverHTTPSWhenTurnedOn() throws {
        let harness = try load()

        #expect(filledPassword(harness) == "secret")
        #expect(harness.json("__username.value") as? String == "alice")
        #expect(lookupCount(harness) == 1)
        #expect(harness.exceptions.isEmpty)
    }

    @Test(arguments: ["{}", "{ autofillOnLoad: false }"])
    func fillsNothingUnlessTurnedOn(storage: String) throws {
        let harness = try load(storage: storage)

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func fillsNothingOverPlainHTTP() throws {
        let harness = try load(url: "http://example.com/login")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func fillsAFrameWhoseAncestorsAreAllTheSameOrigin() throws {
        let harness = try load(frame: .iframe(ancestors: ["https://example.com", "https://example.com"]))

        #expect(filledPassword(harness) == "secret")
    }

    @Test(arguments: [
        ["https://evil.test"],
        ["https://example.com", "https://evil.test"],
        ["http://example.com"],
        ["https://example.com:8443"],
        ["null"],
    ])
    func fillsNothingInAFrameBelowAnotherOrigin(ancestors: [String]) throws {
        let harness = try load(frame: .iframe(ancestors: ancestors))

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func withoutAncestorOriginsFillsOnlyBelowASameOriginTop() throws {
        let sameOrigin = try load(frame: .iframeWithoutAncestorOrigins(topOrigin: "https://example.com"))
        let crossOrigin = try load(frame: .iframeWithoutAncestorOrigins(topOrigin: nil))

        #expect(filledPassword(sameOrigin) == "secret")
        #expect(filledPassword(crossOrigin) == "")
        #expect(crossOrigin.exceptions.isEmpty)
    }

    @Test func totpFollowsTheSameRules() throws {
        let https = try load(totpField: true)
        let http = try load(url: "http://example.com/login", totpField: true)
        let foreignFrame = try load(frame: .iframe(ancestors: ["https://evil.test"]), totpField: true)

        #expect(https.json("__totp.value") as? String == "123456")
        #expect(http.json("__totp.value") as? String == "")
        #expect(foreignFrame.json("__totp.value") as? String == "")
    }

    // The background decides new/update itself; the page only hands over what was typed.
    @Test func submitSendsOnlyLoginAndPassword() throws {
        let harness = try load(storage: "{}")
        harness.eval(#"__username.value = "alice"; __password.value = "typed"; __submitForm();"#)

        let queued = harness.json("__requests.filter(function (m) { return m.action === 'queue-save'; })") as? [[String: Any]]

        #expect(queued?.count == 1)
        #expect(queued?.first?["login"] as? String == "alice")
        #expect(queued?.first?["password"] as? String == "typed")
        #expect(queued?.first?["uuid"] == nil)
        #expect(queued?.first?["url"] == nil)
        // and nothing was looked up for it on the page
        #expect(lookupCount(harness) == 0)
        #expect(harness.exceptions.isEmpty)
    }

    // A click in the popup is the user's choice, so it still fills over HTTP.
    @Test func fillFromThePopupStillWorksOverHTTP() throws {
        let harness = try load(url: "http://example.com/login", storage: "{}")

        harness.eval("""
            __messageListener({ action: "fill-credentials", url: "http://example.com/login",
                                login: "alice", password: "secret" });
            """)

        #expect(filledPassword(harness) == "secret")
        #expect(harness.exceptions.isEmpty)
    }
}

// MARK: - content.js: fill on click into a login field

@Suite("content.js fill on click")
struct ContentFillOnClickTests {

    // Default settings: on click yes, on load no.
    private func load(
        url: String = pageURL,
        frame: Frame = .top,
        storage: String = "{}",
        totpField: Bool = false
    ) throws -> ScriptHarness {
        try ScriptHarness(
            prelude: contentPrelude(url: url, frame: frame, storage: storage, totpField: totpField),
            script: "content.js"
        )
    }

    private func filledPassword(_ harness: ScriptHarness) -> String? {
        harness.json("__password.value") as? String
    }

    private func lookupCount(_ harness: ScriptHarness) -> Int? {
        (harness.json("__requests.filter(function (m) { return m.action === 'get-logins'; })") as? [Any])?.count
    }

    @Test(arguments: ["__password", "__username"])
    func aRealClickIntoTheLoginFormFills(field: String) throws {
        let harness = try load()
        // nothing before the click
        #expect(lookupCount(harness) == 0)

        harness.eval("__click(\(field));")

        #expect(filledPassword(harness) == "secret")
        #expect(harness.json("__username.value") as? String == "alice")
        #expect(lookupCount(harness) == 1)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func aClickFromAScriptFillsNothing() throws {
        let harness = try load()

        harness.eval("__click(__password, false);")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
    }

    // Found in the Safari test: element.click() arrives there as isTrusted.
    @Test func elementClickFromAScriptFillsNothingEvenIfTrusted() throws {
        let harness = try load()

        harness.eval("__scriptClick(__password); __scriptClick(__username);")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
    }

    @Test func onlyThePrimaryButtonFills() throws {
        let harness = try load()

        harness.eval("__click(__password, true, 2);")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
    }

    @Test func clicksWhileWaitingShareOneLookup() throws {
        let harness = try load()

        harness.eval("__click(__password); __click(__username); __click(__password);")

        #expect(filledPassword(harness) == "secret")
        #expect(lookupCount(harness) == 1)
    }

    @Test func fillsNothingWhenTurnedOff() throws {
        let harness = try load(storage: "{ fillOnClick: false }")

        harness.eval("__click(__password);")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
    }

    @Test func fillsNothingOverPlainHTTP() throws {
        let harness = try load(url: "http://example.com/login")

        harness.eval("__click(__password);")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
    }

    @Test func fillsNothingInAFrameBelowAnotherOrigin() throws {
        let foreign = try load(frame: .iframe(ancestors: ["https://evil.test"]))
        let sameOrigin = try load(frame: .iframe(ancestors: ["https://example.com"]))

        foreign.eval("__click(__password);")
        sameOrigin.eval("__click(__password);")

        #expect(filledPassword(foreign) == "")
        #expect(lookupCount(foreign) == 0)
        #expect(filledPassword(sameOrigin) == "secret")
    }

    // A transparent field laid over a button must not catch the click.
    @Test(arguments: [
        "__password.opacity = '0.1';",
        "__password.parentElement = { opacity: '0.3', parentElement: null };",
        "__password.parentElement = { opacity: '0.7', parentElement: { opacity: '0.6', parentElement: null } };",
    ])
    func fillsNothingIntoANearlyInvisibleField(setup: String) throws {
        let harness = try load()

        harness.eval(setup + " __click(__password);")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
        #expect(harness.exceptions.isEmpty)
    }

    // Username clicked, but the password field it would fill is invisible.
    @Test func fillsNothingWhenThePasswordFieldIsInvisible() throws {
        let harness = try load()

        harness.eval("__password.opacity = '0'; __click(__username);")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
    }

    @Test func leavesATypedPasswordAlone() throws {
        let harness = try load()

        harness.eval("__password.value = 'typed'; __click(__password);")

        #expect(filledPassword(harness) == "typed")
        #expect(lookupCount(harness) == 0)
    }

    @Test func fillsOnlyOnce() throws {
        let harness = try load()

        // user empties the field after the fill, a second click must not refill it
        harness.eval("__click(__password);")
        harness.eval("__password.value = ''; __click(__password);")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 1)
    }

    @Test func clicksElsewhereDoNothing() throws {
        let harness = try load()

        harness.eval("__click({ tagName: 'DIV' }); __click(__input('text'));")

        #expect(filledPassword(harness) == "")
        #expect(lookupCount(harness) == 0)
        #expect(harness.exceptions.isEmpty)
    }

    @Test func aClickIntoTheTotpFieldFillsTheCode() throws {
        let harness = try load(totpField: true)

        harness.eval("__click(__totp);")

        #expect(harness.json("__totp.value") as? String == "123456")
        #expect(filledPassword(harness) == "")
    }
}
