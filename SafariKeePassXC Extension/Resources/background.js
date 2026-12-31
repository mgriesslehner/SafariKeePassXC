// Background script: the single bridge between the extension's JS contexts
// (popup, content scripts) and the native macOS app.
//
// Popup and content scripts send JSON requests via browser.runtime.sendMessage.
// Here we forward them to the native app (Swift), which talks to KeePassXC, and
// relay the JSON response straight back to the caller.
//
// The application identifier is required by the API signature; on Safari the
// message is always delivered to this extension's native handler.

const NATIVE_APP_ID = "at.griesslehner.SafariKeePassXC";

// What each kind of sender may ask for. Pages (content scripts) only get what
// filling and the save banner need; everything else is for the popup.
const CONTENT_ACTIONS = new Set([
    "get-logins",
    "queue-save",
    "get-pending-save",
    "confirm-pending-save",
    "dismiss-pending-save",
]);
const POPUP_ACTIONS = new Set([
    "status",
    "associate",
    "get-logins",
    "get-database-groups",
    "generate-password",
    "get-version",
    "clear-clipboard-later",
]);

// -- Pending saves (save banner) --

const pendingSaves = new Map();
const PENDING_SAVE_TTL = 60 * 1000;
const CONFIRM_GRACE = 15 * 1000;

function pendingSaveFor(tabId, url, ttl = PENDING_SAVE_TTL) {
    const pending = pendingSaves.get(tabId);
    if (!pending) return null;

    let sameHost = false;
    try {
        sameHost = new URL(pending.url).hostname === new URL(url).hostname;
    } catch {
        // Leave sameHost false for unparsable URLs.
    }
    if (!sameHost || Date.now() - pending.queuedAt > ttl) {
        pendingSaves.delete(tabId);
        return null;
    }
    return pending;
}

function isFromTabSite(sender) {
    if (sender.frameId === 0) return true;
    try {
        // Same origin, not just same host: scheme and port count.
        const frameOrigin = new URL(sender.url).origin;
        return frameOrigin !== "null" && frameOrigin === new URL(sender.tab.url).origin;
    } catch {
        return false;
    }
}

// The banner only exists in the top frame. A missing frameId counts as top, like before.
function isTopFrame(sender) {
    return sender.frameId === undefined || sender.frameId === 0;
}

// Asks KeePassXC what it already knows for the page, only now that the user has
// submitted a form, so pages don't get passwords just to tell new from known.
// Sets pending.uuid for an update. Returns "unchanged", "update" or "new".
async function classifySave(pending) {
    let response = null;
    try {
        response = await browser.runtime.sendNativeMessage(NATIVE_APP_ID, {
            action: "get-logins",
            url: pending.url,
        });
    } catch {
        // Can't tell; offer it as new. Saving reports its own error if KeePassXC is gone.
    }
    const entries = response?.success ? response.result?.entries ?? [] : [];
    if (entries.some((entry) => entry.login === pending.login && entry.password === pending.password)) {
        return "unchanged";
    }
    const existing = entries.find((entry) => entry.login === pending.login);
    if (existing) {
        pending.uuid = existing.uuid;
        return "update";
    }
    return "new";
}

// What the banner may learn about a pending save: never the password.
function bannerInfo(pending) {
    return pending ? { login: pending.login, isUpdate: Boolean(pending.uuid) } : null;
}

browser.runtime.onMessage.addListener((request, sender) => {
    const message = { ...request };
    const tabId = sender.tab?.id;

    const allowed = sender.tab ? CONTENT_ACTIONS : POPUP_ACTIONS;
    if (!allowed.has(message.action)) {
        // Includes set-login: it is only reachable through confirm-pending-save.
        return Promise.resolve({ success: false, error: "forbidden_action" });
    }

    switch (message.action) {
        case "queue-save": {
            if (tabId === undefined) {
                return Promise.resolve({ success: false, error: "no_tab" });
            }
            // Never trust a url from the message, only the one the browser reports.
            if (!sender.url) {
                return Promise.resolve({ success: false, error: "no_sender_url" });
            }
            if (!isFromTabSite(sender)) {
                return Promise.resolve({ success: false, error: "foreign_frame" });
            }
            if (typeof message.password !== "string" || !message.password
                || (message.login !== undefined && typeof message.login !== "string")) {
                return Promise.resolve({ success: false, error: "invalid_credentials" });
            }
            // Which entry to update is KeePassXC's answer, never a uuid from the page.
            const pending = {
                url: sender.url,
                login: message.login ?? "",
                password: message.password,
                uuid: undefined,
                queuedAt: Date.now(),
            };
            // Queued right away, so the next page (after navigating) finds it and waits.
            pending.ready = classifySave(pending).then((kind) => {
                if (kind === "unchanged" && pendingSaves.get(tabId) === pending) {
                    pendingSaves.delete(tabId);
                }
            });
            pendingSaves.set(tabId, pending);
            return pending.ready.then(() => ({
                success: true,
                result: bannerInfo(pendingSaves.get(tabId) === pending ? pending : null),
            }));
        }

        case "get-pending-save": {
            // Other frames get nothing and must not be able to drop the pending save.
            const pending = tabId === undefined || !isTopFrame(sender)
                ? null
                : pendingSaveFor(tabId, sender.url ?? "");
            if (!pending) {
                return Promise.resolve({ success: true, result: null });
            }
            return pending.ready.then(() => ({
                success: true,
                result: bannerInfo(pendingSaves.get(tabId) === pending ? pending : null),
            }));
        }

        // The banner lives in the top frame, so sender.url is the page the user is looking at.
        case "confirm-pending-save": {
            if (!isTopFrame(sender)) {
                return Promise.resolve({ success: false, error: "not_top_frame" });
            }
            const pending = tabId === undefined
                ? null
                : pendingSaveFor(tabId, sender.url ?? "", PENDING_SAVE_TTL + CONFIRM_GRACE);
            if (!pending) {
                return Promise.resolve({ success: false, error: "nothing_pending" });
            }
            pendingSaves.delete(tabId);
            return pending.ready
                .then(() => browser.storage.local.get("saveGroup"))
                .then(({ saveGroup }) =>
                    browser.runtime.sendNativeMessage(NATIVE_APP_ID, {
                        id: message.id,
                        action: "set-login",
                        url: pending.url,
                        login: pending.login,
                        password: pending.password,
                        uuid: pending.uuid,
                        ...(saveGroup ? { group: saveGroup.name, groupUuid: saveGroup.uuid } : {}),
                    }));
        }

        case "dismiss-pending-save": {
            if (tabId !== undefined && isTopFrame(sender)) pendingSaves.delete(tabId);
            return Promise.resolve({ success: true, result: {} });
        }
    }

    // -- Native forwarding --

    if (message.action === "get-logins" && sender.tab) {
        // From a page: only the url the browser reports counts. No fallback to the message.
        if (!sender.url) {
            return Promise.resolve({ success: false, error: "no_sender_url" });
        }
        message.url = sender.url;
    }

    return browser.runtime.sendNativeMessage(NATIVE_APP_ID, message);
});
