// Content script: detects login forms and fills in credentials from KeePassXC.
//
// Flow: find a visible password field (+ the username field preceding it),
// ask the background bridge for logins matching this page's URL (the
// background prefers the sender URL over anything we send), then fill the
// best match. KeePassXC returns entries best-match-first. TOTP fields
// (autocomplete="one-time-code" etc.) are filled from the entry's `totp`.
//
// The manifest's all_frames:true runs this in every iframe incl. cross-origin.
// The background looks up logins by the frame's own URL. There are three ways to fill:
// - A real click into an empty login field (on by default). Scripts can't fake that
//   click (trusted pointerdown), and fields that are (nearly) invisible are skipped, so a
//   page can't trick a click on something else into filling a hidden form.
// - On page load, without any click (off by default): any script on the page could
//   add a hidden login form and read what gets filled in.
// - From the popup, only in frames matching the tab's origin.
// The first two only happen over HTTPS and only in the top frame or frames of the
// same origin as all their ancestors: a foreign page must not get a login filled into
// a frame it embeds, and on plain HTTP the network could inject the form.
//
// Logins are only fetched when they are about to be filled. Whether a submitted
// login is new or an update is decided by the background, which asks KeePassXC
// itself, so a page never receives passwords it isn't going to get filled in.

(() => {
    "use strict";

    let requestId = 0;
    const filledFields = new WeakSet();
    let knownEntries = null;
    // Both stay off until the settings have been read.
    let autofillOnLoad = false;
    let fillOnClick = false;
    let lastHref = window.location.href;

    // -- Helpers --

    // Filling without the popup (on load or on click) is only allowed over HTTPS and
    // when no frame of another origin sits above this one.
    function mayFillWithoutPopup() {
        if (window.location.protocol !== "https:") return false;
        if (window.top === window) return true;

        const origin = window.location.origin;
        const ancestors = window.location.ancestorOrigins;
        if (ancestors) {
            for (let index = 0; index < ancestors.length; index += 1) {
                if (ancestors[index] !== origin) return false;
            }
            return true;
        }
        // Without ancestorOrigins: reading a cross-origin top's location throws.
        try {
            return window.top.location.origin === origin;
        } catch {
            return false;
        }
    }

    function isVisible(element) {
        if (!element || element.disabled || element.readOnly) return false;
        const rect = element.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) return false;
        const style = window.getComputedStyle(element);
        return style.visibility !== "hidden" && style.display !== "none";
    }

    // For a click: the field must also be clearly visible, not a transparent field laid
    // over something else. Opacity multiplies down the tree, so check every ancestor.
    function isClearlyVisible(element) {
        if (!isVisible(element)) return false;
        let opacity = 1;
        for (let node = element; node; node = node.parentElement) {
            const value = parseFloat(window.getComputedStyle(node).opacity);
            if (!Number.isNaN(value)) opacity *= value;
            if (opacity < 0.5) return false;
        }
        return true;
    }

    function setValue(input, value) {
        input.focus();
        input.value = value;
        input.dispatchEvent(new Event("input", { bubbles: true }));
        input.dispatchEvent(new Event("change", { bubbles: true }));
        input.blur();
    }

    function findUsernameField(passwordField, scope) {
        const candidates = [...scope.querySelectorAll(
            'input[type="text"], input[type="email"], input:not([type])'
        )].filter(isVisible);

        let usernameField = null;
        for (const candidate of candidates) {
            if (passwordField.compareDocumentPosition(candidate) & Node.DOCUMENT_POSITION_PRECEDING) {
                usernameField = candidate;
            }
        }
        return usernameField;
    }

    // Concurrent callers share one request instead of each asking KeePassXC.
    let pendingLookup = null;

    function fetchLogins() {
        if (knownEntries !== null) return Promise.resolve(knownEntries);
        if (pendingLookup) return pendingLookup;
        pendingLookup = (async () => {
            try {
                const response = await browser.runtime.sendMessage({
                    id: ++requestId,
                    action: "get-logins",
                    url: window.location.href,
                });
                if (!response?.success) return null;
                knownEntries = response.result?.entries ?? [];
                return knownEntries;
            } catch {
                return null;
            } finally {
                pendingLookup = null;
            }
        })();
        return pendingLookup;
    }

    // -- Credential autofill --

    function findLoginFields() {
        const passwordField = [...document.querySelectorAll('input[type="password"]')].find(isVisible);
        if (!passwordField) return null;
        const usernameField = findUsernameField(passwordField, passwordField.form ?? document);
        return { usernameField, passwordField };
    }

    // Fills the best match into empty login fields. `stillWanted` is checked again
    // after the lookup, in case the setting was turned off meanwhile.
    async function fillLogin(fields, stillWanted) {
        const entries = await fetchLogins();
        if (!entries || !stillWanted()) return;
        if (filledFields.has(fields.passwordField) || fields.passwordField.value) return;

        const entry = entries.find((candidate) => !candidate.expired) ?? entries[0];
        if (!entry) return;

        if (fields.usernameField && !fields.usernameField.value) {
            setValue(fields.usernameField, entry.login);
        }
        setValue(fields.passwordField, entry.password);
        filledFields.add(fields.passwordField);
    }

    async function attemptAutofill() {
        // Checked before asking KeePassXC: where nothing may be filled, the page
        // gets no passwords at all (and KeePassXC shows no access prompt).
        if (!autofillOnLoad || !mayFillWithoutPopup()) return;
        const fields = findLoginFields();
        if (!fields || filledFields.has(fields.passwordField)) return;
        if (fields.passwordField.value) return;

        await fillLogin(fields, () => autofillOnLoad);
    }

    // -- TOTP autofill --

    function findTotpField() {
        const selector = 'input[autocomplete="one-time-code"], '
            + 'input[name*="otp" i], input[id*="otp" i], '
            + 'input[name*="2fa" i], input[id*="2fa" i]';
        return [...document.querySelectorAll(selector)]
            .filter((input) => input.type !== "password" && input.type !== "hidden")
            .find(isVisible);
    }

    async function fillTotp(field, stillWanted) {
        const entries = await fetchLogins();
        const entry = (entries ?? []).find((candidate) => candidate.totp);
        if (!entry || !stillWanted()) return;
        if (filledFields.has(field) || field.value) return;

        setValue(field, entry.totp);
        filledFields.add(field);
    }

    async function attemptTotpFill() {
        if (!autofillOnLoad || !mayFillWithoutPopup()) return;
        const field = findTotpField();
        if (!field || filledFields.has(field) || field.value) return;

        await fillTotp(field, () => autofillOnLoad);
    }

    // -- Fill on click into a login field --

    // Listens to pointerdown, not click: Safari reports element.click() from a page
    // script as isTrusted, but that never fires pointerdown. A pointerdown a script
    // creates itself is always untrusted. Only the primary button counts.
    function handlePointerDown(event) {
        if (!event.isTrusted || event.button !== 0 || !fillOnClick) return;
        const target = event.target;
        if (!target || target.tagName !== "INPUT" || target.value) return;
        if (filledFields.has(target) || !mayFillWithoutPopup()) return;
        if (!isClearlyVisible(target)) return;

        const fields = findLoginFields();
        if (fields && (target === fields.passwordField || target === fields.usernameField)) {
            if (filledFields.has(fields.passwordField) || fields.passwordField.value) return;
            if (!isClearlyVisible(fields.passwordField)) return;
            fillLogin(fields, () => fillOnClick);
            return;
        }
        if (target === findTotpField()) {
            fillTotp(target, () => fillOnClick);
        }
    }

    document.addEventListener("pointerdown", handlePointerDown, true);

    // -- Save / update on submit --

    function handleSubmit(event) {
        const form = event.target;
        if (!(form instanceof HTMLFormElement)) return;

        const passwordField = [...form.querySelectorAll('input[type="password"]')].find(isVisible);
        if (!passwordField || !passwordField.value) return;

        const usernameField = findUsernameField(passwordField, form);
        const login = usernameField?.value ?? "";
        const password = passwordField.value;

        // The background asks KeePassXC whether this is new, an update or already
        // saved (then the result is null and no banner is shown).
        browser.runtime.sendMessage({
            id: ++requestId,
            action: "queue-save",
            login,
            password,
        }).then((response) => {
            const pending = response?.success ? response.result : null;
            if (pending) showSaveBanner(pending.login, pending.isUpdate);
        }).catch(() => {
            // Page is navigating away; the request already left the page.
        });
    }

    document.addEventListener("submit", handleSubmit, true);

    // -- Save banner --

    let bannerHost = null;

    // A timeout (or no answer at all) doesn't mean the save failed: KeePassXC may
    // still have stored it. Say so instead of claiming an error.
    function saveFailureText(error) {
        if (!error || /timeout/i.test(error)) {
            return browser.i18n.getMessage("save_banner_unclear");
        }
        return browser.i18n.getMessage("save_banner_failed", [error]);
    }

    function removeBanner() {
        bannerHost?.remove();
        bannerHost = null;
    }

    function dismissPendingSave() {
        browser.runtime.sendMessage({ id: ++requestId, action: "dismiss-pending-save" }).catch(() => {});
        removeBanner();
    }

    function showSaveBanner(login, isUpdate) {
        if (window.top !== window) return;
        removeBanner();

        const host = document.createElement("div");
        host.style.cssText = "all: initial; position: fixed; top: 16px; right: 16px; z-index: 2147483647;";
        const shadow = host.attachShadow({ mode: "closed" });

        const style = document.createElement("style");
        style.textContent = `
            .banner {
                display: flex;
                align-items: center;
                gap: 10px;
                max-width: 420px;
                padding: 12px 14px;
                border-radius: 10px;
                background: #f5f5f7;
                color: #1d1d1f;
                box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
                font: 13px/1.4 -apple-system, sans-serif;
            }
            button {
                font: inherit;
                padding: 4px 10px;
                border: none;
                border-radius: 6px;
                cursor: pointer;
                white-space: nowrap;
            }
            .save { background: #0071e3; color: #fff; }
            .dismiss { background: rgba(0, 0, 0, 0.08); color: inherit; }
            @media (prefers-color-scheme: dark) {
                .banner { background: #2c2c2e; color: #f5f5f7; }
                .dismiss { background: rgba(255, 255, 255, 0.15); }
            }
        `;

        const text = document.createElement("span");
        text.textContent = browser.i18n.getMessage(
            isUpdate ? "save_banner_update" : "save_banner_new",
            [login || "?"]
        );

        const saveButton = document.createElement("button");
        saveButton.className = "save";
        saveButton.textContent = browser.i18n.getMessage(
            isUpdate ? "save_banner_button_update" : "save_banner_button_save"
        );
        saveButton.addEventListener("click", async () => {
            const response = await browser.runtime
                .sendMessage({ id: ++requestId, action: "confirm-pending-save" })
                .catch(() => null);
            if (response?.success) {
                removeBanner();
            } else {
                text.textContent = saveFailureText(response?.error);
                saveButton.disabled = true;
                setTimeout(removeBanner, 8000);
            }
        });

        const dismissButton = document.createElement("button");
        dismissButton.className = "dismiss";
        dismissButton.textContent = browser.i18n.getMessage("save_banner_dismiss");
        dismissButton.addEventListener("click", dismissPendingSave);

        const banner = document.createElement("div");
        banner.className = "banner";
        banner.append(text, saveButton, dismissButton);
        shadow.append(style, banner);
        (document.body ?? document.documentElement).append(host);
        bannerHost = host;

        setTimeout(() => {
            if (bannerHost === host) dismissPendingSave();
        }, 60 * 1000);
    }

    async function checkPendingSave() {
        if (window.top !== window) return;
        try {
            const response = await browser.runtime.sendMessage({
                id: ++requestId,
                action: "get-pending-save",
                url: window.location.href,
            });
            const pending = response?.result;
            if (pending) showSaveBanner(pending.login, pending.isUpdate);
        } catch {
            // Extension context gone (e.g. during navigation).
        }
    }

    checkPendingSave();

    // -- Fill on demand (entry picker in the popup) --

    browser.runtime.onMessage.addListener((request) => {
        if (request?.action !== "fill-credentials") return;
        // tabs.sendMessage reaches every frame. The entry was chosen for the tab's URL,
        // so only fill in frames of that same origin, never in cross-origin iframes.
        try {
            if (new URL(request.url).origin !== window.location.origin) return;
        } catch {
            return;
        }
        const fields = findLoginFields();
        if (!fields) return;
        if (fields.usernameField) {
            setValue(fields.usernameField, request.login ?? "");
        }
        setValue(fields.passwordField, request.password ?? "");
        filledFields.add(fields.passwordField);
        return Promise.resolve({ success: true });
    });

    function scan() {
        if (window.location.href !== lastHref) {
            lastHref = window.location.href;
            knownEntries = null;
        }
        attemptAutofill();
        attemptTotpFill();
    }

    // Autofill on page load is off unless it was turned on in the popup, fill on click
    // is on unless it was turned off. If the settings can't be read, nothing is filled
    // without the popup.
    async function readSettings() {
        try {
            const stored = await browser.storage.local.get(["autofillOnLoad", "fillOnClick"]);
            autofillOnLoad = stored.autofillOnLoad === true;
            fillOnClick = stored.fillOnClick !== false;
        } catch {
            // both stay off
        }
    }
    readSettings().then(scan);

    // storage.onChanged may not exist in every context, so it is optional here.
    browser.storage?.onChanged?.addListener((changes, area) => {
        if (area !== "local") return;
        if (changes.fillOnClick) {
            fillOnClick = changes.fillOnClick.newValue !== false;
        }
        if (changes.autofillOnLoad) {
            const wasOn = autofillOnLoad;
            autofillOnLoad = changes.autofillOnLoad.newValue === true;
            // Turned on while the page is open: nothing else would trigger a fill.
            if (autofillOnLoad && !wasOn) scan();
        }
    });

    let debounce = null;
    const observer = new MutationObserver(() => {
        clearTimeout(debounce);
        debounce = setTimeout(scan, 400);
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
})();
