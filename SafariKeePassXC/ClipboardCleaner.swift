//
//  ClipboardCleaner.swift
//  SafariKeePassXC
//
//  Clears a copied password or TOTP code from the clipboard after a while.
//  The extension popup can't do it: it closes as soon as the user clicks into
//  the page to paste. The popup asks for this right after copying.
//
//  The clipboard's content is never read, only its change count: reading the
//  general pasteboard would make macOS ask the user for permission. If anything
//  else gets copied in the meantime, the count changes and nothing is cleared.
//

import AppKit

@MainActor
enum ClipboardCleaner {

    nonisolated static let defaultDelay: Duration = .seconds(30)

    // Tests pass their own pasteboard and a short delay.
    static func clearLater(
        pasteboard: NSPasteboard = .general,
        after delay: Duration = defaultDelay
    ) {
        // Any later copy, by the user or another app, bumps the change count.
        let changeCount = pasteboard.changeCount
        Task { @MainActor in
            try? await Task.sleep(for: delay)
            guard pasteboard.changeCount == changeCount else { return }
            pasteboard.clearContents()
        }
    }
}
