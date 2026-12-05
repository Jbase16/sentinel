import Foundation

enum SentinelBackgroundAutomation {
    static var enabled: Bool {
        ProcessInfo.processInfo.environment["SENTINEL_BACKGROUND_AUTOMATION"] == "1"
    }
}

enum GhostJavaScript {
    static func stringLiteral(_ value: String) throws -> String {
        String(decoding: try JSONEncoder().encode(value), as: UTF8.self)
    }

    static func selector(_ selector: [String: String]) throws -> String {
        let value = try stringLiteral(selector["value"] ?? "")

        switch selector["by"] ?? "" {
        case "css":
            return "document.querySelector(\(value))"
        case "name":
            return "document.getElementsByName(\(value)).item(0)"
        case "placeholder":
            return "Array.from(document.querySelectorAll('input,textarea')).find(el => el.placeholder === \(value))"
        case "text":
            return """
            Array.from(document.querySelectorAll('*')).reverse().find(el => {
                if (el.textContent.trim() !== \(value)) return false;
                let rect = el.getBoundingClientRect();
                return rect.width > 0 && rect.height > 0;
            })
            """
        default:
            return "document.querySelector(\(value))"
        }
    }

    /// Background mode uses DOM events, which cannot grant transient browser
    /// user activation. Callers must fail closed if a page requires a trusted
    /// gesture instead of activating the macOS app as a fallback.
    static func backgroundClick(_ selector: [String: String]) throws -> String {
        let target = try self.selector(selector)
        return """
        (() => {
            const el = \(target);
            if (!(el instanceof HTMLElement) || !el.isConnected
                || typeof el.click !== 'function' || el.disabled === true
                || el.getAttribute('aria-disabled') === 'true'
                || el.closest('[inert]')) return false;
            const rect = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            if (rect.width <= 0 || rect.height <= 0
                || style.display === 'none' || style.visibility === 'hidden'
                || style.pointerEvents === 'none') return false;
            const hit = document.elementFromPoint(
                rect.left + rect.width / 2, rect.top + rect.height / 2);
            if (!hit || (hit !== el && !el.contains(hit))) return false;
            el.click();
            return true;
        })()
        """
    }

    static func backgroundScrollIntoView(_ selector: [String: String]) throws -> String {
        guard selector.count == 2,
              selector["by"] == "css",
              let css = selector["value"],
              !css.isEmpty, css.utf8.count <= 2048,
              css.unicodeScalars.allSatisfy({ $0.value >= 32 && $0.value != 127 }) else {
            throw NSError(domain: "SND", code: 400, userInfo: [
                NSLocalizedDescriptionKey: "Background scroll selector is invalid"
            ])
        }
        let literal = try stringLiteral(css)
        return """
        (() => {
            const matches = document.querySelectorAll(\(literal));
            if (matches.length !== 1) return false;
            const el = matches[0];
            if (!(el instanceof HTMLElement) || !el.isConnected
                || el.tagName !== 'BUTTON' || el.type !== 'button'
                || el.disabled === true || el.getAttribute('aria-disabled') === 'true'
                || el.closest('[inert]')
                || typeof el.scrollIntoView !== 'function') return false;
            const before = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            if (before.width <= 0 || before.height <= 0
                || style.display === 'none' || style.visibility === 'hidden'
                || style.pointerEvents === 'none') return false;
            el.scrollIntoView({behavior: 'instant', block: 'center', inline: 'nearest'});
            const rect = el.getBoundingClientRect();
            const x = rect.left + rect.width / 2;
            const y = rect.top + rect.height / 2;
            if (x < 0 || y < 0 || x >= window.innerWidth || y >= window.innerHeight)
                return false;
            const hit = document.elementFromPoint(x, y);
            return !!hit && (hit === el || el.contains(hit));
        })()
        """
    }

    static func backgroundFill(_ selector: [String: String], value: String) throws -> String {
        let target = try self.selector(selector)
        let desired = try stringLiteral(value)
        return """
        (() => {
            const el = \(target);
            if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)
                || !el.isConnected || el.disabled || el.readOnly
                || el.closest('[inert]')) return false;
            if (el instanceof HTMLInputElement && ![
                'text', 'email', 'password', 'search', 'tel', 'url', 'number',
                'date', 'datetime-local', 'month', 'time', 'week'
            ].includes(el.type)) return false;
            const rect = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            if (rect.width <= 0 || rect.height <= 0
                || style.display === 'none' || style.visibility === 'hidden'
                || style.pointerEvents === 'none') return false;
            const hit = document.elementFromPoint(
                rect.left + rect.width / 2, rect.top + rect.height / 2);
            if (!hit || (hit !== el && !el.contains(hit))) return false;
            const proto = el instanceof HTMLTextAreaElement
                ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
            if (typeof setter !== 'function') return false;
            setter.call(el, \(desired));
            el.dispatchEvent(new Event('input', {bubbles: true}));
            el.dispatchEvent(new Event('change', {bubbles: true}));
            return el.value === \(desired);
        })()
        """
    }

    static func backgroundValueMatches(_ selector: [String: String], value: String) throws -> String {
        let target = try self.selector(selector)
        let desired = try stringLiteral(value)
        return """
        (() => {
            const el = \(target);
            return (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)
                && el.isConnected && el.value === \(desired);
        })()
        """
    }
}
