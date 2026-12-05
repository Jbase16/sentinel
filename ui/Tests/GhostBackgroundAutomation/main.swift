// Run with:
// xcrun swiftc -parse-as-library ui/Sources/Core/GhostJavaScript.swift \
//   ui/Tests/GhostBackgroundAutomation/main.swift -framework JavaScriptCore \
//   -o /tmp/sentinel-background-automation-test && /tmp/sentinel-background-automation-test
import Foundation
import JavaScriptCore

@main
struct GhostBackgroundAutomationTest {
    static func main() throws {
        let context = JSContext()!
        context.evaluateScript("""
            class HTMLElement {
                constructor() {
                    this.isConnected = true;
                    this.disabled = false;
                    this.readOnly = false;
                    this.style = {display: 'block', visibility: 'visible', pointerEvents: 'auto'};
                    this.events = [];
                }
                getAttribute() { return null; }
                closest() { return null; }
                getBoundingClientRect() { return {left: 0, top: 0, width: 100, height: 30}; }
                contains(other) { return other === this; }
                dispatchEvent(event) { this.events.push(event.type); return true; }
            }
            class HTMLInputElement extends HTMLElement {}
            class HTMLTextAreaElement extends HTMLElement {}
            Object.defineProperty(HTMLInputElement.prototype, 'value', {
                get() { return this.nativeValue || ''; },
                set(value) { this.nativeValue = value; }
            });
            Object.defineProperty(HTMLTextAreaElement.prototype, 'value', {
                get() { return this.nativeValue || ''; },
                set(value) { this.nativeValue = value; }
            });
            function Event(type, options) { this.type = type; this.bubbles = options.bubbles; }
            const input = new HTMLInputElement();
            input.type = 'text';
            Object.defineProperty(input, 'value', {
                get() { return this.nativeValue || ''; },
                set(value) { this.ownSetterCalls = (this.ownSetterCalls || 0) + 1; this.nativeValue = value; }
            });
            const button = new HTMLElement();
            button.clickCount = 0;
            button.click = function() { this.clickCount += 1; };
            const document = {
                blocked: false,
                duplicate: false,
                querySelector(selector) {
                    if (selector === '#field') return input;
                    if (selector === '#button') return button;
                    return null;
                },
                querySelectorAll(selector) {
                    if (selector === '#button')
                        return this.duplicate ? [button, button] : [button];
                    return [];
                },
                elementFromPoint() { return this.blocked ? null : this.target; }
            };
            document.target = input;
            const window = {innerWidth: 500, innerHeight: 400};
            function getComputedStyle(element) { return element.style; }
        """)
        precondition(context.exception == nil)

        let field = ["by": "css", "value": "#field"]
        let value = "one\"'\\two\nthree"
        let fillScript = try GhostJavaScript.backgroundFill(field, value: value)
        precondition(context.evaluateScript(fillScript)?.toBool() == true)
        precondition(context.exception == nil)
        precondition(context.evaluateScript("input.value")?.toString() == value)
        precondition(context.evaluateScript("input.ownSetterCalls === undefined")?.toBool() == true)
        precondition(context.evaluateScript("input.events.join(',')")?.toString() == "input,change")
        context.evaluateScript("document.blocked = true")
        precondition(context.evaluateScript(fillScript)?.toBool() == false)
        context.evaluateScript("document.blocked = false")
        let matchingScript = try GhostJavaScript.backgroundValueMatches(field, value: value)
        let wrongScript = try GhostJavaScript.backgroundValueMatches(field, value: "wrong")
        precondition(context.evaluateScript(matchingScript)?.toBool() == true)
        precondition(context.evaluateScript(wrongScript)?.toBool() == false)
        context.evaluateScript("input.type = 'checkbox'")
        precondition(context.evaluateScript(fillScript)?.toBool() == false)
        context.evaluateScript("input.type = 'text'; input.style.pointerEvents = 'none'")
        precondition(context.evaluateScript(fillScript)?.toBool() == false)
        context.evaluateScript("input.style.pointerEvents = 'auto'")
        precondition(context.evaluateScript("input.events.join(',')")?.toString() == "input,change")

        let button = ["by": "css", "value": "#button"]
        let clickScript = try GhostJavaScript.backgroundClick(button)
        context.evaluateScript("document.target = button")
        precondition(context.evaluateScript(clickScript)?.toBool() == true)
        precondition(context.evaluateScript("button.clickCount")?.toInt32() == 1)
        context.evaluateScript("button.disabled = true")
        precondition(context.evaluateScript(clickScript)?.toBool() == false)
        precondition(context.evaluateScript("button.clickCount")?.toInt32() == 1)
        context.evaluateScript("button.disabled = false; button.style.pointerEvents = 'none'")
        precondition(context.evaluateScript(clickScript)?.toBool() == false)
        precondition(context.evaluateScript("button.clickCount")?.toInt32() == 1)
        context.evaluateScript("button.style.pointerEvents = 'auto'; document.blocked = true")
        precondition(context.evaluateScript(clickScript)?.toBool() == false)
        precondition(context.evaluateScript("button.clickCount")?.toInt32() == 1)

        context.evaluateScript("""
            document.blocked = false;
            button.tagName = 'BUTTON';
            button.type = 'button';
            button.top = 600;
            button.getBoundingClientRect = function() {
                return {left: 0, top: this.top, width: 100, height: 30};
            };
            button.scrollCount = 0;
            button.scrollIntoView = function() {
                this.scrollCount += 1;
                this.top = 40;
            };
        """)
        let scrollScript = try GhostJavaScript.backgroundScrollIntoView(button)
        precondition(context.evaluateScript(scrollScript)?.toBool() == true)
        precondition(context.evaluateScript("button.scrollCount")?.toInt32() == 1)
        precondition(context.evaluateScript("button.clickCount")?.toInt32() == 1)
        context.evaluateScript("document.duplicate = true")
        precondition(context.evaluateScript(scrollScript)?.toBool() == false)
        context.evaluateScript("document.duplicate = false; document.blocked = true")
        precondition(context.evaluateScript(scrollScript)?.toBool() == false)
        context.evaluateScript("document.blocked = false; button.type = 'submit'")
        precondition(context.evaluateScript(scrollScript)?.toBool() == false)
        precondition(context.evaluateScript("button.scrollCount")?.toInt32() == 2)
        do {
            _ = try GhostJavaScript.backgroundScrollIntoView(
                ["by": "text", "value": "Delete Workplace"]
            )
            preconditionFailure("non-CSS background scroll must be refused")
        } catch {}
    }
}
