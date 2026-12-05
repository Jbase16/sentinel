# Background native browser automation

Set `SENTINEL_BACKGROUND_AUTOMATION=1` in the SentinelForge app process for
owned native acceptance runs that must leave the operator's other windows in
front. This opt-in mode orders Sentinel windows behind the current workspace.
The ordinary app launch, mouse, and keyboard behavior remains the default.

In this mode, Ghost browser `fill` uses the native DOM value setter, emits
bubbling `input` and `change` events, and checks the exact field value again
after the page has processed those events. It accepts visible, enabled text
inputs and textareas; unsupported or covered controls fail. `click` dispatches
a DOM click to a visible, enabled, uncovered target. Neither operation falls
back to activating the macOS app or posting hardware events.

DOM events cannot grant transient browser user activation and are not trusted
hardware events. A site requiring a trusted gesture, popup permission, or
other browser user-activation behavior may reject the action. The caller must
observe the expected page or network outcome and treat its absence as failure;
background mode does not bypass that requirement.

Focused script check:

```sh
xcrun swiftc -parse-as-library ui/Sources/Core/GhostJavaScript.swift \
  ui/Tests/GhostBackgroundAutomation/main.swift -framework JavaScriptCore \
  -o /tmp/sentinel-background-automation-test
/tmp/sentinel-background-automation-test
```

That check exercises the generated scripts in JavaScriptCore. It does not
prove macOS window ordering or WKWebView behavior. A native acceptance run
must record the frontmost app before launch, after launch, and after browser
actions; the same non-Sentinel app must remain frontmost throughout.
