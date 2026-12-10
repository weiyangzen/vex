// SPDX-License-Identifier: Apache-2.0
// Normalized W3C Async Clipboard [SecureContext] API surface for VuroWebABI v1.
enum PresentationStyle { "unspecified", "inline", "attachment" };
typedef (DOMString or Blob) ClipboardItemData;
typedef sequence<ClipboardItem> ClipboardItems;
dictionary ClipboardItemOptions { PresentationStyle presentationStyle = "unspecified"; };
[Exposed=Window, SecureContext]
interface ClipboardItem {
  constructor(record<DOMString, Promise<ClipboardItemData>> items, optional ClipboardItemOptions options = {});
  readonly attribute PresentationStyle presentationStyle;
  readonly attribute FrozenArray<DOMString> types;
  Promise<Blob> getType(DOMString type);
  static boolean supports(DOMString type);
};
[Exposed=Window, SecureContext]
interface Clipboard : EventTarget {
  Promise<ClipboardItems> read();
  Promise<DOMString> readText();
  Promise<undefined> write(ClipboardItems data);
  Promise<undefined> writeText(DOMString data);
};
partial interface Window {
  [SecureContext, SameObject] readonly attribute Clipboard clipboard;
};
