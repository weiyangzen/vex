// SPDX-License-Identifier: Apache-2.0
// Normalized W3C CSSOM, CSSOM View & ResizeObserver surface for VuroWebABI v1.
enum ResizeObserverBoxOptions { "border-box", "content-box", "device-pixel-content-box" };
dictionary CSSStyleSheetInit { USVString baseURL = ""; boolean disabled = false; };
dictionary DOMRectInit {
  unrestricted double x = 0;
  unrestricted double y = 0;
  unrestricted double width = 0;
  unrestricted double height = 0;
};
dictionary ResizeObserverOptions { ResizeObserverBoxOptions box = "content-box"; };
callback ResizeObserverCallback = undefined (sequence<ResizeObserverEntry> entries, ResizeObserver observer);
[Exposed=Window]
interface CSSStyleDeclaration {
  [CEReactions] attribute DOMString cssText;
  readonly attribute unsigned long length;
  getter DOMString item(unsigned long index);
  DOMString getPropertyValue(DOMString property);
  DOMString getPropertyPriority(DOMString property);
  [CEReactions] undefined setProperty(DOMString property, DOMString value, optional DOMString priority = "");
  [CEReactions] DOMString removeProperty(DOMString property);
  readonly attribute CSSRule? parentRule;
  inherit attribute DOMString color;
};
[Exposed=Window]
interface CSSRule {
  const unsigned short STYLE_RULE = 1;
  const unsigned short IMPORT_RULE = 3;
  const unsigned short MEDIA_RULE = 4;
  const unsigned short FONT_FACE_RULE = 5;
  const unsigned short KEYFRAMES_RULE = 7;
  attribute DOMString cssText;
  readonly attribute CSSRule? parentRule;
  readonly attribute CSSStyleSheet? parentStyleSheet;
  readonly attribute unsigned short type;
};
[Exposed=Window]
interface CSSStyleSheet {
  constructor(optional CSSStyleSheetInit options = {});
  readonly attribute DOMString type;
  readonly attribute USVString? href;
  attribute boolean disabled;
  readonly attribute CSSRule? ownerRule;
  [SameObject] readonly attribute FrozenArray<CSSRule> cssRules;
  unsigned long insertRule(DOMString rule, optional unsigned long index = 0);
  undefined deleteRule(unsigned long index);
  Promise<CSSStyleSheet> replace(USVString text);
  undefined replaceSync(USVString text);
  iterable<CSSRule>;
};
[Exposed=(Window,Worker)]
interface DOMRectReadOnly {
  constructor(optional unrestricted double x = 0, optional unrestricted double y = 0, optional unrestricted double width = 0, optional unrestricted double height = 0);
  static DOMRectReadOnly fromRect(optional DOMRectInit other = {});
  readonly attribute unrestricted double x;
  readonly attribute unrestricted double y;
  readonly attribute unrestricted double width;
  readonly attribute unrestricted double height;
  readonly attribute unrestricted double top;
  readonly attribute unrestricted double right;
  readonly attribute unrestricted double bottom;
  readonly attribute unrestricted double left;
};
[Exposed=(Window,Worker)]
interface DOMRect : DOMRectReadOnly {
  constructor(optional unrestricted double x = 0, optional unrestricted double y = 0, optional unrestricted double width = 0, optional unrestricted double height = 0);
  attribute unrestricted double x;
  attribute unrestricted double y;
  attribute unrestricted double width;
  attribute unrestricted double height;
};
[Exposed=Window]
interface ResizeObserverSize {
  readonly attribute unrestricted double inlineSize;
  readonly attribute unrestricted double blockSize;
};
[Exposed=Window]
interface ResizeObserverEntry {
  readonly attribute Element target;
  [SameObject] readonly attribute DOMRectReadOnly contentRect;
  [SameObject] readonly attribute FrozenArray<ResizeObserverSize> borderBoxSize;
  [SameObject] readonly attribute FrozenArray<ResizeObserverSize> contentBoxSize;
};
[Exposed=Window]
interface ResizeObserver {
  constructor(ResizeObserverCallback callback);
  undefined observe(Element target, optional ResizeObserverOptions options = {});
  undefined unobserve(Element target);
  undefined disconnect();
};
partial interface Element {
  [SameObject] readonly attribute CSSStyleDeclaration style;
  DOMRect getBoundingClientRect();
  sequence<DOMRect> getClientRects();
};
