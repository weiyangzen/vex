// SPDX-License-Identifier: Apache-2.0
// Normalized W3C/WHATWG DOM & Events declarative surface for VuroWebABI v1.
typedef double DOMHighResTimeStamp;
callback EventHandler = any (Event event);
callback FrameRequestCallback = undefined (DOMHighResTimeStamp time);
callback TimerHandler = undefined ();
callback VoidFunction = undefined ();
[Exposed=(Window,Worker)]
callback interface EventListener {
  undefined handleEvent(Event event);
};
dictionary EventInit { boolean bubbles = false; boolean cancelable = false; boolean composed = false; };
dictionary CustomEventInit : EventInit { any detail = null; };
dictionary EventListenerOptions { boolean capture = false; };
dictionary AddEventListenerOptions : EventListenerOptions { boolean passive = false; boolean once = false; };
[Exposed=(Window,Worker)]
interface Event {
  constructor(DOMString type, optional EventInit eventInitDict = {});
  const unsigned short NONE = 0;
  const unsigned short CAPTURING_PHASE = 1;
  const unsigned short AT_TARGET = 2;
  const unsigned short BUBBLING_PHASE = 3;
  readonly attribute DOMString type;
  readonly attribute EventTarget? target;
  readonly attribute EventTarget? currentTarget;
  readonly attribute unsigned short eventPhase;
  readonly attribute boolean bubbles;
  readonly attribute boolean cancelable;
  readonly attribute boolean defaultPrevented;
  readonly attribute boolean composed;
  [LegacyUnforgeable] readonly attribute boolean isTrusted;
  readonly attribute DOMHighResTimeStamp timeStamp;
  undefined stopPropagation();
  undefined stopImmediatePropagation();
  undefined preventDefault();
  sequence<EventTarget> composedPath();
};
[Exposed=(Window,Worker)]
interface CustomEvent : Event {
  constructor(DOMString type, optional CustomEventInit eventInitDict = {});
  readonly attribute any detail;
};
[Exposed=(Window,Worker)]
interface EventTarget {
  constructor();
  undefined addEventListener(DOMString type, EventListener? callback, optional (AddEventListenerOptions or boolean) options = {});
  undefined removeEventListener(DOMString type, EventListener? callback, optional (EventListenerOptions or boolean) options = {});
  boolean dispatchEvent(Event event);
};
interface mixin ParentNode {
  [SameObject] readonly attribute FrozenArray<Element> children;
  readonly attribute Element? firstElementChild;
  readonly attribute Element? lastElementChild;
  readonly attribute unsigned long childElementCount;
  [CEReactions] undefined prepend((Node or DOMString)... nodes);
  [CEReactions] undefined append((Node or DOMString)... nodes);
  Element? querySelector(DOMString selectors);
  sequence<Element> querySelectorAll(DOMString selectors);
};
interface mixin ChildNode {
  [CEReactions] undefined before((Node or DOMString)... nodes);
  [CEReactions] undefined after((Node or DOMString)... nodes);
  [CEReactions] undefined replaceWith((Node or DOMString)... nodes);
  [CEReactions] undefined remove();
};
[Exposed=Window]
interface Node : EventTarget {
  const unsigned short ELEMENT_NODE = 1;
  const unsigned short TEXT_NODE = 3;
  const unsigned short COMMENT_NODE = 8;
  const unsigned short DOCUMENT_NODE = 9;
  const unsigned short DOCUMENT_FRAGMENT_NODE = 11;
  readonly attribute unsigned short nodeType;
  readonly attribute DOMString nodeName;
  readonly attribute USVString baseURI;
  readonly attribute boolean isConnected;
  readonly attribute Document? ownerDocument;
  readonly attribute Node? parentNode;
  readonly attribute Node? firstChild;
  readonly attribute Node? lastChild;
  readonly attribute Node? previousSibling;
  readonly attribute Node? nextSibling;
  [SameObject] readonly attribute FrozenArray<Node> childNodes;
  [CEReactions] attribute DOMString? nodeValue;
  [CEReactions] attribute DOMString? textContent;
  boolean hasChildNodes();
  Node cloneNode(optional boolean subtree = false);
  boolean contains(Node? other);
  [CEReactions] Node insertBefore(Node node, Node? child);
  [CEReactions] Node appendChild(Node node);
  [CEReactions] Node replaceChild(Node node, Node child);
  [CEReactions] Node removeChild(Node child);
};
[Exposed=Window]
interface Element : Node {
  readonly attribute DOMString? namespaceURI;
  readonly attribute DOMString localName;
  readonly attribute DOMString tagName;
  [CEReactions] attribute DOMString id;
  [CEReactions] attribute DOMString className;
  [CEReactions] attribute DOMString innerHTML;
  boolean hasAttributes();
  sequence<DOMString> getAttributeNames();
  DOMString? getAttribute(DOMString qualifiedName);
  [CEReactions] undefined setAttribute(DOMString qualifiedName, DOMString value);
  [CEReactions] undefined removeAttribute(DOMString qualifiedName);
  boolean hasAttribute(DOMString qualifiedName);
  [CEReactions] boolean toggleAttribute(DOMString qualifiedName, optional boolean force);
  boolean matches(DOMString selectors);
  Element? closest(DOMString selectors);
};
Element includes ParentNode;
Element includes ChildNode;
[Exposed=Window]
interface Document : Node {
  constructor();
  readonly attribute USVString URL;
  readonly attribute DOMString compatMode;
  readonly attribute DOMString characterSet;
  readonly attribute DOMString contentType;
  readonly attribute Element? documentElement;
  readonly attribute Element? head;
  readonly attribute Element? body;
  [CEReactions] attribute DOMString title;
  [CEReactions] Element createElement(DOMString localName);
  [CEReactions] Element createElementNS(DOMString? namespace, DOMString qualifiedName);
  Node createTextNode(DOMString data);
  Element? getElementById(DOMString elementId);
  sequence<Element> getElementsByTagName(DOMString qualifiedName);
};
partial interface Document {
  readonly attribute Element? activeElement;
  readonly attribute DOMString visibilityState;
  boolean hasFocus();
};
Document includes ParentNode;
[Exposed=Window]
interface Window : EventTarget {
  [LegacyUnforgeable] readonly attribute Document document;
  attribute DOMString name;
  readonly attribute long innerWidth;
  readonly attribute long innerHeight;
  readonly attribute unrestricted double devicePixelRatio;
  readonly attribute boolean isSecureContext;
  readonly attribute USVString origin;
  attribute EventHandler? onload;
  undefined focus();
  undefined blur();
  unsigned long requestAnimationFrame(FrameRequestCallback callback);
  undefined cancelAnimationFrame(unsigned long handle);
  long setTimeout(TimerHandler handler, optional long timeout = 0);
  undefined clearTimeout(optional long id = 0);
  undefined queueMicrotask(VoidFunction callback);
  undefined postMessage(any message, optional USVString targetOrigin = "/");
};
