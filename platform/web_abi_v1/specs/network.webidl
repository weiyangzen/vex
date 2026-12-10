// SPDX-License-Identifier: Apache-2.0
// Normalized WHATWG/W3C Fetch, Streams, WebSocket & WebTransport surface for VuroWebABI v1.
dictionary BlobPropertyBag { DOMString type = ""; };
[Exposed=(Window,Worker)]
interface Blob {
  constructor(optional sequence<(ArrayBuffer or Uint8Array or Blob or USVString)> blobParts = [], optional BlobPropertyBag options = {});
  readonly attribute unsigned long long size;
  readonly attribute DOMString type;
  Blob slice(optional [Clamp] long long start = 0, optional [Clamp] long long end, optional DOMString contentType = "");
  ReadableStream stream();
  Promise<USVString> text();
  Promise<ArrayBuffer> arrayBuffer();
  Promise<Uint8Array> bytes();
};
typedef (sequence<sequence<ByteString>> or record<ByteString, ByteString>) HeadersInit;
typedef (ReadableStream or Blob or ArrayBuffer or Uint8Array or USVString) BodyInit;
typedef (Request or USVString) RequestInfo;
enum RequestMode { "navigate", "same-origin", "no-cors", "cors" };
enum RequestCredentials { "omit", "same-origin", "include" };
enum RequestCache { "default", "no-store", "reload", "no-cache", "force-cache" };
enum RequestRedirect { "follow", "error", "manual" };
enum ResponseType { "basic", "cors", "default", "error", "opaque" };
enum BinaryType { "blob", "arraybuffer" };
enum WebTransportCongestionControl { "default", "throughput", "low-latency" };
dictionary RequestInit {
  ByteString method = "GET";
  HeadersInit headers;
  BodyInit? body = null;
  RequestMode mode = "cors";
  RequestCredentials credentials = "same-origin";
  RequestCache cache = "default";
  RequestRedirect redirect = "follow";
  DOMString integrity = "";
  boolean keepalive = false;
};
dictionary ResponseInit { unsigned short status = 200; ByteString statusText = ""; HeadersInit headers; };
dictionary ReadableStreamReadResult { any value; required boolean done; };
dictionary ReadableStreamGetReaderOptions { DOMString mode = "default"; };
dictionary WebTransportHash { DOMString algorithm = "sha-256"; Uint8Array value; };
dictionary WebTransportOptions {
  boolean allowPooling = false;
  boolean requireUnreliable = false;
  sequence<WebTransportHash> serverCertificateHashes = [];
  WebTransportCongestionControl congestionControl = "default";
};
dictionary WebTransportCloseInfo { unsigned long closeCode = 0; USVString reason = ""; };
[Exposed=(Window,Worker)]
interface Headers {
  constructor(optional HeadersInit init);
  undefined append(ByteString name, ByteString value);
  undefined delete(ByteString name);
  ByteString? get(ByteString name);
  sequence<ByteString> getSetCookie();
  boolean has(ByteString name);
  undefined set(ByteString name, ByteString value);
  iterable<ByteString, ByteString>;
};
interface mixin Body {
  readonly attribute boolean bodyUsed;
  Promise<ArrayBuffer> arrayBuffer();
  Promise<Blob> blob();
  Promise<Uint8Array> bytes();
  Promise<any> json();
  Promise<USVString> text();
};
[Exposed=(Window,Worker)]
interface Request {
  constructor(RequestInfo input, optional RequestInit init = {});
  readonly attribute ByteString method;
  readonly attribute USVString url;
  [SameObject] readonly attribute Headers headers;
  readonly attribute RequestMode mode;
  readonly attribute RequestCredentials credentials;
  readonly attribute RequestCache cache;
  readonly attribute RequestRedirect redirect;
  readonly attribute DOMString integrity;
  readonly attribute boolean keepalive;
  Request clone();
};
Request includes Body;
[Exposed=(Window,Worker)]
interface Response {
  constructor(optional BodyInit? body = null, optional ResponseInit init = {});
  static Response error();
  static Response redirect(USVString url, optional unsigned short status = 302);
  readonly attribute ResponseType type;
  readonly attribute USVString url;
  readonly attribute boolean redirected;
  readonly attribute unsigned short status;
  readonly attribute ByteString statusText;
  readonly attribute boolean ok;
  [SameObject] readonly attribute Headers headers;
  readonly attribute ReadableStream? body;
  Response clone();
};
Response includes Body;
interface mixin WindowOrWorkerFetch {
  Promise<Response> fetch(RequestInfo input, optional RequestInit init = {});
};
Window includes WindowOrWorkerFetch;
[Exposed=(Window,Worker)]
interface ReadableStreamDefaultReader {
  readonly attribute Promise<undefined> closed;
  Promise<ReadableStreamReadResult> read();
  undefined releaseLock();
  Promise<undefined> cancel(optional any reason);
};
[Exposed=(Window,Worker)]
interface ReadableStream {
  readonly attribute boolean locked;
  Promise<undefined> cancel(optional any reason);
  ReadableStreamDefaultReader getReader(optional ReadableStreamGetReaderOptions options = {});
  Promise<undefined> pipeTo(WritableStream destination);
  sequence<ReadableStream> tee();
  async iterable<any>;
};
[Exposed=(Window,Worker)]
interface WritableStreamDefaultWriter {
  readonly attribute Promise<undefined> closed;
  readonly attribute unrestricted double? desiredSize;
  readonly attribute Promise<undefined> ready;
  Promise<undefined> abort(optional any reason);
  Promise<undefined> close();
  undefined releaseLock();
  Promise<undefined> write(optional any chunk);
};
[Exposed=(Window,Worker)]
interface WritableStream {
  readonly attribute boolean locked;
  Promise<undefined> abort(optional any reason);
  Promise<undefined> close();
  WritableStreamDefaultWriter getWriter();
};
[Exposed=(Window,Worker)]
interface WebSocket : EventTarget {
  const unsigned short CONNECTING = 0;
  const unsigned short OPEN = 1;
  const unsigned short CLOSING = 2;
  const unsigned short CLOSED = 3;
  constructor(USVString url, optional (DOMString or sequence<DOMString>) protocols = []);
  readonly attribute USVString url;
  readonly attribute unsigned short readyState;
  readonly attribute unsigned long long bufferedAmount;
  readonly attribute DOMString extensions;
  readonly attribute DOMString protocol;
  attribute BinaryType binaryType;
  undefined close(optional [Clamp] unsigned short code = 1000, optional USVString reason = "");
  undefined send((ArrayBuffer or Uint8Array or Blob or USVString) data);
};
[Exposed=(Window,Worker), SecureContext]
interface WebTransportBidirectionalStream {
  readonly attribute ReadableStream readable;
  readonly attribute WritableStream writable;
};
[Exposed=(Window,Worker), SecureContext]
interface WebTransport {
  constructor(USVString url, optional WebTransportOptions options = {});
  readonly attribute Promise<undefined> ready;
  readonly attribute Promise<WebTransportCloseInfo> closed;
  readonly attribute ReadableStream incomingBidirectionalStreams;
  readonly attribute ReadableStream incomingUnidirectionalStreams;
  undefined close(optional WebTransportCloseInfo closeInfo = {});
  Promise<WebTransportBidirectionalStream> createBidirectionalStream();
  Promise<WritableStream> createUnidirectionalStream();
};
