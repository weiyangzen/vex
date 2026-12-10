// VURO WebIDL Specification: Fetch & Zero-Copy Byte Streams
// Maps Promise<T> -> effect(async), stream mutations -> effect(io), queries -> effect(pure).

enum StreamState {
    "readable",
    "locked",
    "closed",
    "errored"
};

dictionary RequestInit {
    DOMString method;
    unsigned long timeoutMs;
    boolean keepalive;
    boolean credentials;
};

dictionary ResponseMeta {
    unsigned short status;
    boolean ok;
    unsigned long long contentLength;
    DOMString contentType;
};

interface ReadableByteStream {
    [Pure] readonly attribute StreamState state;
    [Pure] unsigned long bufferedBytes();
    Promise<Uint8Array> readChunk(unsigned long maxBytes);
    void cancelStream(unsigned long reasonCode);
};

interface FetchClient {
    Promise<ResponseMeta> fetchMeta(DOMString url, RequestInit init);
    Promise<ReadableByteStream> openBodyStream(DOMString url, RequestInit init);
    [Pure] boolean isUrlAllowed(DOMString url);
};
