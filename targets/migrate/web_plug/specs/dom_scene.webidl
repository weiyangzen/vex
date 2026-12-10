// VURO WebIDL Specification: DOM & Native Compositor Scene Bridge
// Targets both Chrome/Safari/Firefox Wasm host glue and future native VURO browser C-ABI.

enum NodeKind {
    "root",
    "container",
    "text",
    "canvas",
    "image"
};

dictionary NodeRect {
    float x;
    float y;
    float width;
    float height;
    long zIndex;
};

dictionary PatchCommand {
    unsigned long nodeIdx;
    float x;
    float y;
    unsigned long styleAndHash;
};

interface SceneNode {
    [Pure] readonly attribute unsigned long id;
    [Pure] readonly attribute NodeKind kind;
    [Pure] NodeRect getBounds();
    void setStyleFlags(unsigned long flags);
    void setTextContent(DOMString text);
};

interface DomSceneBridge {
    SceneNode createNode(NodeKind kind, long parentIdx);
    void appendChild(SceneNode parent, SceneNode child);
    void detachNode(SceneNode node);
    [Pure] unsigned long liveNodeCount();
    unsigned long commitPatchBuffer(Uint32Array patches, unsigned long patchCount);
    Promise<unsigned long> requestAnimationFrame(double timestampMs);
};
