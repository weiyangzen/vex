// SPDX-License-Identifier: Apache-2.0
// Normalized W3C WebGPU [SecureContext] declarative surface for VuroWebABI v1.
typedef [EnforceRange] unsigned long long GPUSize64;
typedef [EnforceRange] unsigned long GPUSize32;
// Standard unsigned-long vertex-slot/coordinate aliases and element-index format enum.
typedef [EnforceRange] unsigned long GPUVertexSlot32;
typedef [EnforceRange] unsigned long GPUCoord32;
typedef unsigned long GPUFlagsConstant;
typedef [EnforceRange] unsigned long GPUBufferUsageFlags;
typedef [EnforceRange] unsigned long GPUTextureUsageFlags;
typedef [EnforceRange] unsigned long GPUShaderStageFlags;
enum GPUPowerPreference { "low-power", "high-performance" };
enum GPUTextureFormat { "r8unorm", "rgba8unorm", "rgba8unorm-srgb", "bgra8unorm", "rgba16float", "depth24plus" };
enum GPUTextureDimension { "1d", "2d", "3d" };
enum GPUBufferMapState { "unmapped", "pending", "mapped" };
enum GPUElementFormat { "uint16", "uint32" };
enum GPULoadOp { "load", "clear" };
enum GPUStoreOp { "store", "discard" };
dictionary GPUColorDict { required double r; required double g; required double b; required double a; };
dictionary GPUExtent3DDict {
  required GPUCoord32 width;
  GPUCoord32 height = 1;
  GPUCoord32 depthOrArrayLayers = 1;
};
typedef (sequence<double> or GPUColorDict) GPUColor;
typedef (sequence<GPUCoord32> or GPUExtent3DDict) GPUExtent3D;
dictionary GPUObjectDescriptorBase { USVString label = ""; };
dictionary GPURequestAdapterOptions { GPUPowerPreference powerPreference; boolean forceFallbackAdapter = false; };
dictionary GPUDeviceDescriptor : GPUObjectDescriptorBase {
  sequence<DOMString> requiredFeatures = [];
  record<DOMString, GPUSize64> requiredLimits = {};
};
dictionary GPUBufferDescriptor : GPUObjectDescriptorBase {
  required GPUSize64 size;
  required GPUBufferUsageFlags usage;
  boolean mappedAtCreation = false;
};
dictionary GPUTextureDescriptor : GPUObjectDescriptorBase {
  required GPUExtent3D size;
  GPUCoord32 mipLevelCount = 1;
  GPUSize32 sampleCount = 1;
  GPUTextureDimension dimension = "2d";
  required GPUTextureFormat format;
  required GPUTextureUsageFlags usage;
};
dictionary GPUShaderModuleDescriptor : GPUObjectDescriptorBase { required USVString code; };
dictionary GPUCommandEncoderDescriptor : GPUObjectDescriptorBase {};
dictionary GPUCommandBufferDescriptor : GPUObjectDescriptorBase {};
dictionary GPURenderPassColorAttachment {
  required GPUTextureView view;
  GPUColor clearValue;
  required GPULoadOp loadOp;
  required GPUStoreOp storeOp;
};
dictionary GPURenderPassDescriptor : GPUObjectDescriptorBase { required sequence<GPURenderPassColorAttachment> colorAttachments; };
[Exposed=(Window,Worker), SecureContext]
namespace GPUBufferUsage {
  const GPUFlagsConstant MAP_READ = 0x0001;
  const GPUFlagsConstant MAP_WRITE = 0x0002;
  const GPUFlagsConstant COPY_SRC = 0x0004;
  const GPUFlagsConstant COPY_DST = 0x0008;
  const GPUFlagsConstant INDEX = 0x0010;
  const GPUFlagsConstant VERTEX = 0x0020;
  const GPUFlagsConstant UNIFORM = 0x0040;
  const GPUFlagsConstant STORAGE = 0x0080;
};
[Exposed=(Window,Worker), SecureContext]
namespace GPUTextureUsage {
  const GPUFlagsConstant COPY_SRC = 0x01;
  const GPUFlagsConstant COPY_DST = 0x02;
  const GPUFlagsConstant TEXTURE_BINDING = 0x04;
  const GPUFlagsConstant STORAGE_BINDING = 0x08;
  const GPUFlagsConstant RENDER_ATTACHMENT = 0x10;
};
[Exposed=(Window,Worker), SecureContext]
namespace GPUShaderStage {
  const GPUFlagsConstant VERTEX = 0x1;
  const GPUFlagsConstant FRAGMENT = 0x2;
  const GPUFlagsConstant COMPUTE = 0x4;
};
interface mixin GPUObjectBase {
  attribute USVString label;
};
[Exposed=(Window,Worker), SecureContext]
interface GPU {
  Promise<GPUAdapter?> requestAdapter(optional GPURequestAdapterOptions options = {});
  GPUTextureFormat getPreferredCanvasFormat();
};
[Exposed=(Window,Worker), SecureContext]
interface GPUAdapter {
  readonly attribute boolean isFallbackAdapter;
  readonly attribute USVString vendor;
  readonly attribute USVString architecture;
  Promise<GPUDevice> requestDevice(optional GPUDeviceDescriptor descriptor = {});
};
[Exposed=(Window,Worker), SecureContext]
interface GPUDevice : EventTarget {
  [SameObject] readonly attribute GPUQueue queue;
  undefined destroy();
  GPUBuffer createBuffer(GPUBufferDescriptor descriptor);
  GPUTexture createTexture(GPUTextureDescriptor descriptor);
  GPUShaderModule createShaderModule(GPUShaderModuleDescriptor descriptor);
  GPUCommandEncoder createCommandEncoder(optional GPUCommandEncoderDescriptor descriptor = {});
};
GPUDevice includes GPUObjectBase;
[Exposed=(Window,Worker), SecureContext]
interface GPUBuffer {
  readonly attribute GPUSize64 size;
  readonly attribute GPUFlagsConstant usage;
  readonly attribute GPUBufferMapState mapState;
  Promise<undefined> mapAsync(GPUFlagsConstant mode, optional GPUSize64 offset = 0, optional GPUSize64 size);
  ArrayBuffer getMappedRange(optional GPUSize64 offset = 0, optional GPUSize64 size);
  undefined unmap();
  undefined destroy();
};
GPUBuffer includes GPUObjectBase;
[Exposed=(Window,Worker), SecureContext]
interface GPUTextureView {};
GPUTextureView includes GPUObjectBase;
[Exposed=(Window,Worker), SecureContext]
interface GPUTexture {
  readonly attribute GPUCoord32 width;
  readonly attribute GPUCoord32 height;
  readonly attribute GPUCoord32 depthOrArrayLayers;
  readonly attribute GPUTextureDimension dimension;
  readonly attribute GPUTextureFormat format;
  readonly attribute GPUFlagsConstant usage;
  GPUTextureView createView();
  undefined destroy();
};
GPUTexture includes GPUObjectBase;
[Exposed=(Window,Worker), SecureContext]
interface GPUShaderModule {
  Promise<FrozenArray<DOMString>> getCompilationMessages();
};
GPUShaderModule includes GPUObjectBase;
[Exposed=(Window,Worker), SecureContext]
interface GPUCommandBuffer {};
GPUCommandBuffer includes GPUObjectBase;
[Exposed=(Window,Worker), SecureContext]
interface GPURenderPassEncoder {
  undefined setViewport(float x, float y, float width, float height, float minDepth, float maxDepth);
  undefined setIndexBuffer(GPUBuffer buffer, GPUElementFormat indexFormat, optional GPUSize64 offset = 0);
  undefined setVertexBuffer(GPUVertexSlot32 slot, GPUBuffer? buffer, optional GPUSize64 offset = 0);
  undefined draw(GPUSize32 vertexCount, optional GPUSize32 instanceCount = 1, optional GPUSize32 firstVertex = 0, optional GPUSize32 firstInstance = 0);
  undefined end();
};
GPURenderPassEncoder includes GPUObjectBase;
[Exposed=(Window,Worker), SecureContext]
interface GPUCommandEncoder {
  GPURenderPassEncoder beginRenderPass(GPURenderPassDescriptor descriptor);
  undefined copyBufferToBuffer(GPUBuffer source, GPUSize64 sourceOffset, GPUBuffer destination, GPUSize64 destinationOffset, GPUSize64 size);
  undefined clearBuffer(GPUBuffer buffer, optional GPUSize64 offset = 0, optional GPUSize64 size);
  GPUCommandBuffer finish(optional GPUCommandBufferDescriptor descriptor = {});
};
GPUCommandEncoder includes GPUObjectBase;
[Exposed=(Window,Worker), SecureContext]
interface GPUQueue {
  undefined submit(sequence<GPUCommandBuffer> commandBuffers);
  Promise<undefined> onSubmittedWorkDone();
  undefined writeBuffer(GPUBuffer buffer, GPUSize64 bufferOffset, Uint8Array data, optional GPUSize64 dataOffset = 0, optional GPUSize64 size);
};
GPUQueue includes GPUObjectBase;
partial interface Window {
  [SecureContext, SameObject] readonly attribute GPU gpu;
};
