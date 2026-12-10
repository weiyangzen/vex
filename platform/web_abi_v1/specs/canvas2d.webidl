// SPDX-License-Identifier: Apache-2.0
// Normalized WHATWG HTML Canvas 2D context surface for VuroWebABI v1.
enum CanvasFillRule { "nonzero", "evenodd" };
enum CanvasLineCap { "butt", "round", "square" };
enum CanvasLineJoin { "round", "bevel", "miter" };
enum PredefinedColorSpace { "srgb", "display-p3" };
typedef (DOMString or CanvasGradient or CanvasPattern) CanvasStyle;
dictionary ImageDataSettings { PredefinedColorSpace colorSpace = "srgb"; };
dictionary DOMMatrix2DInit {
  unrestricted double a = 1;
  unrestricted double b = 0;
  unrestricted double c = 0;
  unrestricted double d = 1;
  unrestricted double e = 0;
  unrestricted double f = 0;
};
dictionary CanvasRenderingContext2DSettings {
  boolean alpha = true;
  boolean desynchronized = false;
  PredefinedColorSpace colorSpace = "srgb";
  boolean willReadFrequently = false;
};
[Exposed=(Window,Worker)]
interface ImageData {
  constructor([EnforceRange] unsigned long sw, [EnforceRange] unsigned long sh, optional ImageDataSettings settings = {});
  readonly attribute unsigned long width;
  readonly attribute unsigned long height;
  readonly attribute Uint8ClampedArray data;
  readonly attribute PredefinedColorSpace colorSpace;
};
[Exposed=(Window,Worker)]
interface CanvasGradient {
  undefined addColorStop(double offset, DOMString color);
};
[Exposed=(Window,Worker)]
interface CanvasPattern {
  undefined setTransform(optional DOMMatrix2DInit transform = {});
};
[Exposed=(Window,Worker)]
interface TextMetrics {
  readonly attribute double width;
  readonly attribute double actualBoundingBoxLeft;
  readonly attribute double actualBoundingBoxRight;
  readonly attribute double fontBoundingBoxAscent;
  readonly attribute double fontBoundingBoxDescent;
};
[Exposed=(Window,Worker)]
interface Path2D {
  constructor(optional (Path2D or DOMString) path);
  undefined addPath(Path2D path, optional DOMMatrix2DInit transform = {});
  undefined closePath();
  undefined moveTo(unrestricted double x, unrestricted double y);
  undefined lineTo(unrestricted double x, unrestricted double y);
  undefined quadraticCurveTo(unrestricted double cpx, unrestricted double cpy, unrestricted double x, unrestricted double y);
  undefined bezierCurveTo(unrestricted double cp1x, unrestricted double cp1y, unrestricted double cp2x, unrestricted double cp2y, unrestricted double x, unrestricted double y);
  undefined rect(unrestricted double x, unrestricted double y, unrestricted double w, unrestricted double h);
  undefined arc(unrestricted double x, unrestricted double y, unrestricted double radius, unrestricted double startAngle, unrestricted double endAngle, optional boolean counterclockwise = false);
};
[Exposed=Window]
interface CanvasRenderingContext2D {
  readonly attribute HTMLCanvasElement canvas;
  attribute unrestricted double globalAlpha;
  attribute DOMString globalCompositeOperation;
  attribute CanvasStyle strokeStyle;
  attribute CanvasStyle fillStyle;
  attribute unrestricted double lineWidth;
  attribute CanvasLineCap lineCap;
  attribute CanvasLineJoin lineJoin;
  attribute unrestricted double miterLimit;
  attribute DOMString font;
  undefined save();
  undefined restore();
  undefined reset();
  undefined scale(unrestricted double x, unrestricted double y);
  undefined rotate(unrestricted double angle);
  undefined translate(unrestricted double x, unrestricted double y);
  undefined setTransform(unrestricted double a, unrestricted double b, unrestricted double c, unrestricted double d, unrestricted double e, unrestricted double f);
  undefined clearRect(unrestricted double x, unrestricted double y, unrestricted double w, unrestricted double h);
  undefined fillRect(unrestricted double x, unrestricted double y, unrestricted double w, unrestricted double h);
  undefined strokeRect(unrestricted double x, unrestricted double y, unrestricted double w, unrestricted double h);
  CanvasGradient createLinearGradient(double x0, double y0, double x1, double y1);
  CanvasGradient createRadialGradient(double x0, double y0, double r0, double x1, double y1, double r1);
  ImageData createImageData([EnforceRange] long sw, [EnforceRange] long sh, optional ImageDataSettings settings = {});
  ImageData getImageData([EnforceRange] long sx, [EnforceRange] long sy, [EnforceRange] long sw, [EnforceRange] long sh);
  undefined putImageData(ImageData imageData, [EnforceRange] long dx, [EnforceRange] long dy);
  undefined fillText(DOMString text, unrestricted double x, unrestricted double y, optional unrestricted double maxWidth);
  undefined strokeText(DOMString text, unrestricted double x, unrestricted double y, optional unrestricted double maxWidth);
  TextMetrics measureText(DOMString text);
  undefined setPixelChannel([Clamp] octet alpha);
};
partial interface CanvasRenderingContext2D {
  undefined beginPath();
  undefined closePath();
  undefined moveTo(unrestricted double x, unrestricted double y);
  undefined lineTo(unrestricted double x, unrestricted double y);
  undefined rect(unrestricted double x, unrestricted double y, unrestricted double w, unrestricted double h);
  undefined fill(optional Path2D path, optional CanvasFillRule fillRule = "nonzero");
  undefined stroke(optional Path2D path);
  undefined clip(optional Path2D path, optional CanvasFillRule fillRule = "nonzero");
};
[Exposed=Window]
interface HTMLCanvasElement : Element {
  [CEReactions] attribute unsigned long width;
  [CEReactions] attribute unsigned long height;
  CanvasRenderingContext2D? getContext2D(optional CanvasRenderingContext2DSettings options = {});
  USVString toDataURL(optional DOMString type = "image/png", optional double quality = 0.92);
};
