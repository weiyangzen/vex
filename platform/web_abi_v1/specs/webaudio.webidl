// SPDX-License-Identifier: Apache-2.0
// Normalized W3C Web Audio API surface for VuroWebABI v1.
enum AudioContextState { "suspended", "running", "closed" };
enum AudioContextLatencyCategory { "balanced", "interactive", "playback" };
enum ChannelCountMode { "max", "clamped-max", "explicit" };
enum ChannelInterpretation { "speakers", "discrete" };
enum OscillatorType { "sine", "square", "sawtooth", "triangle", "custom" };
enum AutomationRate { "a-rate", "k-rate" };
callback DecodeErrorCallback = undefined (DOMString errorMessage);
callback DecodeSuccessCallback = undefined (AudioBuffer decodedData);
dictionary AudioContextOptions { (AudioContextLatencyCategory or double) latencyHint = "interactive"; float sampleRate; };
dictionary AudioTimestamp { double contextTime = 0; DOMHighResTimeStamp performanceTime = 0; };
dictionary AudioNodeOptions {
  unsigned long channelCount = 2;
  ChannelCountMode channelCountMode = "max";
  ChannelInterpretation channelInterpretation = "speakers";
};
dictionary GainOptions : AudioNodeOptions { float gain = 1.0; };
dictionary OscillatorOptions : AudioNodeOptions { OscillatorType type = "sine"; float frequency = 440; float detune = 0; };
[Exposed=Window]
interface AudioBuffer {
  readonly attribute float sampleRate;
  readonly attribute unsigned long length;
  readonly attribute double duration;
  readonly attribute unsigned long numberOfChannels;
  Float32Array getChannelData(unsigned long channel);
  undefined copyFromChannel(Float32Array destination, unsigned long channelNumber, optional unsigned long bufferOffset = 0);
  undefined copyToChannel(Float32Array source, unsigned long channelNumber, optional unsigned long bufferOffset = 0);
};
[Exposed=Window]
interface AudioParam {
  attribute float value;
  attribute AutomationRate automationRate;
  readonly attribute float defaultValue;
  readonly attribute float minValue;
  readonly attribute float maxValue;
  AudioParam setValueAtTime(float value, double startTime);
  AudioParam linearRampToValueAtTime(float value, double endTime);
  AudioParam exponentialRampToValueAtTime(float value, double endTime);
  AudioParam setTargetAtTime(float target, double startTime, float timeConstant);
  AudioParam cancelScheduledValues(double cancelTime);
};
[Exposed=Window]
interface AudioNode : EventTarget {
  readonly attribute BaseAudioContext context;
  readonly attribute unsigned long numberOfInputs;
  readonly attribute unsigned long numberOfOutputs;
  attribute unsigned long channelCount;
  attribute ChannelCountMode channelCountMode;
  attribute ChannelInterpretation channelInterpretation;
  AudioNode connect(AudioNode destinationNode, optional unsigned long output = 0, optional unsigned long input = 0);
  undefined connectParam(AudioParam destinationParam, optional unsigned long output = 0);
  undefined disconnect(optional unsigned long output = 0);
};
[Exposed=Window]
interface AudioDestinationNode : AudioNode {
  readonly attribute unsigned long maxChannelCount;
};
[Exposed=Window]
interface BaseAudioContext : EventTarget {
  readonly attribute AudioDestinationNode destination;
  readonly attribute float sampleRate;
  readonly attribute double currentTime;
  readonly attribute AudioContextState state;
  AudioBuffer createBuffer(unsigned long numberOfChannels, unsigned long length, float sampleRate);
  GainNode createGain();
  OscillatorNode createOscillator();
  Promise<AudioBuffer> decodeAudioData(ArrayBuffer audioData, optional DecodeSuccessCallback? successCallback = null, optional DecodeErrorCallback? errorCallback = null);
};
[Exposed=Window]
interface AudioContext : BaseAudioContext {
  constructor(optional AudioContextOptions contextOptions = {});
  readonly attribute double baseLatency;
  readonly attribute double outputLatency;
  AudioTimestamp getOutputTimestamp();
  Promise<undefined> resume();
  Promise<undefined> suspend();
  Promise<undefined> close();
};
[Exposed=Window]
interface GainNode : AudioNode {
  constructor(BaseAudioContext context, optional GainOptions options = {});
  [SameObject] readonly attribute AudioParam gain;
};
[Exposed=Window]
interface OscillatorNode : AudioNode {
  constructor(BaseAudioContext context, optional OscillatorOptions options = {});
  attribute OscillatorType type;
  [SameObject] readonly attribute AudioParam frequency;
  [SameObject] readonly attribute AudioParam detune;
  undefined start(optional double when = 0);
  undefined stop(optional double when = 0);
};
