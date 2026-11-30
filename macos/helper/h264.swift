// The live screen as H.264 (docs/STREAMS.md step 7, D4): the encoder the Mac has, VideoToolbox, not one of ours.
// Real time, no B-frames (each frame is shown as soon as it's decoded), Main profile, about 2–4 Mbps, a key frame at
// least every 4 s of frames and whenever the node asks (`k`). main.swift's screen_stream feeds it ScreenCaptureKit's
// frames; this file has no capture in it, so a test program can feed it frames it draws itself.
import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

/// One H.264 encoder for one picture size. `out` gets each access unit as the body of a "V" message:
///   [W u16][H u16][flags u8: bit 0 = key frame][ts_ms u32]
///   then, on a key frame, [avcC length u16][avcC] (the decoder's configuration: profile, level, SPS and PPS),
///   then the access unit in AVCC form: each NAL unit after its 4-byte big-endian length.
/// The node turns it into a sealed message of kind 3 by putting a 3 in front (node/src/stream.rs `video_msg`).
final class H264 {
    let w: Int, h: Int
    /// Set when VideoToolbox says the session broke (the GPU reset, the Mac slept): the caller makes a new one.
    private(set) var broken = false
    private var session: VTCompressionSession?
    private let out: (Data) -> Void
    private var lastMs = -1

    static func bitrate(w: Int, h: Int) -> Int { min(4_000_000, max(2_000_000, w * h * 3 / 2)) }

    init?(w: Int, h: Int, fps: Int, out: @escaping (Data) -> Void) {
        guard w > 0, h > 0, w <= 4096, h <= 4096 else { return nil }
        self.w = w; self.h = h; self.out = out
        var s: VTCompressionSession?
        guard VTCompressionSessionCreate(allocator: nil, width: Int32(w), height: Int32(h), codecType: kCMVideoCodecType_H264, encoderSpecification: nil,
                                         imageBufferAttributes: nil, compressedDataAllocator: nil, outputCallback: nil, refcon: nil, compressionSessionOut: &s) == noErr,
              let s else { return nil }
        session = s
        let set = { (k: CFString, v: Any) -> Bool in VTSessionSetProperty(s, key: k, value: v as CFTypeRef) == noErr }
        // These three are what browsers need; without them, no H.264 (the stream stays on tiles).
        guard set(kVTCompressionPropertyKey_RealTime, kCFBooleanTrue!), set(kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse!),
              set(kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_Main_AutoLevel) || set(kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_Baseline_AutoLevel)
        else { VTCompressionSessionInvalidate(s); return nil }
        let bps = H264.bitrate(w: w, h: h)
        _ = set(kVTCompressionPropertyKey_AverageBitRate, bps as CFNumber)
        _ = set(kVTCompressionPropertyKey_DataRateLimits, [bps / 8 * 2, 1] as CFArray) // at most twice the average in any second
        _ = set(kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, 4 as CFNumber)
        _ = set(kVTCompressionPropertyKey_MaxKeyFrameInterval, max(fps, 1) * 4 as CFNumber)
        _ = set(kVTCompressionPropertyKey_ExpectedFrameRate, max(fps, 1) as CFNumber)
        VTCompressionSessionPrepareToEncodeFrames(s)
    }
    deinit { if let s = session { VTCompressionSessionInvalidate(s) } }

    /// Encodes one frame shown at `ms` (milliseconds since the stream began); `key` forces a key frame.
    func encode(_ pb: CVPixelBuffer, ms: Int, key: Bool) {
        guard let s = session, !broken else { return }
        let t = max(ms, lastMs + 1); lastMs = t // a frame's time must grow, even for the last frame sent again
        let props = key ? [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue!] as CFDictionary : nil
        let st = VTCompressionSessionEncodeFrame(s, imageBuffer: pb, presentationTimeStamp: CMTime(value: CMTimeValue(t), timescale: 1000), duration: .invalid,
                                                 frameProperties: props, infoFlagsOut: nil) { [weak self] status, _, sb in self?.emit(status, sb) }
        if st != noErr { broken = true }
    }
    /// Waits for the frames given so far (a test's end).
    func finish() { if let s = session { VTCompressionSessionCompleteFrames(s, untilPresentationTimeStamp: .invalid) } }

    private func emit(_ status: OSStatus, _ sb: CMSampleBuffer?) {
        if status != noErr { broken = true; return }
        guard let sb, let data = CMSampleBufferGetDataBuffer(sb) else { return } // a frame VideoToolbox dropped
        let atts = CMSampleBufferGetSampleAttachmentsArray(sb, createIfNecessary: false) as? [[CFString: Any]]
        let key = (atts?.first?[kCMSampleAttachmentKey_NotSync] as? Bool) != true
        var avcC = Data()
        if key {
            guard let fd = CMSampleBufferGetFormatDescription(sb),
                  let atoms = CMFormatDescriptionGetExtension(fd, extensionKey: kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms) as? [String: Any],
                  let c = atoms["avcC"] as? Data, c.count >= 7, c.count <= 4096 else { return }
            avcC = c
        }
        let n = CMBlockBufferGetDataLength(data)
        guard n > 0 else { return }
        let ms = UInt32(truncatingIfNeeded: CMSampleBufferGetPresentationTimeStamp(sb).convertScale(1000, method: .default).value)
        var body = Data(capacity: 9 + (key ? 2 + avcC.count : 0) + n)
        body.append(contentsOf: [UInt8(w >> 8), UInt8(w & 0xff), UInt8(h >> 8), UInt8(h & 0xff), key ? 1 : 0,
                                 UInt8(ms >> 24), UInt8((ms >> 16) & 0xff), UInt8((ms >> 8) & 0xff), UInt8(ms & 0xff)])
        if key { body.append(contentsOf: [UInt8(avcC.count >> 8), UInt8(avcC.count & 0xff)]); body.append(avcC) }
        let at = body.count
        body.count += n
        let ok = body.withUnsafeMutableBytes { CMBlockBufferCopyDataBytes(data, atOffset: 0, dataLength: n, destination: $0.baseAddress! + at) == noErr }
        if ok { out(body) }
    }
}
