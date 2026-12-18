import AVFoundation
import CoreImage
import ImageIO
import SwiftUI

// Only decode QR symbols. Camera frames stay inside the capture queue.
final class QRReader {
    private let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                      options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])

    func invitation(in image: CIImage) -> String? {
        var found: String?
        for case let feature as CIQRCodeFeature in detector?.features(in: image) ?? [] {
            if let value = feature.messageString?.trimmingCharacters(in: .whitespacesAndNewlines),
               value.hasPrefix("MP2."), value.utf8.count <= 512 {
                if let found, found != value { return nil }
                found = value
            }
        }
        return found
    }

    static func readFile(_ url: URL) -> String? {
        guard url.isFileURL else { return nil }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: 2560,
            kCGImageSourceShouldCacheImmediately: true
        ]
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil),
              let frame = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
        else { return nil }
        return QRReader().invitation(in: CIImage(cgImage: frame))
    }
}

private final class Camera: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "local.multipassport.invitation")
    private let reader = QRReader()
    private var last = 0.0
    private var finished = false
    private let result: (String?) -> Void

    init(result: @escaping (String?) -> Void) { self.result = result }

    func start() {
        AVCaptureDevice.requestAccess(for: .video) { [weak self] allowed in
            self?.queue.async { [weak self] in
                guard let self, !self.finished else { return }
                guard allowed, let device = AVCaptureDevice.default(for: .video),
                      let input = try? AVCaptureDeviceInput(device: device),
                      self.session.canAddInput(input) else { self.complete(nil); return }
                self.session.addInput(input)
                let output = AVCaptureVideoDataOutput()
                output.alwaysDiscardsLateVideoFrames = true
                output.setSampleBufferDelegate(self, queue: self.queue)
                guard self.session.canAddOutput(output) else { self.complete(nil); return }
                self.session.addOutput(output)
                self.session.startRunning()
                if !self.session.isRunning { self.complete(nil) }
            }
        }
    }
    func stop() {
        queue.async {
            self.finished = true
            self.session.stopRunning()
        }
    }
    private func complete(_ code: String?) {
        finished = true
        DispatchQueue.main.async { [weak self] in self?.result(code) }
    }
    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
                       from connection: AVCaptureConnection) {
        let now = ProcessInfo.processInfo.systemUptime
        guard !finished, now - last > 0.2,
              let buffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        last = now
        if let code = reader.invitation(in: CIImage(cvPixelBuffer: buffer)) { complete(code) }
    }
}

struct InvitationScanner: NSViewRepresentable {
    let result: (String?) -> Void
    final class Preview: NSView {
        fileprivate var camera: Camera?
    }
    func makeNSView(context: Context) -> Preview {
        let camera = Camera(result: result)
        let view = Preview()
        view.camera = camera
        let layer = AVCaptureVideoPreviewLayer(session: camera.session)
        layer.videoGravity = .resizeAspectFill
        view.layer = layer
        view.wantsLayer = true
        camera.start()
        return view
    }
    func updateNSView(_ view: Preview, context: Context) {}
    static func dismantleNSView(_ view: Preview, coordinator: ()) {
        view.camera?.stop()
        view.camera = nil
    }
}
