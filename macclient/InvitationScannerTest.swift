import CoreImage
import Foundation

@main
struct InvitationScannerTest {
    static func main() throws {
        // The panel smoke test emits a QR with a fake server fingerprint and token.
        if let path = CommandLine.arguments.dropFirst().first {
            guard let value = QRReader.readFile(URL(fileURLWithPath: path)) else {
                fatalError("QR панели не распознан")
            }
            let fields = value.components(separatedBy: ".")
            precondition(fields.count == 4 && fields[0] == "MP2")
            precondition(fields[2] == String(repeating: "A", count: 43))
            precondition(fields[3] == String(repeating: "A", count: 32))
            print(value)
            return
        }

        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".png")
        defer { try? FileManager.default.removeItem(at: file) }
        let context = CIContext()
        func qr(_ code: String) -> CIImage {
            let filter = CIFilter(name: "CIQRCodeGenerator", parameters: ["inputMessage": Data(code.utf8)])!
            return filter.outputImage!.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        }
        func read(_ image: CIImage) throws -> String? {
            try context.writePNGRepresentation(of: image, to: file, format: .RGBA8, colorSpace: CGColorSpaceCreateDeviceRGB())
            return QRReader.readFile(file)
        }
        let code = "MP2." + String(repeating: "A", count: 150)
        let image = qr(code)
        precondition(QRReader().invitation(in: image) == code)
        let screenshot = CIImage(color: .white).cropped(to: CGRect(x: 0, y: 0, width: 3200, height: 1800))
        let first = image.transformed(by: CGAffineTransform(translationX: 400, y: 700)).composited(over: screenshot)
        let second = qr("MP2.other").transformed(by: CGAffineTransform(translationX: 2100, y: 700))
        let value = try read(first)
        precondition(value == code)
        for invalid in [second.composited(over: first), qr("https://example.org"), screenshot] {
            let result = try read(invalid)
            precondition(result == nil)
        }
        try Data("invalid".utf8).write(to: file)
        precondition(QRReader.readFile(file) == nil)
        print("OK: QR, screenshot, multiple invitations, unrelated QR and invalid files")
    }
}
