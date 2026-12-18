import AppKit

// macOS applies its own Dock mask and inset. Fill every representation to the edges.
let folder = URL(fileURLWithPath: CommandLine.arguments[1])
guard let source = NSImage(contentsOfFile: "macclient/assets/client.svg") else {
    fatalError("Не удалось прочитать значок клиента")
}
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let pixels = size * scale
        let image = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels,
            pixelsHigh: pixels, bitsPerSample: 8, samplesPerPixel: 4,
            hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
            bytesPerRow: 0, bitsPerPixel: 0)!
        let bounds = NSRect(x: 0, y: 0, width: pixels, height: pixels)
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: image)
        source.draw(in: bounds, from: .zero, operation: .copy, fraction: 1)
        NSGraphicsContext.restoreGraphicsState()
        let file = "icon_\(size)x\(size)" + (scale == 1 ? "" : "@2x") + ".png"
        try image.representation(using: .png, properties: [:])!.write(to: folder.appendingPathComponent(file))
    }
}
