// pixels -- report what a rectangle of a device screenshot looks like, as TEXT.
//
// A switch's on/off state is the one thing OCR cannot read: iOS draws a filled
// green pill when a toggle is ON and a grey pill when it is OFF, and Vision sees
// neither as a word. So the trust checker reads the toggle the only way that
// survives "the model cannot view images": count green pixels in the band where
// the switch lives.
//
//   swiftc -O tools/pixels.swift -o /tmp/w18-pixels
//   /tmp/w18-pixels /tmp/w18-trust-ca/shot.png 950 930 1180 1030
//
// Args: <png> <x0> <y0> <x1> <y1>   (pixels, top-left origin, half-open)
// Out : "green=<fraction> mean=<r>,<g>,<b> px=<count>"
//
// "green" is the fraction of pixels in the rect that look like an ON switch:
// the system green is ~#34C759 and the render lands anywhere from #4CD964 to
// #66C46B depending on the display profile, so the test is hue-ish, not exact
// (see `isGreen`). An ON toggle fills the band (>0.25 in practice); an OFF one
// is grey and scores ~0.00.
import Foundation
import AppKit

let args = CommandLine.arguments
guard args.count == 6,
      let x0 = Int(args[2]), let y0 = Int(args[3]),
      let x1 = Int(args[4]), let y1 = Int(args[5]) else {
    FileHandle.standardError.write("usage: pixels <png> <x0> <y0> <x1> <y1>\n".data(using: .utf8)!)
    exit(2)
}
guard let img = NSImage(contentsOfFile: args[1]),
      let tiff = img.tiffRepresentation,
      let rep = NSBitmapImageRep(data: tiff) else {
    FileHandle.standardError.write("pixels: cannot read \(args[1])\n".data(using: .utf8)!)
    exit(1)
}

// NSBitmapImageRep is already 8-bit RGBA here even for a 16-bit source PNG.
let w = rep.pixelsWide, h = rep.pixelsHigh
let cx0 = max(0, min(w - 1, x0)), cx1 = max(0, min(w, x1))
let cy0 = max(0, min(h - 1, y0)), cy1 = max(0, min(h, y1))

var green = 0, count = 0
var sr = 0, sg = 0, sb = 0
for y in cy0..<cy1 {
    for x in cx0..<cx1 {
        guard let c = rep.colorAt(x: x, y: y)?.usingColorSpace(.sRGB) else { continue }
        let r = Int(c.redComponent * 255), g = Int(c.greenComponent * 255), b = Int(c.blueComponent * 255)
        sr += r; sg += g; sb += b; count += 1
        // ON-switch green: green clearly dominant over both red and blue, and
        // bright enough that a dark photo/background cannot score.
        if g > 120 && g - r > 40 && g - b > 30 { green += 1 }
    }
}
guard count > 0 else {
    FileHandle.standardError.write("pixels: empty rect\n".data(using: .utf8)!)
    exit(1)
}
print(String(format: "green=%.3f mean=%d,%d,%d px=%d",
             Double(green) / Double(count), sr / count, sg / count, sb / count, count))
