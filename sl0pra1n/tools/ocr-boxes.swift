// ocr-boxes -- macOS Vision OCR that prints text AND pixel boxes, so a shell
// script can tap what it read. Stdlib + Vision only; compile once with swiftc:
//
//   swiftc -O tools/ocr-boxes.swift -o /tmp/ocr-boxes
//   /tmp/ocr-boxes /tmp/s.png
//
// Output: one line per recognized string, tab separated:
//
//   <text>\t<left>\t<top>\t<width>\t<height>\t<confidence>
//
// `left`/`top` are pixels with the ORIGIN AT THE TOP LEFT, i.e. the same frame
// as `pymobiledevice3 developer dvt screenshot` (1260x2736 on the 17e). Center
// of a word is (left + width/2, top + height/2); divide by the image size to get
// the 0..1 coordinates `pymobiledevice3 developer core-device hid tap` wants.
//
// Why Vision and not tesseract here: the Air has no tesseract and no
// ImageMagick, but every macOS ships Vision. Vision also mangles mixed glyphs
// ("192.0.2.4" -> "0.2.4"), so callers must treat the text as a keyword
// spotter, never as an equality test.
import Foundation
import Vision
import AppKit

let args = CommandLine.arguments
guard args.count >= 2 else {
    FileHandle.standardError.write("usage: ocr-boxes <image.png> [--fast]\n".data(using: .utf8)!)
    exit(2)
}
let path = args[1]
guard let img = NSImage(contentsOfFile: path),
      let tiff = img.tiffRepresentation,
      let rep = NSBitmapImageRep(data: tiff),
      let cg = rep.cgImage else {
    FileHandle.standardError.write("ocr-boxes: cannot read \(path)\n".data(using: .utf8)!)
    exit(1)
}

let req = VNRecognizeTextRequest()
req.recognitionLevel = args.contains("--fast") ? .fast : .accurate
req.usesLanguageCorrection = false   // UI labels are not prose
let handler = VNImageRequestHandler(cgImage: cg, options: [:])
do {
    try handler.perform([req])
} catch {
    FileHandle.standardError.write("ocr-boxes: \(error)\n".data(using: .utf8)!)
    exit(1)
}

let W = Double(cg.width)
let H = Double(cg.height)
for obs in req.results ?? [] {
    guard let c = obs.topCandidates(1).first else { continue }
    let bb = obs.boundingBox            // normalized, origin bottom-left
    let left = bb.minX * W
    let top = (1.0 - bb.maxY) * H
    let w = bb.width * W
    let h = bb.height * H
    // Tabs inside the text would break the column contract.
    let text = c.string.replacingOccurrences(of: "\t", with: " ")
    print("\(text)\t\(Int(left.rounded()))\t\(Int(top.rounded()))\t\(Int(w.rounded()))\t\(Int(h.rounded()))\t\(String(format: "%.2f", c.confidence))")
}
