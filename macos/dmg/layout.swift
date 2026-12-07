// layout <mounted volume>: writes the .DS_Store that tells Finder how to show the disk image: a plain window without
// toolbar or sidebar, the background picture, and where the app and the Applications folder are. Written here, byte by
// byte, so a release needs no Finder, no AppleScript and no outside package. Also gives the volume its own icon.
import Foundation

let vol = URL(fileURLWithPath: CommandLine.arguments[1])
let picture = vol.appendingPathComponent(".background/background.tiff")

func be(_ n: Int) -> Data { withUnsafeBytes(of: UInt32(n).bigEndian) { Data($0) } }
func blob(_ d: Data) -> Data { Data("blob".utf8) + be(d.count) + d }
func plist(_ o: Any) throws -> Data { try PropertyListSerialization.data(fromPropertyList: o, format: .binary, options: 0) }

/// The classic alias record of the picture (older Finders read it): from CoreServices, by name, if this macOS still has it.
func alias(_ u: URL) -> Data? {
    typealias MakeRef = @convention(c) (UnsafePointer<CChar>, UnsafeMutableRawPointer, UnsafeMutableRawPointer?) -> Int32
    typealias NewAlias = @convention(c) (UnsafeRawPointer?, UnsafeRawPointer, UnsafeMutablePointer<UnsafeMutablePointer<UnsafeMutableRawPointer>?>) -> Int16
    typealias Size = @convention(c) (UnsafeMutablePointer<UnsafeMutableRawPointer>) -> Int
    let h = dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_LAZY)
    guard let a = dlsym(h, "FSPathMakeRef"), let b = dlsym(h, "FSNewAlias"), let c = dlsym(h, "GetAliasSize") else { return nil }
    var from = [UInt8](repeating: 0, count: 80), to = from
    guard unsafeBitCast(a, to: MakeRef.self)(vol.path, &from, nil) == 0, unsafeBitCast(a, to: MakeRef.self)(u.path, &to, nil) == 0 else { return nil }
    var handle: UnsafeMutablePointer<UnsafeMutableRawPointer>?
    guard unsafeBitCast(b, to: NewAlias.self)(from, to, &handle) == 0, let handle else { return nil }
    return Data(bytes: handle.pointee, count: unsafeBitCast(c, to: Size.self)(handle))
}

var view: [String: Any] = ["viewOptionsVersion": 1, "backgroundType": 2, "backgroundColorRed": 1.0, "backgroundColorGreen": 1.0, "backgroundColorBlue": 1.0,
    "iconSize": 104.0, "textSize": 13.0, "gridSpacing": 100.0, "gridOffsetX": 0.0, "gridOffsetY": 0.0, "labelOnBottom": true, "showIconPreview": true,
    "showItemInfo": false, "arrangeBy": "none", "scrollPositionX": 0.0, "scrollPositionY": 0.0]
let al = alias(picture)
if let al { view["backgroundImageAlias"] = al }
let window: [String: Any] = ["WindowBounds": "{{240, 180}, {640, 440}}", "ShowToolbar": false, "ShowSidebar": false, "ContainerShowSidebar": false, "ShowStatusBar": false,
    "ShowPathbar": false, "ShowTabView": false, "PreviewPaneVisibility": false, "SidebarWidth": 0]
func at(_ x: Int, _ y: Int) -> Data { blob(be(x) + be(y) + Data([255, 255, 255, 255, 255, 255, 0, 0])) }

var records: [(name: String, code: String, value: Data)] = [
    (".", "bwsp", blob(try plist(window))), (".", "icvp", blob(try plist(view))),
    (".", "pBBk", blob(try picture.bookmarkData(options: [.suitableForBookmarkFile], includingResourceValuesForKeys: nil, relativeTo: nil))),
    (".", "icvl", Data("typeicnv".utf8)), (".", "vSrn", Data("long".utf8) + be(1)),
    ("Pavilion Node.app", "Iloc", at(195, 200)), ("Applications", "Iloc", at(445, 200)),
]
// For someone who shows hidden files: those go out of the way, below the window.
for (i, n) in [".background", ".VolumeIcon.icns", ".DS_Store", ".fseventsd", ".metadata_never_index"].enumerated() { records.append((n, "Iloc", at(100 + i * 120, 900))) }
records.sort { ($0.name.lowercased(), $0.code) < ($1.name.lowercased(), $1.code) }

func bytes(_ r: (name: String, code: String, value: Data)) -> Data {
    be(r.name.utf16.count) + r.name.utf16.reduce(into: Data()) { $0 += [UInt8($1 >> 8), UInt8($1 & 255)] } + Data(r.code.utf8) + r.value
}
func leaf(_ r: ArraySlice<(name: String, code: String, value: Data)>) -> Data { r.reduce(be(0) + be(r.count)) { $0 + bytes($1) } }
// A tree of two leaves with one record between them, cut where the larger leaf is smallest.
let cut = (1..<records.count - 1).min { max(leaf(records[..<$0]).count, leaf(records[($0 + 1)...]).count) < max(leaf(records[..<$1]).count, leaf(records[($1 + 1)...]).count) }!
let left = leaf(records[..<cut]), right = leaf(records[(cut + 1)...]), top = be(4) + be(1) + be(3) + bytes(records[cut])
guard max(left.count, right.count, top.count) <= 4096 else { fatalError("the layout is \(left.count) + \(top.count) + \(right.count) bytes; a page holds 4096") }

// The file: a buddy allocator with five blocks (its own table, the tree's header, the top, two leaves), offsets counted from byte 4.
var table = be(5) + be(0)
for b in [2048 | 11, 32 | 5, 4096 | 12, 8192 | 12, 12288 | 12] + [Int](repeating: 0, count: 251) { table += be(b) }
table += be(1) + Data([4]) + Data("DSDB".utf8) + be(1)
for n in 0..<32 { if (6...10).contains(n) || (14...30).contains(n) { table += be(1) + be(1 << n) } else { table += be(0) } }
var file = Data(count: 4 + 16384)
func put(_ d: Data, _ o: Int) { file.replaceSubrange(o..<(o + d.count), with: d) }
put(be(1) + Data("Bud1".utf8) + be(2048) + be(2048) + be(2048) + Data([0, 0, 0x10, 0x0C, 0, 0, 0, 0x87, 0, 0, 0x20, 0x0B, 0, 0, 0, 0]), 0)
put(be(2) + be(1) + be(records.count) + be(3) + be(4096), 4 + 32)
put(table, 4 + 2048)
put(top, 4 + 4096); put(left, 4 + 8192); put(right, 4 + 12288)
try file.write(to: vol.appendingPathComponent(".DS_Store"))

// "Has a custom icon" (.VolumeIcon.icns) in the volume's Finder flags.
var info = [UInt8](repeating: 0, count: 32); info[8] = 0x04
guard setxattr(vol.path, "com.apple.FinderInfo", info, 32, 0, 0) == 0 else { fatalError("couldn't set the volume's icon: \(String(cString: strerror(errno)))") }
print("layout: \(records.count) records, \(left.count) + \(top.count) + \(right.count) bytes\(al == nil ? ", no alias" : "")")
