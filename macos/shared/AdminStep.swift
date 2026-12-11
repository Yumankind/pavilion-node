// The administrator step of Pavilion Node's window (setup/) and of Pavilion Monitor: one fixed script, run as root through
// macOS's own password prompt (AppleScript's `do shell script … with administrator privileges`). Compiled into both.
//
// The shell that macOS starts for it gets this process's environment, and that comes from whoever opened the app: `open
// --env`, or `launchctl setenv`, by any program of this user. An exported function, PERL5OPT, or SHELLOPTS=xtrace with a
// command in PS4 would run as root, the last one before the shell reads its first word. So `clear` replaces the environment
// in the process itself, as the first thing `main` does and again before the prompt; `env -i` in the script is the second
// layer (8 Dec 2026).
import AppKit
import Darwin.crt_externs
import Security

enum AdminStep {
    enum Outcome { case done, cancelled, failed(String) }

    /// The environment this app was opened with: for `pavilion-node` run as this user, never for the administrator's script.
    static let given = ProcessInfo.processInfo.environment

    /// Leaves this process a short, fixed environment. The old one stays allocated, so a thread reading it isn't hurt.
    static func clear() {
        let was = given
        #if DEBUG
        if CommandLine.arguments.contains("--keep-env") { return } // what the probe compares with
        #endif
        var new = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        if let p = getpwuid(getuid()) { (new["HOME"], new["USER"], new["LOGNAME"]) = (String(cString: p.pointee.pw_dir), String(cString: p.pointee.pw_name), String(cString: p.pointee.pw_name)) }
        var tmp = [CChar](repeating: 0, count: Int(PATH_MAX))
        if confstr(_CS_DARWIN_USER_TEMP_DIR, &tmp, tmp.count) > 0 { new["TMPDIR"] = String(cString: tmp) }
        // What macOS itself tells an app, only where it is plain characters.
        for k in ["__CF_USER_TEXT_ENCODING", "XPC_SERVICE_NAME", "XPC_FLAGS", "__CFBundleIdentifier"] {
            if let v = was[k], v.utf8.count < 200, v.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [45, 46, 58, 95].contains($0) }) { new[k] = v }
        }
        #if DEBUG
        new["HOME"] = was["HOME"] ?? new["HOME"] // a test's own home
        #endif
        let list = UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>.allocate(capacity: new.count + 1)
        for (i, e) in new.enumerated() { list[i] = strdup("\(e.key)=\(e.value)") }
        list[new.count] = nil
        _NSGetEnviron().pointee = list
    }

    static func command(_ root: String) -> String {
        "exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/sh -c '" + root.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
    /// No prompt: as this user (test builds).
    static func script(_ command: String, prompt: String?) -> String {
        func q(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\"" }
        return "do shell script \(q(command))" + (prompt.map { " with prompt \(q($0)) with administrator privileges" } ?? "")
    }

    /// This running program, and Pavilion Node.app around it, are signed by our team and unchanged.
    static func genuine(_ app: URL) -> Bool {
        var me: SecCode?, req: SecRequirement?, code: SecStaticCode?
        guard SecRequirementCreateWithString("anchor apple generic and certificate leaf[subject.OU] = \"69255896D3\"" as CFString, [], &req) == errSecSuccess,
              SecCodeCopySelf([], &me) == errSecSuccess, let me, SecCodeCheckValidity(me, [], req) == errSecSuccess,
              SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckNestedCode | kSecCSStrictValidate), req) == errSecSuccess
    }

    /// Asks, and runs `root` as root. `changed`: what to say when this copy of the app isn't the one we made.
    static func run(_ root: String, prompt: String, app: URL, changed: String) -> Outcome {
        guard genuine(app) else { return .failed(changed) }
        return execute(script(command(root), prompt: prompt))
    }
    private static func execute(_ source: String) -> Outcome {
        clear()
        guard let a = NSAppleScript(source: source) else { return .failed("macOS couldn't prepare the request.") }
        var e: NSDictionary?
        a.executeAndReturnError(&e)
        guard let e else { return .done }
        if (e[NSAppleScript.errorNumber] as? Int) == -128 { return .cancelled }
        return .failed(String(((e[NSAppleScript.errorMessage] as? String) ?? "macOS didn't run it.").prefix(200)))
    }

    #if DEBUG
    /// Test builds: the same path as this user, without the prompt. `--bare-shell` also leaves `env -i` out.
    static func asUser(_ root: String) -> Outcome { execute(script(CommandLine.arguments.contains("--bare-shell") ? root : command(root), prompt: nil)) }
    #endif
}
