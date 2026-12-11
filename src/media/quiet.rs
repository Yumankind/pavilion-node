//! What a person wrote (a prompt, the text to say) never goes on a runner's command line, which every user of the computer
//! can read with `ps`. The adapters say what a runner is given as plain arguments; here the ones that carry such text are
//! moved to a file in the job's folder that only the node's user can read, and the runner starts from it.
//!
//! Python runners (mflux, mlx-audio, mlx-whisper, sa3, the uv projects) have no such option of their own, so their own
//! Python starts them: `LAUNCH` reads the arguments, deletes the file, and runs the same script. whisper-cli reads
//! `@file` itself (1.7.5 and newer). On Windows nothing is moved: other users can't read a process's arguments there.
use std::path::{Path, PathBuf};

/// Arguments that carry what a person wrote.
const PRIVATE: &[&str] = &["--prompt=", "--negative-prompt=", "--text=", "--ref_text=", "--initial-prompt="];
/// The job's folder (the working directory) leaves the module path before anything is imported.
const LAUNCH: &str = r#"import sys
sys.path[:] = [p for p in sys.path if p]
import json, os, runpy
f = sys.argv[1]
j = json.load(open(f, encoding="utf-8"))
os.unlink(f)
if j["cwd"]: os.chdir(j["cwd"])
sys.argv = j["argv"]
sys.path.insert(0, os.path.dirname(os.path.realpath(sys.argv[0])))
runpy.run_path(sys.argv[0], run_name="__main__")
"#;

fn private(a: &str) -> bool { PRIVATE.iter().any(|p| a.starts_with(p)) }

fn write_private(f: &Path, text: &str) -> Result<(), String> {
    let _ = std::fs::remove_file(f);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; o.mode(0o600); }
    o.open(f).and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes())).map_err(|e| format!("writing the job's arguments: {e}"))
}

/// The Python a script starts with: the one beside it (a uv tool), else the one its first line names.
fn python_of(script: &Path) -> Option<PathBuf> {
    if let Some(p) = super::warm::tool_python(script) { return Some(p); }
    use std::io::Read;
    let mut head = vec![];
    std::fs::File::open(script).ok()?.take(512).read_to_end(&mut head).ok()?;
    let line = String::from_utf8_lossy(&head).lines().next()?.strip_prefix("#!")?.trim().to_string();
    let py = PathBuf::from(line);
    (py.is_absolute() && py.file_name()?.to_string_lossy().starts_with("python") && py.is_file()).then_some(py)
}

/// `argv` with nothing on it that a person wrote. `n` keeps the files of one job's steps apart.
pub fn argv(argv: &[String], work: &Path, n: usize) -> Result<Vec<String>, String> {
    let name = Path::new(&argv[0]).file_name().unwrap_or_default().to_string_lossy().to_string();
    let file = work.join(format!("args-{n}"));
    let f = file.to_string_lossy().to_string();
    if cfg!(windows) { return Ok(argv.to_vec()); }
    if name == "whisper-cli" {
        if !argv.iter().any(|a| a == "--prompt") { return Ok(argv.to_vec()); }
        // One argument a line: a hint over several lines becomes one.
        write_private(&file, &argv[1..].iter().map(|a| a.replace(['\n', '\r', '\0'], " ") + "\n").collect::<String>())?;
        return Ok(vec![argv[0].clone(), format!("@{f}")]);
    }
    if !argv.iter().any(|a| private(a)) { return Ok(argv.to_vec()); }
    let give = |script: PathBuf, args: &[String], cwd: Option<&Path>| {
        let mut a = vec![script.to_string_lossy().to_string()];
        a.extend_from_slice(args);
        write_private(&file, &serde_json::json!({ "argv": a, "cwd": cwd.map(|c| c.to_string_lossy()) }).to_string())
    };
    let py = |python: String| vec![python, "-c".into(), LAUNCH.into(), f.clone()];
    // `uv run … --directory DIR X args`: X is a program of the project's environment, or python with a script.
    if name == "uv" {
        let i = argv.iter().position(|a| a == "--directory").filter(|i| argv.len() > i + 3).ok_or("a uv runner names its folder")?;
        let (dir, x) = (Path::new(&argv[i + 1]), &argv[i + 2]);
        if x == "python" { give(dir.join(&argv[i + 3]), &argv[i + 4..], None)?; } else { give(dir.join(".venv/bin").join(x), &argv[i + 3..], None)?; }
        let mut out = argv[..i + 2].to_vec();
        out.extend(py("python".into()));
        return Ok(out);
    }
    // Stable Audio's wrapper goes to its folder and starts this script with the Python there.
    if name == "sa3" {
        let dir = Path::new(&argv[0]).parent().ok_or("sa3 has no folder")?;
        give(dir.join("scripts/sa3_mlx.py"), &argv[1..], Some(dir))?;
        return Ok(py(dir.join(".venv/bin/python").to_string_lossy().to_string()));
    }
    let script = Path::new(&argv[0]);
    let python = python_of(script).ok_or_else(|| format!("can't start {name} without showing the job's text to this computer's other users: it isn't a Python tool the node knows. Install it again: pavilion-node models add"))?;
    give(script.to_path_buf(), &argv[1..], None)?;
    Ok(py(python.to_string_lossy().to_string()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    const SAID: &str = "--out /etc/x \"don't\" $(id)\nsecond line é";

    fn v(a: &[&str]) -> Vec<String> { a.iter().map(|s| s.to_string()).collect() }
    fn dir() -> PathBuf { let d = std::env::temp_dir().join(format!("quiet-{}", rand::random::<u32>())); std::fs::create_dir_all(d.join("work")).unwrap(); d }
    fn python() -> Option<PathBuf> { ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"].iter().map(PathBuf::from).find(|p| p.is_file()) }

    /// A runner that says what it was given, in an environment like a uv tool's, with a trap module in the job's folder.
    #[test]
    fn a_python_tool_gets_its_text_whole_and_the_command_line_has_none() {
        let Some(py) = python() else { return };
        let d = dir();
        std::fs::create_dir_all(d.join("tool/bin")).unwrap();
        symlink(&py, d.join("tool/bin/python")).unwrap();
        let script = d.join("tool/bin/mlx_audio.tts.generate");
        std::fs::write(&script, "import sys, os, json\nif __name__ == '__main__': print(json.dumps([sys.argv, os.getcwd(), os.listdir('.')]))\n").unwrap();
        std::fs::write(d.join("work/json.py"), "raise SystemExit('the job folder was imported')").unwrap();
        let given = v(&[&script.to_string_lossy(), "--model", "m", &format!("--text={SAID}")]);
        let a = argv(&given, &d.join("work"), 0).unwrap();
        assert!(!a.iter().any(|x| x.contains("don't")), "{a:?}");
        assert_eq!(std::fs::metadata(d.join("work/args-0")).unwrap().permissions().mode() & 0o777, 0o600);
        let o = std::process::Command::new(&a[0]).args(&a[1..]).current_dir(d.join("work")).output().unwrap();
        let said: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&o.stderr)));
        assert_eq!(said[0], serde_json::json!(given));
        assert_eq!(said[2], serde_json::json!(["json.py"]), "the file is gone before the runner starts");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn uv_projects_sa3_and_whisper() {
        let d = dir();
        let w = d.join("work");
        let read = |n: usize| serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(w.join(format!("args-{n}"))).unwrap()).unwrap();
        let p = format!("--prompt={SAID}");
        let a = argv(&v(&["/opt/uv", "run", "--offline", "--no-sync", "--directory", "/r/ltx", "ltx-2-mlx", "generate", &p]), &w, 1).unwrap();
        assert_eq!(a[..8], v(&["/opt/uv", "run", "--offline", "--no-sync", "--directory", "/r/ltx", "python", "-c"])[..]);
        assert_eq!(read(1)["argv"], serde_json::json!(["/r/ltx/.venv/bin/ltx-2-mlx", "generate", p]));
        argv(&v(&["/opt/uv", "run", "--directory", "/r/Wan2.2", "python", "generate.py", "--task", "x", &p]), &w, 2).unwrap();
        assert_eq!(read(2)["argv"], serde_json::json!(["/r/Wan2.2/generate.py", "--task", "x", p]));
        let a = argv(&v(&["/r/sa/sa3", &p, "--negative-prompt=music"]), &w, 3).unwrap();
        assert_eq!((a[0].as_str(), read(3)["cwd"].as_str()), ("/r/sa/.venv/bin/python", Some("/r/sa")));
        assert_eq!(read(3)["argv"], serde_json::json!(["/r/sa/scripts/sa3_mlx.py", p, "--negative-prompt=music"]));
        let a = argv(&v(&["/usr/bin/whisper-cli", "-m", "ggml.bin", "--prompt", SAID]), &w, 4).unwrap();
        assert_eq!(a, v(&["/usr/bin/whisper-cli", &format!("@{}", w.join("args-4").display())]));
        let lines = std::fs::read_to_string(w.join("args-4")).unwrap();
        assert_eq!(lines.lines().count(), 4, "a line break in the hint adds no argument: {lines}");
        // Nothing a person wrote: as before.
        let plain = v(&["/usr/bin/ffmpeg", "-i", "x"]);
        assert_eq!(argv(&plain, &w, 5).unwrap(), plain);
        let _ = std::fs::remove_dir_all(&d);
    }
}
