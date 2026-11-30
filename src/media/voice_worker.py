# A voice model kept loaded between jobs (warm.rs): Kokoro speaking, or Whisper writing down speech. Talk mode's turns
# then take a moment instead of loading the model each time. The node starts it with the model's own tool environment
# (`python -I`), offline, and talks to it over its standard input and output only: no port, no network.
#
#   argv:  kokoro|whisper <repo or folder>
#   in:    one JSON line per job
#            kokoro:  {"text", "voice", "lang", "speed", "out"}            writes <out>/speech.wav
#            whisper: {"audio", "out", "language"?, "task"?, "prompt"?}   writes <out> (a JSON transcript)
#   out:   {"ready": true} once loaded, then one line per job: {"ok": true} or {"ok": false, "error": "…"}
#
# Libraries print to standard output too (mlx-audio prints the text it speaks), so the protocol keeps its own copy of it
# and everything else printed there is thrown away: what people say never lands in a file. The log (standard error)
# has only warnings and errors.
import json
import os
import sys

proto = os.fdopen(os.dup(1), "w", buffering=1)
_null = os.open(os.devnull, os.O_WRONLY)
os.dup2(_null, 1)
sys.stdout = open(os.devnull, "w")


def say(v):
    proto.write(json.dumps(v) + "\n")
    proto.flush()


def main():
    kind, repo = sys.argv[1], sys.argv[2]
    if kind == "kokoro":
        from mlx_audio.tts.generate import generate_audio
        from mlx_audio.tts.utils import load_model

        model = load_model(model_path=repo)
        # One short line first: the first generation compiles what later ones reuse.
        warm = os.path.join(os.environ.get("TMPDIR", "/tmp"), "warm")
        os.makedirs(warm, exist_ok=True)
        generate_audio(text="Ready.", model=model, voice="af_heart", lang_code="a", output_path=warm, file_prefix="w", audio_format="wav", join_audio=True, verbose=False)

        def run(j):
            generate_audio(text=j["text"], model=model, voice=j["voice"], lang_code=j["lang"], speed=float(j["speed"]), output_path=j["out"],
                           file_prefix="speech", audio_format="wav", join_audio=True, verbose=False)
    elif kind == "whisper":
        import mlx_whisper
        from mlx_whisper.transcribe import ModelHolder
        import mlx.core as mx

        ModelHolder.get_model(repo, mx.float16)

        def run(j):
            kw = {"path_or_hf_repo": repo, "verbose": None, "task": j.get("task") or "transcribe"}
            if j.get("language"):
                kw["language"] = j["language"]
            if j.get("prompt"):
                kw["initial_prompt"] = j["prompt"]
            r = mlx_whisper.transcribe(j["audio"], **kw)
            segs = [{"start": s.get("start", 0), "end": s.get("end", 0), "text": s.get("text", "")} for s in r.get("segments", [])]
            with open(j["out"], "w") as f:
                json.dump({"text": r.get("text", ""), "language": r.get("language"), "segments": segs}, f)
    else:
        raise SystemExit(f"unknown kind {kind}")

    say({"ready": True})
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            run(json.loads(line))
            say({"ok": True})
        except Exception as e:  # one job's failure isn't the worker's end
            say({"ok": False, "error": f"{type(e).__name__}: {e}"[:300]})  # to the job's owner, not the log
            print(f"a job failed: {type(e).__name__}", file=sys.stderr, flush=True)


main()
