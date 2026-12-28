# Changelog

What changed in each release of pavilion-node, for people who run it. `scripts/release-node.sh` puts a version's part on
its release page.

## 0.8.0

- **Storage**, a new page in the Mac app: what fills the storage (images, agents' computers, build files, AI models), ticking what
  can go, making a disk image bigger, and this Mac's disks, with Connect for one that is plugged in but not connected. In use is
  never offered. The same in Terminal: `pavilion-node space`. The machine's page on the web shows the sizes.
- **One computer, several pavilions.** `pavilion-node join` on a computer that is in a pavilion already adds another, on the same
  address or a different one. Each has its own key, limits and sandboxes, and none sees anything of another. They take turns
  for the computer's room, so a busy one can't keep the others waiting for long. Nothing changes for a computer in one pavilion.
  - `pavilion-node pavilions` lists them, `pavilion-node leave <pavilion>` takes the computer out of one, and
    `pavilion-node pause --pavilion <pavilion>` pauses one while the others go on.
  - Another pavilion can't use your Claude or Codex sign-in, your devices or your home network until you allow it at the
    computer: `pavilion-node pavilions allow <pavilion> plans`.
  - The Mac's monitor has a Pavilions page: their state, "Add a pavilion…", a pause for each, and what each may use.
  - Not on Windows yet.
- **Fewer jobs stopped for no reason on a Mac.** The guard judged swap by what macOS had allocated so far, which is nearly
  always almost full. It now judges by what swap can grow to, and stops a job only when the danger lasts 10 seconds. Critical
  memory pressure, little free memory and a full disk still act at once. A Steward the guard stopped waits 2 to 30 minutes
  before it starts again, or until somebody writes to it.
- **Who can see this screen**, in the menu bar of a Mac whose limits let Owners see its screen, and
  `pavilion-node screen nobody | ask | let`: nobody, ask me each time, or without asking. With no choice made, a supervised
  Mac now asks before anyone sees its screen. Choosing nobody ends a session open now within a second. Work goes on.
  Only someone at the Mac can change it.
- The live screen, a terminal and the small pictures are encrypted with a post-quantum key as well as today's one, in a
  browser that has it. Older browsers and the phone apps see them as before.
- **Several people on this screen**: a Mac's own screen can be shared with members of the pavilion by the person it belongs
  to. You are asked about each one, by name; the name is checked against this computer's own key list. Without asking is
  for Owners; `pavilion-node screen let team` lets in the others it is shared with too. Everyone who watches sees the
  others' pointers, in colour and by name, and one person controls at a time.
- Take back control holds over a restart of the node.
- An update that brought a newer version than the one approved says so.

## 0.7.1

- An agent working on your computer can read its own task, answer in it and see what is new while it works, when the
  pavilion allows it for that job. It reaches that one task and nothing else. It follows what somebody who may act on the project writes there;
  what anybody else writes is only shown to it.
- A computer with half its memory free takes new work even when its swap is full but steady. Swap that grows, or comes with
  memory pressure, still holds work back.

## 0.7.0

**Sandboxes**
- Agent work on one task shares a warm sandbox only between people with the same access. Someone who sees fewer projects,
  and work that came from outside, get one of their own. Never shared between projects, as before.
- Programs a job leaves running are ended before the next job starts in the same sandbox.
- Stop now reaches a job whose sandbox or virtual machine isn't up yet.
- A program that detaches itself inside a macOS virtual machine no longer keeps its job from ending.

**Synced folders**
- An answer cut off half way never empties a folder.
- Syncing never makes a git repository, and keeps your edits, marks and permissions.

**Screens**
- Keys held down are let go when control ends.
- Take back reaches every viewer of the screen, and a viewer that stops reading is ended.

**Updates and connection**
- An outage of Cloud Pavilion never undoes a good update.
- Two updates can't run at once, and a join left half way can be done again.
- Programs the node asks for information always have a time limit.

**Devices**
- A home hub's token goes only to the certificate the hub showed first. If you renewed the
  hub's certificate, type `pavilion-node devices forget-certificate <hub>` on that computer.
- Damaged or nonsense answers from cameras and hubs are refused, and answers are read only up to a size.

**Said plainly**
- What a system doesn't do is now said: keeping awake, hardware lists, asking on Linux.
- Windows: still never run on a real PC. It says it runs no connector jobs that need a command-line tool.
