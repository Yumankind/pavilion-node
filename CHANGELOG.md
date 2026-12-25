# Changelog

What changed in each release of pavilion-node, for people who run it. `scripts/release-node.sh` puts a version's part on
its release page.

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
