import os, pty, sys, select, time
# Drive a program that reads its passphrase from /dev/tty. tcplay uses
# readpassphrase(3), which opens the controlling terminal directly and ignores a
# piped stdin, so a plain "printf | tcplay" reaches the first prompt and then
# reports "could not read passphrase" on the second one.
# Usage: ptydrive.py <line1> [<line2> ...] -- <cmd> [args...]
args = sys.argv[1:]
i = args.index('--')
lines, cmd = args[:i], args[i+1:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
out, sent, deadline = b'', 0, time.time() + 1800
status = None
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 1.0)
    if r:
        try:
            d = os.read(fd, 4096)
        except OSError:
            break
        if not d:
            break
        out += d
        # Count the prompts in THIS chunk rather than treating a chunk as one prompt.
        # tcplay -c asks three things: passphrase, repeat, and a "(y/n)" confirmation
        # after the summary. Missing the third reads as a slow create rather than a hang.
        #
        # The sleep is not padding. tcplay prints the prompt and only then calls
        # tcsetattr to turn echo off, so a write that arrives inside that window is
        # echoed back and consumed as the NEXT answer: the observed symptom is
        # "Passphrases don't match" on a run where both lines were identical, and it
        # struck 1 fixture in 11. A prompt that is answered too fast is a flake that
        # looks like a bad passphrase.
        n_prompts = d.count(b'assphrase:') + d.count(b'assword:') + d.count(b'(y/n)')
        for _ in range(n_prompts):
            if sent >= len(lines):
                break
            time.sleep(0.25)
            os.write(fd, lines[sent].encode() + b'\n')
            sent += 1
    if status is None:
        w, st = os.waitpid(pid, os.WNOHANG)
        if w == pid:
            status = st
            # keep draining briefly so the final message is not lost
            deadline = min(deadline, time.time() + 2)
if status is None:
    os.kill(pid, 9)
    _, status = os.waitpid(pid, 0)
sys.stdout.write(out.decode('utf-8', 'replace').replace('\r', '\n'))
sys.stdout.write("\nptydrive: prompts answered=%d\n" % sent)
sys.exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1)
