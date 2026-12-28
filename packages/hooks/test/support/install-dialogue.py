# TEST ONLY: one command with the terminal on standard input and standard error and a pipe on standard output, so a row can
# tell the two streams apart. Arguments: the dialogue as JSON, the limit in seconds, then the command.
# The dialogue is a list of [prompt pattern, reply, file]: each pattern is awaited on standard error after the text the one
# before it matched, then a line break is added to the end of the file (when one is named) and the reply is sent as typed.
import fcntl, json, os, pty, re, select, struct, subprocess, sys, termios, time
steps, limit, argv = json.loads(sys.argv[1]), float(sys.argv[2]), sys.argv[3:]
main, side = pty.openpty()
fcntl.ioctl(side, termios.TIOCSWINSZ, struct.pack('HHHH', 50, 4000, 0, 0))
child = subprocess.Popen(argv, stdin=side, stdout=subprocess.PIPE, stderr=side, start_new_session=True,
                         preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
os.close(side)
out, err, at, done, timed_out = b'', b'', 0, 0, False
deadline, streams = time.time() + limit, {main, child.stdout.fileno()}
while streams:
    if time.time() > deadline:
        timed_out = True
        child.kill()
        break
    for fd in select.select(list(streams), [], [], 0.5)[0]:
        try:
            data = os.read(fd, 65536)
        except OSError:
            data = b''
        if not data:
            streams.discard(fd)
        elif fd == main:
            err += data
        else:
            out += data
    if done < len(steps):
        found = re.compile(steps[done][0].encode()).search(err, at)
        if found:
            at = found.end()
            if len(steps[done]) > 2:
                with open(steps[done][2], 'ab') as target:
                    target.write(b'\n')
            os.write(main, steps[done][1].encode())
            done += 1
code = child.wait()
print(json.dumps({'code': code, 'answered': done, 'timedOut': timed_out, 'stdout': out.decode('utf-8', 'replace'),
                  'stderr': err.decode('utf-8', 'replace').replace('\r\n', '\n')}))
